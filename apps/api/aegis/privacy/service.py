"""Fail-closed PII detection, reversible vault tokenization, and metadata masking service."""

import asyncio
import hashlib
import hmac
import re
import threading
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass, field
from uuid import UUID

from presidio_analyzer import AnalyzerEngine, EntityRecognizer, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpArtifacts
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.core.crypto import KeyProvider
from aegis.privacy.normalizer import (
    MAX_DECODE_DEPTH,
    build_separator_view,
    extract_encoded_candidates,
    strip_invisible_and_nfkc,
)
from aegis.privacy.recognizers import (
    SUPPORTED_PII_ENTITIES,
    PiiDetection,
    build_presidio_analyzer,
    filter_presidio_results,
    resolve_overlaps,
)
from aegis.privacy.surrogates import (
    canonical_entity_tag,
    format_placeholder_token,
    generate_format_preserving_surrogate,
)


class PiiDetectorError(RuntimeError):
    """Raised when PII inspection fails or times out, requiring fail-closed refusal."""


@dataclass(frozen=True, slots=True)
class MaskedTextResult:
    """Result of masking sensitive spans in text with optional vault entries."""

    masked_text: str
    detections: tuple[PiiDetection, ...]
    entity_counts: dict[str, int]
    tokens_created: int
    token_mappings: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class MaskedBatchResult:
    """Batch tokenization result sharing consistent per-scope vault tokens across inputs."""

    masked_texts: tuple[str, ...]
    entity_counts: dict[str, int]
    tokens_created: int
    token_mappings: dict[str, str]


def _compute_value_hash(*, hmac_key: bytes, kind: str, raw_value: str) -> str:
    canonical = f"{kind}:{raw_value.strip()}".encode()
    return hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()


class PiiEngine:
    """Air-gapped Presidio analyzer wrapper supporting hidden channels and fail-closed timeouts."""

    def __init__(
        self,
        *,
        analyzer: AnalyzerEngine | None = None,
        spacy_model: str = "en_core_web_sm",
        timeout_seconds: float = 5.0,
        clean_cache_size: int = 4096,
    ) -> None:
        self._spacy_model = spacy_model
        self._timeout_seconds = timeout_seconds
        self._analyzer: AnalyzerEngine | None = analyzer
        self._empty_artifacts: NlpArtifacts | None = None
        self._clean_cache_size = clean_cache_size
        self._clean_digest_cache: OrderedDict[bytes, None] = OrderedDict()
        self._clean_cache_lock = threading.Lock()

    @staticmethod
    def _clean_digest(*, canonical_text: str, tenant_deny_list: Sequence[str]) -> bytes:
        deny_part = "\x00".join(sorted(tenant_deny_list)) if tenant_deny_list else ""
        h = hashlib.sha256()
        h.update(canonical_text.encode("utf-8"))
        if deny_part:
            h.update(b"\x01")
            h.update(deny_part.encode("utf-8"))
        return h.digest()

    def _is_clean_cached(self, digest: bytes) -> bool:
        if self._clean_cache_size <= 0:
            return False
        with self._clean_cache_lock:
            if digest in self._clean_digest_cache:
                self._clean_digest_cache.move_to_end(digest)
                return True
        return False

    def _remember_clean_digest(self, digest: bytes) -> None:
        if self._clean_cache_size <= 0:
            return
        with self._clean_cache_lock:
            self._clean_digest_cache[digest] = None
            self._clean_digest_cache.move_to_end(digest)
            while len(self._clean_digest_cache) > self._clean_cache_size:
                self._clean_digest_cache.popitem(last=False)

    def _get_analyzer(self) -> AnalyzerEngine:
        if self._analyzer is None:
            try:
                self._analyzer = build_presidio_analyzer(spacy_model=self._spacy_model)
            except Exception as exc:
                raise PiiDetectorError("Failed to initialize Presidio PII analyzer.") from exc
        nlp_engine = getattr(self._analyzer, "nlp_engine", None)
        if self._empty_artifacts is None and nlp_engine is not None:
            self._empty_artifacts = nlp_engine.process_text("", "en")
        return self._analyzer

    def warm_up(self) -> None:
        """Eagerly load spaCy and Presidio recognizers so cold latency stays off requests."""
        self._get_analyzer()

    def _build_ad_hoc_recognizers(
        self,
        *,
        tenant_deny_list: Sequence[str],
        known_literals: dict[str, set[str]] | None = None,
    ) -> list[EntityRecognizer]:
        recognizers: list[EntityRecognizer] = []
        cleaned = [term.strip() for term in tenant_deny_list if term and term.strip()]
        if cleaned:
            patterns = [
                Pattern(
                    name=f"deny_{idx}",
                    regex=re.escape(term),
                    score=0.95,
                )
                for idx, term in enumerate(cleaned)
            ]
            recognizers.append(
                PatternRecognizer(
                    supported_entity="TENANT_SECRET",
                    name="TenantDenyListRecognizer",
                    supported_language="en",
                    patterns=patterns,
                    global_regex_flags=re.IGNORECASE | re.MULTILINE,
                )
            )
        if known_literals:
            for kind, terms in known_literals.items():
                valid_terms = [t for t in sorted(terms, key=len, reverse=True) if len(t) >= 3]
                if not valid_terms:
                    continue
                recognizers.append(
                    PatternRecognizer(
                        supported_entity=kind,
                        name=f"KnownVaultLiteral_{kind}",
                        supported_language="en",
                        patterns=[
                            Pattern(
                                name=f"known_{kind}_{idx}",
                                regex=rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])",
                                score=0.95,
                            )
                            for idx, term in enumerate(valid_terms)
                        ],
                        global_regex_flags=re.MULTILINE,
                    )
                )
        return recognizers

    def _detect_canonical(
        self,
        canonical_text: str,
        *,
        tenant_deny_list: Sequence[str] = (),
        known_literals: dict[str, set[str]] | None = None,
        depth: int = 0,
        nlp_artifacts: NlpArtifacts | None = None,
    ) -> list[PiiDetection]:
        if not canonical_text or not canonical_text.strip():
            return []

        analyzer = self._get_analyzer()
        ad_hoc = self._build_ad_hoc_recognizers(
            tenant_deny_list=tenant_deny_list,
            known_literals=known_literals,
        )
        has_deny = any(r.supported_entities == ["TENANT_SECRET"] for r in ad_hoc)
        entities = [e for e in SUPPORTED_PII_ENTITIES if e != "TENANT_SECRET" or has_deny]
        raw_results = analyzer.analyze(
            text=canonical_text,
            language="en",
            entities=entities,
            score_threshold=0.35,
            ad_hoc_recognizers=ad_hoc or None,
            nlp_artifacts=nlp_artifacts,
        )
        direct_hits = filter_presidio_results(canonical_text, raw_results)

        sep_view = build_separator_view(canonical_text)
        sep_hits: list[PiiDetection] = []
        if sep_view != canonical_text:
            sep_raw = analyzer.analyze(
                text=sep_view,
                language="en",
                entities=entities,
                score_threshold=0.35,
                ad_hoc_recognizers=ad_hoc or None,
                nlp_artifacts=self._empty_artifacts,
            )
            for hit in filter_presidio_results(sep_view, sep_raw):
                raw_slice = canonical_text[hit.start : hit.end]
                sep_hits.append(
                    PiiDetection(
                        entity_type=hit.entity_type,
                        start=hit.start,
                        end=hit.end,
                        score=hit.score,
                        text=raw_slice,
                        canonical_value=hit.canonical_value,
                        source="delimiter_view",
                    )
                )

        combined_direct = resolve_overlaps([*direct_hits, *sep_hits])

        # Preserve direct high-priority spans so base64 scanning doesn't fragment them.
        protected_spans = [
            (hit.start, hit.end)
            for hit in combined_direct
            if hit.entity_type in {"JWT_TOKEN", "API_KEY", "IN_PAN", "IN_IFSC", "EMAIL_ADDRESS"}
        ]

        channel_hits: list[PiiDetection] = []
        if depth < MAX_DECODE_DEPTH:
            candidates = list(extract_encoded_candidates(canonical_text))
            if sep_view != canonical_text:
                seen_spans = {(c.start, c.end, c.channel) for c in candidates}
                for cand in extract_encoded_candidates(sep_view):
                    if (cand.start, cand.end, cand.channel) not in seen_spans:
                        candidates.append(cand)
            for cand in candidates:
                if any(
                    not (cand.end <= p_start or cand.start >= p_end)
                    for p_start, p_end in protected_spans
                ):
                    continue
                inner = self._detect_canonical(
                    cand.decoded_text,
                    tenant_deny_list=tenant_deny_list,
                    known_literals=known_literals,
                    depth=depth + 1,
                )
                if not inner:
                    continue
                dominant = resolve_overlaps(inner)[0]
                if len(inner) == 1:
                    stored_val = dominant.canonical_value
                    ent_type = dominant.entity_type
                else:
                    stored_val = cand.decoded_text
                    ent_type = dominant.entity_type
                channel_hits.append(
                    PiiDetection(
                        entity_type=ent_type,
                        start=cand.start,
                        end=cand.end,
                        score=max(0.95, dominant.score),
                        text=canonical_text[cand.start : cand.end],
                        canonical_value=stored_val,
                        source=cand.channel,
                    )
                )

        return resolve_overlaps([*combined_direct, *channel_hits])

    def detect_sync(
        self,
        text: str,
        *,
        tenant_deny_list: Sequence[str] = (),
        known_literals: dict[str, set[str]] | None = None,
        nlp_artifacts: NlpArtifacts | None = None,
    ) -> tuple[str, list[PiiDetection]]:
        """Normalize text and run Presidio + hidden-channel detection synchronously."""
        try:
            canonical = strip_invisible_and_nfkc(text)
            if not canonical or not canonical.strip():
                return canonical, []
            can_use_cache = not known_literals
            digest = (
                self._clean_digest(canonical_text=canonical, tenant_deny_list=tenant_deny_list)
                if can_use_cache
                else b""
            )
            if can_use_cache and self._is_clean_cached(digest):
                return canonical, []
            detections = self._detect_canonical(
                canonical,
                tenant_deny_list=tenant_deny_list,
                known_literals=known_literals,
                depth=0,
                nlp_artifacts=nlp_artifacts,
            )
            if can_use_cache and not detections:
                self._remember_clean_digest(digest)
            return canonical, detections
        except PiiDetectorError:
            raise
        except Exception as exc:
            raise PiiDetectorError("PII detection engine failed unexpectedly.") from exc

    async def detect_async(
        self,
        text: str,
        *,
        tenant_deny_list: Sequence[str] = (),
        timeout_seconds: float | None = None,
    ) -> tuple[str, list[PiiDetection]]:
        """Run bounded-timeout PII detection on a worker thread, failing closed on errors."""
        resolved_timeout = timeout_seconds or self._timeout_seconds
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(
                    self.detect_sync,
                    text,
                    tenant_deny_list=tenant_deny_list,
                ),
                timeout=resolved_timeout,
            )
        except TimeoutError as exc:
            raise PiiDetectorError("PII detector execution timed out.") from exc
        except PiiDetectorError:
            raise
        except Exception as exc:
            raise PiiDetectorError("PII detector encountered an internal error.") from exc

    def mask_batch_ephemeral(
        self,
        texts: Sequence[str],
        *,
        tenant_deny_list: Sequence[str] = (),
        hmac_key: bytes = b"ephemeral-key-material",
        format_preserving: bool = False,
        existing_hash_to_token: dict[tuple[str, str], str] | None = None,
        existing_kind_counts: dict[str, int] | None = None,
    ) -> MaskedBatchResult:
        """Mask multiple texts in-memory with deterministic cross-text token numbering."""
        hash_to_token: dict[tuple[str, str], str] = dict(existing_hash_to_token or {})
        kind_counts: dict[str, int] = dict(existing_kind_counts or {})
        token_mappings: dict[str, str] = {}
        entity_counts: dict[str, int] = {}
        known_literals: dict[str, set[str]] = {}
        new_count = 0
        masked_outputs: list[str] = []

        for raw_text in texts:
            canonical, detections = self.detect_sync(
                raw_text,
                tenant_deny_list=tenant_deny_list,
                known_literals=known_literals,
            )
            if not detections:
                masked_outputs.append(canonical)
                continue

            parts: list[str] = []
            cursor = 0
            for det in detections:
                if det.start < cursor:
                    continue
                if det.entity_type in {"PERSON", "TENANT_SECRET"}:
                    known_literals.setdefault(det.entity_type, set()).add(det.canonical_value)
                parts.append(canonical[cursor : det.start])
                vhash = _compute_value_hash(
                    hmac_key=hmac_key,
                    kind=det.entity_type,
                    raw_value=det.canonical_value,
                )
                key = (det.entity_type, vhash)
                token = hash_to_token.get(key)
                if token is None:
                    tag = canonical_entity_tag(det.entity_type)
                    ordinal = kind_counts.get(det.entity_type, 0) + 1
                    # Keep ordinal counter aligned across unified tags (IN_PHONE + PHONE_NUMBER).
                    for existing_kind, cnt in kind_counts.items():
                        if existing_kind != det.entity_type and (
                            canonical_entity_tag(existing_kind) == tag
                        ):
                            ordinal = max(ordinal, cnt + 1)
                    kind_counts[det.entity_type] = ordinal
                    token = (
                        generate_format_preserving_surrogate(
                            entity_type=det.entity_type,
                            raw_value=det.canonical_value,
                            hmac_key=hmac_key,
                            ordinal=ordinal,
                        )
                        if format_preserving
                        else format_placeholder_token(det.entity_type, ordinal)
                    )
                    hash_to_token[key] = token
                    new_count += 1
                token_mappings[token] = det.canonical_value
                entity_counts[det.entity_type] = entity_counts.get(det.entity_type, 0) + 1
                parts.append(token)
                cursor = det.end
            parts.append(canonical[cursor:])
            masked_outputs.append("".join(parts))

        return MaskedBatchResult(
            masked_texts=tuple(masked_outputs),
            entity_counts=entity_counts,
            tokens_created=new_count,
            token_mappings=token_mappings,
        )

    async def tokenize_with_vault(
        self,
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        scope_type: str,
        scope_id: UUID,
        texts: Sequence[str],
        ttl_seconds: int,
        tenant_deny_list: Sequence[str] = (),
        format_preserving: bool = False,
        conversation_id: UUID | None = None,
        document_id: UUID | None = None,
    ) -> MaskedBatchResult:
        """Analyze texts with timeout, persist encrypted PII tokens in vault, return masked text."""
        try:
            detected_items = await asyncio.wait_for(
                asyncio.to_thread(
                    self._detect_many_sync,
                    texts,
                    tenant_deny_list,
                ),
                timeout=self._timeout_seconds,
            )
        except TimeoutError as exc:
            raise PiiDetectorError("PII batch detection timed out.") from exc
        except PiiDetectorError:
            raise
        except Exception as exc:
            raise PiiDetectorError("PII batch detection failed.") from exc

        has_any = any(dets for _, dets in detected_items)
        if not has_any:
            return MaskedBatchResult(
                masked_texts=tuple(canonical for canonical, _ in detected_items),
                entity_counts={},
                tokens_created=0,
                token_mappings={},
            )

        from aegis.db.repositories import PiiVaultRepository, TenantKeyRepository

        hmac_key = await TenantKeyRepository.get_hmac_key(session, key_provider)
        (
            hash_to_token,
            existing_token_to_val,
            kind_counts,
        ) = await PiiVaultRepository.load_scope_vault(
            session,
            key_provider,
            scope_type=scope_type,
            scope_id=scope_id,
        )

        pending_vault_entries: list[tuple[str, str, str]] = []
        seen_new_keys: set[tuple[str, str]] = set()
        token_mappings: dict[str, str] = dict(existing_token_to_val)
        entity_counts: dict[str, int] = {}
        masked_outputs: list[str] = []

        for canonical, detections in detected_items:
            if not detections:
                masked_outputs.append(canonical)
                continue
            parts: list[str] = []
            cursor = 0
            for det in detections:
                if det.start < cursor:
                    continue
                parts.append(canonical[cursor : det.start])
                vhash = _compute_value_hash(
                    hmac_key=hmac_key,
                    kind=det.entity_type,
                    raw_value=det.canonical_value,
                )
                key = (det.entity_type, vhash)
                token = hash_to_token.get(key)
                if token is None:
                    tag = canonical_entity_tag(det.entity_type)
                    ordinal = 1 + sum(
                        cnt for k, cnt in kind_counts.items() if canonical_entity_tag(k) == tag
                    )
                    kind_counts[det.entity_type] = kind_counts.get(det.entity_type, 0) + 1
                    token = (
                        generate_format_preserving_surrogate(
                            entity_type=det.entity_type,
                            raw_value=det.canonical_value,
                            hmac_key=hmac_key,
                            ordinal=ordinal,
                        )
                        if format_preserving
                        else format_placeholder_token(det.entity_type, ordinal)
                    )
                    while token in token_mappings:
                        ordinal += 1
                        token = (
                            generate_format_preserving_surrogate(
                                entity_type=det.entity_type,
                                raw_value=det.canonical_value,
                                hmac_key=hmac_key,
                                ordinal=ordinal,
                            )
                            if format_preserving
                            else format_placeholder_token(det.entity_type, ordinal)
                        )
                    hash_to_token[key] = token
                    if key not in seen_new_keys:
                        seen_new_keys.add(key)
                        pending_vault_entries.append((det.entity_type, token, det.canonical_value))
                token_mappings[token] = det.canonical_value
                entity_counts[det.entity_type] = entity_counts.get(det.entity_type, 0) + 1
                parts.append(token)
                cursor = det.end
            parts.append(canonical[cursor:])
            masked_outputs.append("".join(parts))

        if pending_vault_entries:
            await PiiVaultRepository.upsert_tokens(
                session,
                key_provider,
                scope_type=scope_type,
                scope_id=scope_id,
                entries=pending_vault_entries,
                ttl_seconds=ttl_seconds,
                conversation_id=conversation_id,
                document_id=document_id,
            )

        return MaskedBatchResult(
            masked_texts=tuple(masked_outputs),
            entity_counts=entity_counts,
            tokens_created=len(pending_vault_entries),
            token_mappings=token_mappings,
        )

    def _detect_many_sync(
        self,
        texts: Sequence[str],
        tenant_deny_list: Sequence[str],
    ) -> list[tuple[str, list[PiiDetection]]]:
        analyzer = self._get_analyzer()
        canonicals = [strip_invisible_and_nfkc(item) for item in texts]
        digests = [
            self._clean_digest(canonical_text=c, tenant_deny_list=tenant_deny_list)
            if c and c.strip()
            else b""
            for c in canonicals
        ]
        uncached_indices: list[int] = [
            idx
            for idx, (c, dg) in enumerate(zip(canonicals, digests, strict=True))
            if c and c.strip() and not self._is_clean_cached(dg)
        ]
        batched_artifacts: dict[int, NlpArtifacts] = {}
        nlp_engine = getattr(analyzer, "nlp_engine", None)
        if len(uncached_indices) > 1 and nlp_engine is not None:
            uncached_texts = [canonicals[idx] for idx in uncached_indices]
            try:
                processed = list(
                    nlp_engine.process_batch(
                        uncached_texts,
                        language="en",
                        batch_size=len(uncached_texts),
                    )
                )
                if len(processed) == len(uncached_indices):
                    for idx, (_raw_txt, artifacts) in zip(uncached_indices, processed, strict=True):
                        batched_artifacts[idx] = artifacts
            except Exception:
                batched_artifacts.clear()

        known_literals: dict[str, set[str]] = {}
        out: list[tuple[str, list[PiiDetection]]] = []
        for idx, canonical in enumerate(canonicals):
            if not canonical or not canonical.strip():
                out.append((canonical, []))
                continue
            if not known_literals and self._is_clean_cached(digests[idx]):
                out.append((canonical, []))
                continue
            dets = self._detect_canonical(
                canonical,
                tenant_deny_list=tenant_deny_list,
                known_literals=known_literals,
                depth=0,
                nlp_artifacts=batched_artifacts.get(idx),
            )
            if not known_literals and not dets:
                self._remember_clean_digest(digests[idx])
            for det in dets:
                if det.entity_type in {"PERSON", "TENANT_SECRET"}:
                    known_literals.setdefault(det.entity_type, set()).add(det.canonical_value)
            out.append((canonical, dets))
        return out

    @staticmethod
    def apply_detokenization(text: str, token_to_value: dict[str, str]) -> tuple[str, int]:
        """Replace vault tokens back with original sensitive values in longest-first order."""
        if not text or not token_to_value:
            return text, 0
        out = text
        replacements = 0
        for token in sorted(token_to_value.keys(), key=len, reverse=True):
            if token in out:
                occurrences = out.count(token)
                out = out.replace(token, token_to_value[token])
                replacements += occurrences
        return out, replacements

    async def detokenize_from_vault(
        self,
        session: AsyncSession,
        key_provider: KeyProvider,
        *,
        scope_type: str,
        scope_id: UUID,
        text: str,
    ) -> tuple[str, int]:
        """Resolve vaulted tokens back to plaintext inside TenantContext when audited."""
        from aegis.db.repositories import PiiVaultRepository

        _, token_to_value, _ = await PiiVaultRepository.load_scope_vault(
            session,
            key_provider,
            scope_type=scope_type,
            scope_id=scope_id,
        )
        return self.apply_detokenization(text, token_to_value)

    async def redact_unvaulted_output(
        self,
        text: str,
        *,
        known_tokens: Sequence[str] = (),
        tenant_deny_list: Sequence[str] = (),
    ) -> tuple[str, dict[str, int]]:
        """Re-scan generated text and redact any unvaulted or reconstructed sensitive spans."""
        canonical, detections = await self.detect_async(
            text,
            tenant_deny_list=tenant_deny_list,
        )
        known_set = set(known_tokens)
        unvaulted = [det for det in detections if det.text not in known_set]
        if not unvaulted:
            return text, {}

        parts: list[str] = []
        cursor = 0
        counts: dict[str, int] = {}
        for idx, det in enumerate(unvaulted, start=1):
            if det.start < cursor:
                continue
            parts.append(canonical[cursor : det.start])
            parts.append(f"<REDACTED_{canonical_entity_tag(det.entity_type)}_{idx}>")
            counts[det.entity_type] = counts.get(det.entity_type, 0) + 1
            cursor = det.end
        parts.append(canonical[cursor:])
        return "".join(parts), counts
