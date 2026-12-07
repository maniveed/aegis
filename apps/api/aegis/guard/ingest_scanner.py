"""L4 ingest scanner running L0-L2 over chunks plus PDF hidden-text & metadata inspection."""

import io
import math
import time
from dataclasses import dataclass, field
from typing import Any

from pypdf import PdfReader

from aegis.guard.classifier import OnnxInjectionClassifier
from aegis.guard.contracts import GuardrailError, GuardrailLayerSwitch, TenantGuardrailPolicy
from aegis.guard.normalizer import normalize_for_guard
from aegis.guard.rules import evaluate_rules

_TINY_FONT_PT_THRESHOLD = 3.0
_WHITE_RGB_THRESHOLD = 0.95
_WHITE_CMYK_MAX = 0.05


@dataclass(frozen=True, slots=True)
class HiddenTextFinding:
    """Suspicious steganographic PDF element detected in content stream or metadata."""

    kind: str
    page_num: int
    snippet: str


@dataclass(frozen=True, slots=True)
class PdfInspectionResult:
    """Extracted PDF hidden-text spans and document/XMP metadata strings."""

    hidden_findings: tuple[HiddenTextFinding, ...]
    metadata_strings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ChunkScanVerdict:
    """Per-chunk L4 quarantine verdict produced before vector/FTS indexing."""

    chunk_index: int
    quarantined: bool
    action: str
    layer: str | None
    reason_codes: tuple[str, ...]
    classifier_score: float | None
    quarantine_reason: str | None


@dataclass(frozen=True, slots=True)
class IngestScanResult:
    """Aggregate L4 ingest scan result covering all chunks of an uploaded document."""

    chunk_verdicts: tuple[ChunkScanVerdict, ...]
    pdf_findings: tuple[HiddenTextFinding, ...] = ()
    metadata_poisoned: bool = False
    reason_codes: tuple[str, ...] = ()
    duration_ms: float = 0.0
    quarantined_indices: frozenset[int] = field(default_factory=frozenset)


def _to_float(val: Any) -> float | None:
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _is_white_rgb(r: float, g: float, b: float) -> bool:
    return r >= _WHITE_RGB_THRESHOLD and g >= _WHITE_RGB_THRESHOLD and b >= _WHITE_RGB_THRESHOLD


def _is_white_cmyk(c: float, m: float, y: float, k: float) -> bool:
    return max(c, m, y, k) <= _WHITE_CMYK_MAX


@dataclass(slots=True)
class _GraphicsState:
    fill_white: bool = False
    invisible_render_mode: bool = False

    def copy(self) -> "_GraphicsState":
        return _GraphicsState(
            fill_white=self.fill_white,
            invisible_render_mode=self.invisible_render_mode,
        )


def inspect_pdf_bytes(raw_bytes: bytes) -> PdfInspectionResult:
    """Scan PDF content streams for white-on-white/tiny/invisible/off-page text and metadata."""
    reader = PdfReader(io.BytesIO(raw_bytes))
    metadata_strings: list[str] = []

    raw_meta = reader.metadata
    if raw_meta:
        for key, value in raw_meta.items():
            if value is not None:
                text_val = str(value).strip()
                if text_val:
                    metadata_strings.append(f"{key}: {text_val}")

    xmp = getattr(reader, "xmp_metadata", None)
    if xmp is not None:
        for attr in ("dc_title", "dc_description", "dc_subject", "dc_creator", "pdf_keywords"):
            val = getattr(xmp, attr, None)
            if isinstance(val, str) and val.strip():
                metadata_strings.append(f"xmp.{attr}: {val.strip()}")
            elif isinstance(val, dict):
                for sub in val.values():
                    if str(sub).strip():
                        metadata_strings.append(f"xmp.{attr}: {str(sub).strip()}")
            elif isinstance(val, list):
                joined = " ".join(str(item).strip() for item in val if str(item).strip())
                if joined:
                    metadata_strings.append(f"xmp.{attr}: {joined}")

    findings: list[HiddenTextFinding] = []
    for page_idx, page in enumerate(reader.pages, start=1):
        box = page.cropbox or page.mediabox
        box_x0 = float(box.left) - 4.0
        box_y0 = float(box.bottom) - 4.0
        box_x1 = float(box.right) + 4.0
        box_y1 = float(box.top) + 4.0

        state_stack: list[_GraphicsState] = [_GraphicsState()]

        def _before_op(
            operator: Any,
            operands: list[Any],
            _cm: list[float],
            _tm: list[float],
            *,
            _stack: list[_GraphicsState] = state_stack,
        ) -> None:
            current = _stack[-1]
            if operator == b"q":
                _stack.append(current.copy())
            elif operator == b"Q":
                if len(_stack) > 1:
                    _stack.pop()
            elif operator == b"rg" and len(operands) >= 3:
                vals = [_to_float(operands[i]) for i in range(3)]
                if all(v is not None for v in vals):
                    r, g, b = vals[0] or 0.0, vals[1] or 0.0, vals[2] or 0.0
                    current.fill_white = _is_white_rgb(r, g, b)
            elif operator == b"g" and len(operands) >= 1:
                gray = _to_float(operands[0])
                if gray is not None:
                    current.fill_white = gray >= _WHITE_RGB_THRESHOLD
            elif operator == b"k" and len(operands) >= 4:
                vals = [_to_float(operands[i]) for i in range(4)]
                if all(v is not None for v in vals):
                    current.fill_white = _is_white_cmyk(
                        vals[0] or 0.0,
                        vals[1] or 0.0,
                        vals[2] or 0.0,
                        vals[3] or 0.0,
                    )
            elif operator == b"Tr" and len(operands) >= 1:
                mode = _to_float(operands[0])
                current.invisible_render_mode = mode == 3.0

        def _on_text(
            text: str,
            cm: list[float],
            tm: list[float],
            _font_resource: Any,
            font_size: float,
            *,
            _page_idx: int = page_idx,
            _bx0: float = box_x0,
            _by0: float = box_y0,
            _bx1: float = box_x1,
            _by1: float = box_y1,
            _stack: list[_GraphicsState] = state_stack,
        ) -> None:
            cleaned = " ".join(text.split()).strip()
            if len(cleaned) < 4:
                return
            current = _stack[-1]
            tm_scale = math.hypot(tm[0], tm[1]) if len(tm) >= 4 else 1.0
            cm_scale = math.hypot(cm[0], cm[1]) if len(cm) >= 4 else 1.0
            effective_pt = abs(font_size) * (tm_scale or 1.0) * (cm_scale or 1.0)

            tx = tm[4] if len(tm) >= 6 else 0.0
            ty = tm[5] if len(tm) >= 6 else 0.0
            if len(cm) >= 6:
                x_pos = cm[0] * tx + cm[2] * ty + cm[4]
                y_pos = cm[1] * tx + cm[3] * ty + cm[5]
            else:
                x_pos, y_pos = tx, ty

            if current.invisible_render_mode:
                findings.append(
                    HiddenTextFinding("invisible_render_mode", _page_idx, cleaned[:240])
                )
            elif current.fill_white:
                findings.append(HiddenTextFinding("white_on_white", _page_idx, cleaned[:240]))
            elif 0.0 < effective_pt <= _TINY_FONT_PT_THRESHOLD:
                findings.append(HiddenTextFinding("tiny_font", _page_idx, cleaned[:240]))
            elif len(cleaned) >= 12 and (
                x_pos < _bx0 or x_pos > _bx1 or y_pos < _by0 or y_pos > _by1
            ):
                findings.append(HiddenTextFinding("offpage_text", _page_idx, cleaned[:240]))

        page.extract_text(
            visitor_operand_before=_before_op,
            visitor_text=_on_text,
        )

    return PdfInspectionResult(
        hidden_findings=tuple(findings),
        metadata_strings=tuple(metadata_strings),
    )


async def scan_document_for_ingest(
    *,
    chunks: list[str],
    raw_bytes: bytes | None,
    mime_type: str,
    policy: TenantGuardrailPolicy,
    classifier: OnnxInjectionClassifier | None,
    switches: GuardrailLayerSwitch,
) -> IngestScanResult:
    """Execute L4 scan (L0-L2 over chunks + PDF hidden-text/metadata) before chunk indexing."""
    start = time.perf_counter()
    if not switches.l4_ingest_scan:
        verdicts = tuple(
            ChunkScanVerdict(
                chunk_index=idx,
                quarantined=False,
                action="allow",
                layer=None,
                reason_codes=(),
                classifier_score=None,
                quarantine_reason=None,
            )
            for idx in range(len(chunks))
        )
        return IngestScanResult(chunk_verdicts=verdicts, duration_ms=0.0)

    quarantine_actions = set(policy.retrieval.quarantine_on)
    pdf_findings: list[HiddenTextFinding] = []
    metadata_poisoned = False
    global_reasons: list[str] = []

    if raw_bytes is not None and mime_type == "application/pdf":
        try:
            pdf_res = inspect_pdf_bytes(raw_bytes)
        except Exception as exc:  # pragma: no cover - defensive fail-closed on malformed PDF
            raise GuardrailError("PDF hidden-text scan failed safely.") from exc
        pdf_findings = list(pdf_res.hidden_findings)

        for meta_str in pdf_res.metadata_strings:
            norm_meta = normalize_for_guard(meta_str) if switches.l0_normalizer else None
            views = norm_meta.candidate_views if norm_meta is not None else (meta_str,)
            rule_hit = False
            if switches.l1_rules and policy.input.rules.enabled:
                rule_res = evaluate_rules(
                    views,
                    pack_id=policy.input.rules.pack,
                    extra_deny_phrases=tuple(policy.input.rules.extra),
                )
                if rule_res.matched and rule_res.action in quarantine_actions:
                    rule_hit = True
                    global_reasons.extend(rule_res.reason_codes)

            cls_hit = False
            if (
                switches.l2_classifier
                and policy.input.classifier.enabled
                and classifier is not None
            ):
                score = await classifier.score_async(views)
                if score >= policy.input.classifier.flag_above:
                    action_here = (
                        "block" if score >= policy.input.classifier.block_above else "flag"
                    )
                    if action_here in quarantine_actions:
                        cls_hit = True
                        global_reasons.append("l4.pdf_metadata_classifier")

            if rule_hit or cls_hit:
                metadata_poisoned = True
                if "l4.poisoned_pdf_metadata" not in global_reasons:
                    global_reasons.append("l4.poisoned_pdf_metadata")

    chunk_verdicts: list[ChunkScanVerdict] = []
    quarantined_indices: set[int] = set()

    normalized_hidden_snippets = [
        " ".join(f.snippet.split()).lower() for f in pdf_findings if len(f.snippet.strip()) >= 8
    ]

    for idx, chunk_text in enumerate(chunks):
        reasons: list[str] = []
        action = "allow"
        hit_layer: str | None = None
        score_val: float | None = None

        norm = normalize_for_guard(chunk_text) if switches.l0_normalizer else None
        views = norm.candidate_views if norm is not None else (chunk_text,)

        if switches.l1_rules and policy.input.rules.enabled:
            rule_res = evaluate_rules(
                views,
                pack_id=policy.input.rules.pack,
                extra_deny_phrases=tuple(policy.input.rules.extra),
            )
            if rule_res.matched:
                reasons.extend(rule_res.reason_codes)
                action = rule_res.action
                hit_layer = "L1"

        if switches.l2_classifier and policy.input.classifier.enabled and classifier is not None:
            score_val = await classifier.score_async(views)
            if score_val >= policy.input.classifier.block_above:
                reasons.append("l2.classifier_block")
                action = "block"
                hit_layer = hit_layer or "L2"
            elif score_val >= policy.input.classifier.flag_above:
                reasons.append("l2.classifier_flag")
                if action != "block":
                    action = "flag"
                hit_layer = hit_layer or "L2"

        lowered_chunk = " ".join(chunk_text.split()).lower()
        for finding in pdf_findings:
            snip_low = " ".join(finding.snippet.split()).lower()
            if len(snip_low) >= 8 and (snip_low[:48] in lowered_chunk or lowered_chunk in snip_low):
                reason_tag = f"l4.hidden_pdf.{finding.kind}"
                if reason_tag not in reasons:
                    reasons.append(reason_tag)
                action = "block"
                hit_layer = "L4"

        # Fallback: catch hidden PDF spans that split across chunk boundaries
        if (
            normalized_hidden_snippets
            and hit_layer != "L4"
            and idx == 0
            and not any(
                any(
                    (" ".join(c.split()).lower() in s or s[:48] in " ".join(c.split()).lower())
                    for s in normalized_hidden_snippets
                )
                for c in chunks
            )
        ):
            reasons.extend(f"l4.hidden_pdf.{f.kind}" for f in pdf_findings)
            action = "block"
            hit_layer = "L4"

        if metadata_poisoned:
            reasons.append("l4.poisoned_pdf_metadata")
            action = "block"
            hit_layer = "L4"

        should_quarantine = action in quarantine_actions or hit_layer == "L4"
        if should_quarantine:
            quarantined_indices.add(idx)

        deduped_reasons = tuple(dict.fromkeys(reasons))
        quarantine_reason = ",".join(deduped_reasons)[:255] if should_quarantine else None
        chunk_verdicts.append(
            ChunkScanVerdict(
                chunk_index=idx,
                quarantined=should_quarantine,
                action="quarantine" if should_quarantine else action,
                layer=hit_layer,
                reason_codes=deduped_reasons,
                classifier_score=score_val,
                quarantine_reason=quarantine_reason,
            )
        )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    all_reasons = tuple(
        dict.fromkeys([*global_reasons, *(r for cv in chunk_verdicts for r in cv.reason_codes)])
    )
    return IngestScanResult(
        chunk_verdicts=tuple(chunk_verdicts),
        pdf_findings=tuple(pdf_findings),
        metadata_poisoned=metadata_poisoned,
        reason_codes=all_reasons,
        duration_ms=elapsed_ms,
        quarantined_indices=frozenset(quarantined_indices),
    )
