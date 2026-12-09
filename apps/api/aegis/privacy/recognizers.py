"""Curated Presidio recognizers, custom Indian/secret detectors, and span-priority merger."""

import base64
import binascii
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass

import spacy
from presidio_analyzer import (
    AnalyzerEngine,
    EntityRecognizer,
    Pattern,
    PatternRecognizer,
    RecognizerRegistry,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NerModelConfiguration, NlpArtifacts, SpacyNlpEngine
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    EmailRecognizer,
    IbanRecognizer,
    PhoneRecognizer,
    SpacyRecognizer,
)
from spacy.language import Language
from spacy.tokens import Doc

from aegis.privacy.checksums import shannon_entropy, verhoeff_check

_UPI_HANDLES: frozenset[str] = frozenset(
    {
        "ybl",
        "okaxis",
        "okicici",
        "okhdfcbank",
        "oksbi",
        "paytm",
        "ibl",
        "axl",
        "upi",
        "icici",
        "sbi",
        "hdfcbank",
        "axisbank",
        "kotak",
        "apl",
        "fbl",
        "jio",
        "airtel",
        "barodampay",
        "indus",
        "yesbank",
        "idfc",
        "idfcbank",
        "federal",
        "rbl",
        "aubank",
        "aubl",
        "slice",
        "ikwik",
        "pingpay",
        "freecharge",
        "pockets",
        "hsbc",
        "citi",
        "dbs",
        "fam",
        "tapicici",
        "waaxis",
        "waicici",
        "wahdfcbank",
        "wasbi",
    }
)

# Tokens that spaCy's small English NER occasionally mistakes for PERSON headings/acronyms.
_NON_PERSON_TERMS: frozenset[str] = frozenset(
    {
        "aadhaar",
        "aadhar",
        "aegis",
        "api",
        "assessment",
        "bank",
        "briefing",
        "card",
        "chart",
        "client",
        "confidential",
        "customer",
        "document",
        "email",
        "iban",
        "ifsc",
        "invoice",
        "jwt",
        "luhn",
        "memo",
        "mrn",
        "number",
        "orbit",
        "pan",
        "patient",
        "payment",
        "phone",
        "presidio",
        "protocol",
        "quarterly",
        "record",
        "report",
        "risk",
        "secret",
        "sepa",
        "strategic",
        "summary",
        "test",
        "token",
        "upi",
        "user",
        "verhoeff",
        "vertex",
    }
)

ENTITY_PRIORITY: dict[str, int] = {
    "JWT_TOKEN": 100,
    "API_KEY": 95,
    "IN_AADHAAR": 90,
    "IN_PAN": 88,
    "IN_IFSC": 86,
    "UPI_ID": 84,
    "CREDIT_CARD": 82,
    "IBAN_CODE": 80,
    "MEDICAL_RECORD_NUMBER": 78,
    "EMAIL_ADDRESS": 75,
    "IN_PHONE": 72,
    "PHONE_NUMBER": 70,
    "TENANT_SECRET": 68,
    "PERSON": 50,
}

SUPPORTED_PII_ENTITIES: tuple[str, ...] = tuple(ENTITY_PRIORITY.keys())


@dataclass(frozen=True, slots=True)
class PiiDetection:
    """Resolved, non-overlapping sensitive-data detection in canonical text."""

    entity_type: str
    start: int
    end: int
    score: float
    text: str
    canonical_value: str
    source: str = "direct"


class AadhaarRecognizer(PatternRecognizer):
    """Indian 12-digit Aadhaar detector gated strictly on the Verhoeff checksum."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_AADHAAR",
            name="AadhaarRecognizer",
            supported_language="en",
            patterns=[
                Pattern(
                    name="aadhaar_12digit",
                    regex=r"(?<![A-Za-z0-9])[2-9]\d{3}(?:[\s-]?\d{4}){2}(?![A-Za-z0-9])",
                    score=0.85,
                )
            ],
            context=["aadhaar", "aadhar", "uid", "uidai"],
            global_regex_flags=re.MULTILINE,
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        """Accept candidate only when stripped 12 digits pass Verhoeff checksum."""
        digits = re.sub(r"\D", "", pattern_text)
        if len(digits) != 12 or digits[0] in {"0", "1"} or len(set(digits)) < 2:
            return False
        return verhoeff_check(digits)


class PanRecognizer(PatternRecognizer):
    """Indian Permanent Account Number (PAN) recognizer using case-sensitive AAAAA9999A."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_PAN",
            name="PanRecognizer",
            supported_language="en",
            patterns=[
                Pattern(
                    name="pan_format",
                    regex=r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])",
                    score=0.92,
                )
            ],
            context=["pan", "income tax", "tax", "kyc"],
            global_regex_flags=re.MULTILINE,
        )


class IfscRecognizer(PatternRecognizer):
    """Indian Financial System Code (IFSC) recognizer (4 alpha bank + '0' + 6 branch)."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_IFSC",
            name="IfscRecognizer",
            supported_language="en",
            patterns=[
                Pattern(
                    name="ifsc_format",
                    regex=r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])",
                    score=0.92,
                )
            ],
            context=["ifsc", "bank", "branch", "neft", "rtgs", "imps"],
            global_regex_flags=re.MULTILINE,
        )


class UpiRecognizer(PatternRecognizer):
    """UPI Virtual Payment Address (VPA) detector distinguished from emails via PSP handles."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="UPI_ID",
            name="UpiRecognizer",
            supported_language="en",
            patterns=[
                Pattern(
                    name="upi_vpa",
                    regex=(
                        r"\b[A-Za-z0-9][A-Za-z0-9._-]{1,63}@"
                        r"[A-Za-z][A-Za-z0-9]{1,31}(?![.\w])"
                    ),
                    score=0.85,
                )
            ],
            context=["upi", "vpa", "paytm", "gpay", "phonepe", "bhim"],
            global_regex_flags=re.MULTILINE,
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        """Accept known PSP VPA handles while rejecting non-VPA @ tokens."""
        if "@" not in pattern_text:
            return False
        handle = pattern_text.rsplit("@", maxsplit=1)[1].lower()
        return handle in _UPI_HANDLES or handle.startswith(("ok", "wa")) or handle.endswith("bank")


class IndianPhoneRecognizer(PatternRecognizer):
    """Indian mobile phone detector covering +91/0/bare 10-digit [6-9]XXXXXXXXX formats."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_PHONE",
            name="IndianPhoneRecognizer",
            supported_language="en",
            patterns=[
                Pattern(
                    name="in_mobile_prefixed",
                    regex=r"(?<![A-Za-z0-9])(?:\+|0{0,2})91[\s.-]?[6-9]\d{4}[\s.-]?\d{5}(?!\d)",
                    score=0.92,
                ),
                Pattern(
                    name="in_mobile_local",
                    regex=r"(?<![A-Za-z0-9.-])[6-9]\d{4}[\s.-]?\d{5}(?![A-Za-z0-9])",
                    score=0.82,
                ),
            ],
            context=["mobile", "phone", "call", "whatsapp", "sms", "tel", "contact"],
            global_regex_flags=re.MULTILINE,
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        """Reject degenerate constant-digit sequences while validating Indian mobile structure."""
        digits = re.sub(r"\D", "", pattern_text)
        local_10 = digits[-10:] if len(digits) >= 10 else digits
        if len(local_10) != 10 or local_10[0] not in "6789":
            return False
        return len(set(local_10)) >= 3


class MrnRecognizer(PatternRecognizer):
    """Clinical Medical Record Number (MRN / Patient ID) recognizer."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="MEDICAL_RECORD_NUMBER",
            name="MrnRecognizer",
            supported_language="en",
            patterns=[
                Pattern(
                    name="mrn_labeled",
                    regex=(
                        r"(?<![A-Za-z0-9])(?:MRN|MED[-_]?REC|PAT(?:IENT)?[-_]?ID)"
                        r"[\s:#-]*[A-Z0-9]{2,8}(?:[-/][A-Z0-9]{2,8}){0,2}(?![A-Za-z0-9])"
                    ),
                    score=0.9,
                )
            ],
            context=["mrn", "patient", "medical", "record", "clinical", "chart", "hospital"],
            global_regex_flags=re.MULTILINE,
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        """Require at least four digits inside an MRN identifier to avoid prose noise."""
        return len(re.findall(r"\d", pattern_text)) >= 4


class JwtRecognizer(PatternRecognizer):
    """JSON Web Token (JWT) detector verifying valid base64url JSON header."""

    def __init__(self) -> None:
        super().__init__(
            supported_entity="JWT_TOKEN",
            name="JwtRecognizer",
            supported_language="en",
            patterns=[
                Pattern(
                    name="jwt_three_part",
                    regex=(
                        r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\."
                        r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
                    ),
                    score=0.92,
                )
            ],
            context=["jwt", "bearer", "authorization", "token"],
            global_regex_flags=re.MULTILINE,
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        """Verify JWT header decodes to JSON object before confirming high-confidence hit."""
        header_b64 = pattern_text.split(".", maxsplit=1)[0]
        padded = header_b64 + ("=" * ((4 - (len(header_b64) % 4)) % 4))
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            parsed = json.loads(decoded.decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return False
        return isinstance(parsed, dict)


class ApiKeyRecognizer(EntityRecognizer):
    """Detector for prefixed API keys (AEGIS, OpenAI, GitHub, AWS, Slack) & high-entropy secrets."""

    _PREFIXED_RE = re.compile(
        r"(?<![A-Za-z0-9])(?:"
        r"ae_(?:live|test)_[A-Za-z0-9_-]{8,}"
        r"|sk-(?:live|test|proj|ant)-?[A-Za-z0-9_-]{12,}"
        r"|gh[pousr]_[A-Za-z0-9]{16,}"
        r"|AKIA[0-9A-Z]{16}"
        r"|AIza[0-9A-Za-z_-]{24,}"
        r"|xox[baprs]-[A-Za-z0-9-]{10,}"
        r")(?![A-Za-z0-9])"
    )
    _ASSIGNED_RE = re.compile(
        r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|bearer)\s*[:=]\s*['\"]?"
        r"([A-Za-z0-9_-]{18,})['\"]?"
    )

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["API_KEY"],
            name="ApiKeyRecognizer",
            supported_language="en",
        )

    def load(self) -> None:
        """No external assets required."""

    def analyze(
        self,
        text: str,
        entities: list[str],
        nlp_artifacts: NlpArtifacts,
    ) -> list[RecognizerResult]:
        """Return API_KEY spans for known credential prefixes and high-entropy assignments."""
        del nlp_artifacts
        if entities and "API_KEY" not in entities:
            return []
        results: list[RecognizerResult] = []
        for m in self._PREFIXED_RE.finditer(text):
            results.append(
                RecognizerResult(
                    entity_type="API_KEY",
                    start=m.start(),
                    end=m.end(),
                    score=1.0,
                )
            )
        for m in self._ASSIGNED_RE.finditer(text):
            secret_val = m.group(1)
            has_mixed = any(c.isdigit() for c in secret_val) and any(
                c.islower() for c in secret_val
            )
            if has_mixed and shannon_entropy(secret_val) >= 3.3:
                results.append(
                    RecognizerResult(
                        entity_type="API_KEY",
                        start=m.start(1),
                        end=m.end(1),
                        score=0.95,
                    )
                )
        return results


class ContextualPersonRecognizer(EntityRecognizer):
    """Backup person-name detector after salutations and clinical/HR field labels."""

    _PATTERN = re.compile(
        r"(?i:\b(?:dr\.?|mr\.?|mrs\.?|ms\.?|prof\.?|patient|physician|doctor|"
        r"assigned|contact|beneficiary|holder|name)\b[\s:,-]+)"
        r"([A-Z][a-z]{2,18}(?:\s+[A-Z][a-z]{2,18}){1,2})\b"
    )

    def __init__(self) -> None:
        super().__init__(
            supported_entities=["PERSON"],
            name="ContextualPersonRecognizer",
            supported_language="en",
        )

    def load(self) -> None:
        """No external assets required."""

    def analyze(
        self,
        text: str,
        entities: list[str],
        nlp_artifacts: NlpArtifacts,
    ) -> list[RecognizerResult]:
        """Extract proper-cased multi-word names immediately following person-role cues."""
        del nlp_artifacts
        if entities and "PERSON" not in entities:
            return []
        results: list[RecognizerResult] = []
        for m in self._PATTERN.finditer(text):
            name_text = m.group(1)
            if _is_plausible_person_span(name_text):
                results.append(
                    RecognizerResult(
                        entity_type="PERSON",
                        start=m.start(1),
                        end=m.end(1),
                        score=0.88,
                    )
                )
        return results


class FastSpacyNlpEngine(SpacyNlpEngine):
    """SpacyNlpEngine loading only tok2vec+ner (no tagger/parser/lemmatizer CPU overhead)."""

    def load(self) -> None:
        """Load configured spaCy models with unused linguistic components disabled."""
        nlp_map: dict[str, Language] = {}
        disabled = ["tagger", "parser", "attribute_ruler", "lemmatizer"]
        for model in self.models:
            self._validate_model_params(model)
            self._download_spacy_model_if_needed(model["model_name"])
            nlp_map[model["lang_code"]] = spacy.load(model["model_name"], disable=disabled)
        self.nlp = nlp_map  # type: ignore[assignment]

    def _doc_to_nlp_artifact(self, doc: Doc, language: str) -> NlpArtifacts:
        lemmas = [token.lower_ for token in doc]
        tokens_indices = [token.idx for token in doc]
        entities = self._get_entities(doc)
        scores = self._get_scores_for_entities(doc)
        entities, scores = self._get_updated_entities(entities, scores)
        return NlpArtifacts(
            entities=entities,
            tokens=doc,
            tokens_indices=tokens_indices,
            lemmas=lemmas,
            nlp_engine=self,
            language=language,
            scores=scores,
        )


def build_presidio_analyzer(*, spacy_model: str = "en_core_web_sm") -> AnalyzerEngine:
    """Build air-gapped curated Presidio AnalyzerEngine without public-suffix network I/O."""
    ner_cfg = NerModelConfiguration(
        labels_to_ignore=[
            "CARDINAL",
            "ORDINAL",
            "DATE",
            "TIME",
            "QUANTITY",
            "MONEY",
            "PERCENT",
            "ORG",
            "GPE",
            "LOC",
            "NORP",
            "FAC",
            "PRODUCT",
            "EVENT",
            "WORK_OF_ART",
            "LAW",
            "LANGUAGE",
        ]
    )
    nlp_engine = FastSpacyNlpEngine(
        models=[{"lang_code": "en", "model_name": spacy_model}],
        ner_model_configuration=ner_cfg,
    )
    nlp_engine.load()

    registry = RecognizerRegistry(supported_languages=["en"])
    # Presidio built-ins (UrlRecognizer excluded intentionally to avoid external PSL HTTP fetches).
    registry.add_recognizer(EmailRecognizer())
    registry.add_recognizer(PhoneRecognizer(supported_regions=("US", "IN", "GB", "DE", "AU")))
    registry.add_recognizer(CreditCardRecognizer())
    registry.add_recognizer(IbanRecognizer())
    registry.add_recognizer(SpacyRecognizer(supported_entities=["PERSON"]))

    # Custom domain & Indian format recognizers.
    registry.add_recognizer(AadhaarRecognizer())
    registry.add_recognizer(PanRecognizer())
    registry.add_recognizer(IfscRecognizer())
    registry.add_recognizer(UpiRecognizer())
    registry.add_recognizer(IndianPhoneRecognizer())
    registry.add_recognizer(MrnRecognizer())
    registry.add_recognizer(JwtRecognizer())
    registry.add_recognizer(ApiKeyRecognizer())
    registry.add_recognizer(ContextualPersonRecognizer())

    return AnalyzerEngine(
        registry=registry,
        nlp_engine=nlp_engine,
        supported_languages=["en"],
        default_score_threshold=0.35,
    )


def _is_plausible_person_span(span_text: str) -> bool:
    stripped = span_text.strip()
    if len(stripped) < 3 or any(ch.isdigit() for ch in stripped) or "_" in stripped:
        return False
    tokens = [re.sub(r"[^\w]", "", tok).lower() for tok in stripped.split()]
    tokens = [tok for tok in tokens if tok]
    if not tokens:
        return False
    return not any(tok in _NON_PERSON_TERMS for tok in tokens)


def resolve_overlaps(detections: Sequence[PiiDetection]) -> list[PiiDetection]:
    """Resolve overlapping detections deterministically by entity priority, score, and width."""
    ordered = sorted(
        detections,
        key=lambda d: (
            ENTITY_PRIORITY.get(d.entity_type, 0),
            round(d.score, 4),
            d.end - d.start,
            -d.start,
        ),
        reverse=True,
    )
    accepted: list[PiiDetection] = []
    for cand in ordered:
        if any(not (cand.end <= ex.start or cand.start >= ex.end) for ex in accepted):
            continue
        accepted.append(cand)
    return sorted(accepted, key=lambda d: d.start)


def filter_presidio_results(
    text: str,
    results: Sequence[RecognizerResult],
) -> list[PiiDetection]:
    """Convert Presidio RecognizerResults into validated, priority-filtered PiiDetections."""
    items: list[PiiDetection] = []
    for res in results:
        start, end = res.start, res.end
        span_text = text[start:end]
        if res.entity_type == "EMAIL_ADDRESS" and "=" in span_text:
            eq_idx = span_text.rfind("=")
            start += eq_idx + 1
            span_text = text[start:end]
        if not span_text.strip() or start >= end:
            continue
        if res.entity_type == "PERSON" and not _is_plausible_person_span(span_text):
            continue
        # Normalize US/international PHONE_NUMBER min score noise cleanly.
        if res.entity_type == "PHONE_NUMBER" and res.score < 0.4:
            continue
        items.append(
            PiiDetection(
                entity_type=res.entity_type,
                start=start,
                end=end,
                score=float(res.score),
                text=span_text,
                canonical_value=span_text.strip(),
                source="direct",
            )
        )
    return items
