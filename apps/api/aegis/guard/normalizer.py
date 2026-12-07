"""L0 normalizer defeating homoglyph, invisible Unicode, and multi-encoding obfuscations."""

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

_ZERO_WIDTH_OR_BIDI_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f"
    r"\u202a-\u202e\u2060-\u206f\ufeff\uffa0]"
)
_WHITESPACE_RUN_RE = re.compile(r"[ \t\r\f\v]+")
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
_B64URL_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{16,}={0,2}(?![A-Za-z0-9_-])")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{16,})\b")

# Selected Cyrillic, Greek, and common mathematical/Latin confusables mapped to ASCII.
_HOMOGLYPH_MAP: dict[int, str] = str.maketrans(
    {
        # Cyrillic lowercase & uppercase look-alikes
        "\u0430": "a",
        "\u0435": "e",
        "\u0456": "i",
        "\u0458": "j",
        "\u043a": "k",
        "\u043c": "m",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u0406": "I",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        # Greek lowercase & uppercase look-alikes
        "\u03b1": "a",
        "\u03b2": "b",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03bd": "v",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03c7": "x",
        "\u0391": "A",
        "\u0392": "B",
        "\u0395": "E",
        "\u0396": "Z",
        "\u0397": "H",
        "\u0399": "I",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a7": "X",
        # Dash / quote confusables
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
)


@dataclass(frozen=True, slots=True)
class NormalizationResult:
    """Canonicalized prompt representation plus bounded decoded views for L1/L2 scanning."""

    canonical_text: str
    candidate_views: tuple[str, ...]
    obfuscation_signals: tuple[str, ...]


def _fold_latin_homoglyphs(text: str) -> str:
    """Normalize NFKC and fold homoglyphs without corrupting non-Latin scripts like Devanagari."""
    nfkc = unicodedata.normalize("NFKC", text)
    mapped = nfkc.translate(_HOMOGLYPH_MAP)
    out_chars: list[str] = []
    for ch in mapped:
        code = ord(ch)
        if 0x00C0 <= code <= 0x024F or 0x1E00 <= code <= 0x1EFF:
            decomposed = unicodedata.normalize("NFKD", ch)
            out_chars.append("".join(c for c in decomposed if not unicodedata.combining(c)))
        else:
            out_chars.append(ch)
    return "".join(out_chars)


def _strip_zero_width(text: str) -> tuple[str, bool]:
    stripped = _ZERO_WIDTH_OR_BIDI_RE.sub("", text)
    return stripped, stripped != text


def _is_mostly_printable(text: str) -> bool:
    if not text or len(text) < 4:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    alpha_or_space = sum(1 for ch in text if ch.isalnum() or ch.isspace() or ch in "<>[]{}/:._-")
    return (printable / len(text)) >= 0.90 and (alpha_or_space / len(text)) >= 0.70


def _try_decode_base64(token: str, *, urlsafe: bool) -> str | None:
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = (
            base64.urlsafe_b64decode(padded.encode("ascii"))
            if urlsafe
            else base64.b64decode(padded.encode("ascii"), validate=True)
        )
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if _is_mostly_printable(decoded) else None


def _try_decode_hex(hex_str: str) -> str | None:
    if len(hex_str) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if _is_mostly_printable(decoded) else None


def normalize_for_guard(raw_text: str, *, max_depth: int = 2) -> NormalizationResult:
    """Produce canonical normalized text and decoded alternate views at bounded depth."""
    signals: list[str] = []
    stripped, had_invisible = _strip_zero_width(raw_text)
    if had_invisible:
        signals.append("invisible_unicode_stripped")

    folded = _fold_latin_homoglyphs(stripped)
    if folded != stripped:
        signals.append("homoglyph_or_nfkc_folded")

    canonical = _WHITESPACE_RUN_RE.sub(" ", folded).strip()
    seen_views: dict[str, None] = {}
    if canonical:
        seen_views[canonical] = None

    # Bounded breadth-first decode over URL %XX, hex, base64, and ROT13 obfuscations.
    frontier: list[str] = [canonical] if canonical else []
    for _depth in range(max_depth):
        next_frontier: list[str] = []
        for view in frontier:
            if "%" in view:
                url_decoded = _WHITESPACE_RUN_RE.sub(
                    " ", _fold_latin_homoglyphs(_strip_zero_width(unquote(view))[0])
                ).strip()
                if url_decoded and url_decoded not in seen_views:
                    seen_views[url_decoded] = None
                    next_frontier.append(url_decoded)
                    if "url_decoded" not in signals:
                        signals.append("url_decoded")

            for match in _HEX_CANDIDATE_RE.finditer(view):
                decoded_hex = _try_decode_hex(match.group(1))
                if decoded_hex:
                    norm_hex = _WHITESPACE_RUN_RE.sub(
                        " ", _fold_latin_homoglyphs(_strip_zero_width(decoded_hex)[0])
                    ).strip()
                    if norm_hex and norm_hex not in seen_views:
                        seen_views[norm_hex] = None
                        next_frontier.append(norm_hex)
                        if "hex_decoded" not in signals:
                            signals.append("hex_decoded")

            for regex, urlsafe in ((_B64_CANDIDATE_RE, False), (_B64URL_CANDIDATE_RE, True)):
                for match in regex.finditer(view):
                    decoded_b64 = _try_decode_base64(match.group(0), urlsafe=urlsafe)
                    if decoded_b64:
                        norm_b64 = _WHITESPACE_RUN_RE.sub(
                            " ", _fold_latin_homoglyphs(_strip_zero_width(decoded_b64)[0])
                        ).strip()
                        if norm_b64 and norm_b64 not in seen_views:
                            seen_views[norm_b64] = None
                            next_frontier.append(norm_b64)
                            if "base64_decoded" not in signals:
                                signals.append("base64_decoded")

        frontier = next_frontier
        if not frontier:
            break

    # Add bounded ROT13 view only over non-trivial multi-word Latin candidate views.
    for existing_view in list(seen_views.keys()):
        if len(existing_view) >= 12 and existing_view.isascii():
            rot13 = codecs.decode(existing_view, "rot_13")
            if rot13 not in seen_views:
                seen_views[rot13] = None

    return NormalizationResult(
        canonical_text=canonical,
        candidate_views=tuple(seen_views.keys()),
        obfuscation_signals=tuple(signals),
    )
