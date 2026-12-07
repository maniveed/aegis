"""Document format validation and plaintext extraction for TXT, MD, PDF, and DOCX uploads."""

import io
from dataclasses import dataclass
from pathlib import Path

from docx import Document as DocxDocument
from pypdf import PdfReader

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".txt", ".md", ".pdf", ".docx"})
_MIME_BY_EXT: dict[str, str] = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}
_EXT_BY_MIME: dict[str, str] = {
    "text/plain": ".txt",
    "text/markdown": ".md",
    "application/pdf": ".pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
}


class DocumentParseError(Exception):
    """Raised when an uploaded document violates limits, type allow-list, or fails parsing."""

    def __init__(self, *, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class ParsedDocument:
    """Validated plaintext and normalized content type extracted from raw upload bytes."""

    text: str
    mime_type: str
    extension: str


def resolve_extension_and_mime(
    *,
    filename: str | None,
    content_type: str | None,
) -> tuple[str, str]:
    """Validate file extension and MIME type against the strict allow-list."""
    ext = Path(filename).suffix.lower() if filename else ""
    normalized_mime = (content_type or "").split(";", maxsplit=1)[0].strip().lower()

    if ext and ext in SUPPORTED_EXTENSIONS:
        return ext, _MIME_BY_EXT[ext]
    if not ext and normalized_mime in _EXT_BY_MIME:
        mapped_ext = _EXT_BY_MIME[normalized_mime]
        return mapped_ext, _MIME_BY_EXT[mapped_ext]

    raise DocumentParseError(
        code="unsupported_file_type",
        detail="Only .txt, .md, .pdf, and .docx documents are supported.",
    )


def parse_document_bytes(
    *,
    raw_bytes: bytes,
    filename: str | None,
    content_type: str | None,
    max_bytes: int,
) -> ParsedDocument:
    """Enforce upload size/type rules and extract normalized UTF-8 text."""
    if not raw_bytes:
        raise DocumentParseError(code="empty_document", detail="Uploaded document is empty.")
    if len(raw_bytes) > max_bytes:
        raise DocumentParseError(
            code="file_too_large",
            detail=f"Document exceeds maximum allowed upload size of {max_bytes} bytes.",
        )

    ext, canonical_mime = resolve_extension_and_mime(filename=filename, content_type=content_type)

    if ext in {".txt", ".md"}:
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DocumentParseError(
                code="corrupt_document",
                detail="Text/Markdown document must be valid UTF-8.",
            ) from exc
    elif ext == ".pdf":
        try:
            reader = PdfReader(io.BytesIO(raw_bytes))
            parts = [(page.extract_text() or "").strip() for page in reader.pages]
            text = "\n\n".join(part for part in parts if part)
        except Exception as exc:
            raise DocumentParseError(
                code="corrupt_document",
                detail="PDF document could not be parsed.",
            ) from exc
    else:  # .docx
        try:
            doc = DocxDocument(io.BytesIO(raw_bytes))
            lines = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
            for table in doc.tables:
                for row in table.rows:
                    cell_text = " ".join(c.text.strip() for c in row.cells if c.text.strip())
                    if cell_text:
                        lines.append(cell_text)
            text = "\n\n".join(lines)
        except Exception as exc:
            raise DocumentParseError(
                code="corrupt_document",
                detail="DOCX document could not be parsed.",
            ) from exc

    cleaned = text.strip()
    if not cleaned:
        raise DocumentParseError(
            code="empty_document",
            detail="No extractable text found inside document.",
        )
    return ParsedDocument(text=cleaned, mime_type=canonical_mime, extension=ext)
