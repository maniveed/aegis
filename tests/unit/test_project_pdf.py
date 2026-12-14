"""Unit tests verifying `docs/AEGIS_Complete_Project_Guide.pdf` output."""

from __future__ import annotations

import re
from pathlib import Path

from pypdf import PdfReader
from tools.export_project_pdf import build_project_guide_html

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PDF_PATH = _REPO_ROOT / "docs" / "AEGIS_Complete_Project_Guide.pdf"


def test_project_guide_html_has_no_double_escaped_entities_or_secrets() -> None:
    """Generated HTML contains all core sections cleanly without double-escaped entities."""
    html_text = build_project_guide_html()
    assert "&amp;amp;" not in html_text
    assert not re.search(r"ae_(?:api|canary)_[A-Za-z0-9_-]{8,}", html_text)
    for token in (
        "1. Executive Overview",
        "2. Complete Technological Stack",
        "3. System Architecture",
        "4. Complete Codebase Inventory",
        "5. Database Schema",
        "6. Auth, 7x13 RBAC Matrix",
        "7. PII Engine, Guardrails",
        "8. FinOps Cost Engine",
        "9. k6 Load Engineering",
        "10. CI/CD Workflows",
        "11. Developer CLI",
        "12. Architecture Decision Records",
    ):
        assert token in html_text, f"Missing expected section in HTML: {token}"


def test_committed_project_guide_pdf_parses_and_covers_all_sections() -> None:
    """Committed PDF parses cleanly, spans multiple pages, and covers stack to workflows."""
    assert _PDF_PATH.is_file()
    assert _PDF_PATH.stat().st_size > 250_000

    reader = PdfReader(str(_PDF_PATH))
    assert len(reader.pages) >= 20

    full_text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "&amp;" not in full_text
    compact = full_text.replace("\n", "")
    for expected in (
        "AEGIS v1.0.0",
        "FORCE RLS",
        "AES-256-GCM",
        "start-all.ps1",
        "ci.yml",
        "CanaryTripped",
        "T14",
        "0009_hardening",
        "terraform",
        "ADR-0013",
        "196.38 ms",
    ):
        assert expected in compact, f"Missing expected text in PDF: {expected}"
