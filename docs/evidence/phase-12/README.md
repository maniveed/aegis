# Phase 12 Evidence - Packaging & Proof (`v1.0.0`)

- **Tag**: `phase-12-done` (`v1.0.0` release pending live CI tag push)
- **ADR**: [`docs/adr/0013-packaging-versioning-and-public-proof-index.md`](../../adr/0013-packaging-versioning-and-public-proof-index.md)

## Implemented Scope

- **Version `1.0.0` & Repository Hygiene**: `pyproject.toml`, `Settings.service_version`, `uv.lock`, [`docs/api/openapi.json`](../../api/openapi.json), `LICENSE` (`MIT`), `.github/CODEOWNERS`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/{bug_report.yml,security_report.md,config.yml}`.
- **Portfolio README, Visuals & Navigation Hubs**: [`README.md`](../../../README.md) with pitch, [`architecture.svg`](../../assets/architecture.svg), Quick Start, verified Claims -> Proof -> Re-Run table, and Known Limitations alongside [`docs/README.md`](../../README.md), [`docs/api/README.md`](../../api/README.md), [`docs/evidence/README.md`](../README.md), and [`docs/interview-and-resume.md`](../../interview-and-resume.md).
- **Five-Moment Demo Verification**: [`tools/seed/demo_walkthrough.py`](../../../tools/seed/demo_walkthrough.py) and [`docs/demo/SCRIPT.md`](../../demo/SCRIPT.md) exercised in [`tests/unit/test_phase_12_packaging.py`](../../../tests/unit/test_phase_12_packaging.py) and [`tests/integration/test_phase_12_demo_walkthrough.py`](../../../tests/integration/test_phase_12_demo_walkthrough.py).
