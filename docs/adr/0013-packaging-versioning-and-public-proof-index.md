# ADR-0013: v1.0.0 Packaging, OSS Hygiene, and Claims-to-Proof CI Enforcement

- **Status**: Accepted
- **Date**: 2026-12-09
- **Deciders**: Platform & Security Engineering

## Context

Phase 12 packages AEGIS for public engineering review and recruiter assessment: semantic version `v1.0.0`, repository licensing and ownership metadata, centralized architecture/API/evidence documentation, interview/resume quantitative summaries, and reproducible multi-tenant demo verification. A common portfolio failure mode is metric drift—numbers written in `README.md` or resume docs diverging silently from committed test outputs, or documentation links breaking after refactors.

## Decisions

1. **MIT License & Semantic Release `v1.0.0`**:
   - Adopt the MIT License (`LICENSE` + PEP 639 metadata in `pyproject.toml`), matching the permissive license allow-list already enforced across third-party dependencies (`tools/check_licenses.py`).
   - Align `pyproject.toml`, `Settings.service_version`, `uv.lock`, and `docs/api/openapi.json` (`make openapi`) at `1.0.0` so `.github/workflows/release.yml` publishes signed `v1.0.0` GHCR images alongside SPDX SBOMs and SLSA v1.0 provenance attestations.
2. **Evidence-Indexed Documentation & CI Truth Checks (`tests/unit/test_phase_12_packaging.py`)**:
   - Index all committed metrics in [`docs/evidence/README.md`](../evidence/README.md) by claim and expose a structured **Claims -> Proof Artifact -> Re-Run Command** table directly in [`README.md`](../../README.md).
   - Enforce programmatically via unit tests that every relative markdown link across `README.md`, `docs/README.md`, `docs/api/README.md`, and `docs/evidence/README.md` resolves to a real committed file, and that key metrics displayed in `README.md` match committed JSON artifacts (`gauntlet/report.json`, `load/report.json`, `phase-11/prover-report.json`).
3. **Reproducible Five-Moment Walkthrough (`tools/seed/demo_walkthrough.py`) vs Local Screen Capture**:
   - Codify the five Phase 12 demo moments (colliding tenants isolated, prompt injection `422`, foreign canary tripwire firing, micro-USD platform cost dashboard breakdown, and `trace_id` OpenMetrics exemplar verification) into an automated secret-free Python verification harness (`tools/seed/demo_walkthrough.py`) verified against live Testcontainers Postgres + Redis in CI (`tests/integration/test_phase_12_demo_walkthrough.py`).
   - Pair the automated harness with a timestamped manual capture script (`docs/demo/SCRIPT.md`) so the user can record the 3-minute browser/Grafana `.mp4` & 60s `.gif` on a Docker-enabled workstation without substituting fabricated synthetic frames.

## Consequences

- Future metric changes from new Gauntlet, Load, or Prover runs require updating both the JSON reports and the linked numbers in `README.md` or CI packaging checks fail immediately.
- OpenAPI version bumps remain coupled to `Settings.service_version` (`make openapi`), verified automatically by `tools/export_openapi.py --check`.
