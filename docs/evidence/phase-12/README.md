# Phase 12 Evidence - Packaging & Proof (`v1.0.0`)

- **Tag**: `phase-12-done` (`v1.0.0` release tag pinned on `ead98a4`; `phase-12-done` tracks HEAD after live demo capture)
- **Implementation Commit**: `ead98a4` (`v1.0.0` packaging, docs index, Claims table, walkthrough, hygiene)
- **ADR**: [`docs/adr/0013-packaging-versioning-and-public-proof-index.md`](../../adr/0013-packaging-versioning-and-public-proof-index.md)

## Implemented Scope

- **Version `1.0.0` & Repository Hygiene**:
  - Updated `pyproject.toml`, `Settings.service_version` (`apps/api/aegis/core/config.py`), `uv.lock`, and [`docs/api/openapi.json`](../../api/openapi.json) (`40` paths, `48` operations) to `1.0.0`.
  - Added [`LICENSE`](../../../LICENSE) (`MIT`), `.github/CODEOWNERS` (`* @maniveed`), `.github/PULL_REQUEST_TEMPLATE.md`, and `.github/ISSUE_TEMPLATE/{bug_report.yml,security_report.md,config.yml}`.
- **Portfolio README, Visuals & Navigation Hubs**:
  - Updated [`README.md`](../../../README.md) with pitch, [`docs/assets/architecture.svg`](../../assets/architecture.svg), Quick Start (`make demo`), quantitative **Claims -> Measured Result -> Committed Proof Artifact -> Re-Run Command** table, phased history (`00`–`12`), and Known Limitations.
  - Added [`docs/README.md`](../../README.md), [`docs/api/README.md`](../../api/README.md), [`docs/evidence/README.md`](../README.md) (evidence indexed by claim), and [`docs/interview-and-resume.md`](../../interview-and-resume.md) (Appendix C resume bullets, Q&A matrix, and Gauntlet write-up).
- **Five-Moment Walkthrough & Packaging Invariants (`tools/seed/demo_walkthrough.py`, `docs/demo/SCRIPT.md`)**:
  - Exercises all 5 Phase 12 demo moments cleanly without logging secrets, PII, or canary tokens: (1) Orbit vs Vertex colliding chats + cross-tenant `404`, (2) prompt injection `422`, (3) foreign canary tripwire `422 l5.foreign_canary_leak`, (4) platform integer micro-USD cost breakdown, and (5) OpenMetrics `TraceID` exemplar & block metrics + `X-Request-ID`.
  - Automated truth and link tests in [`tests/unit/test_phase_12_packaging.py`](../../../tests/unit/test_phase_12_packaging.py) and live container walkthrough test in [`tests/integration/test_phase_12_demo_walkthrough.py`](../../../tests/integration/test_phase_12_demo_walkthrough.py).

## Done-When Verification Evidence

1. **CI Pipeline (`48374383651` on `ead98a4` / `v1.0.0`, `conclusion=success`)**:
   - **Verify (`148555036435`, `2m40s`)**: `ruff check .`, `ruff format --check .` (`225` files), `mypy --strict apps tests tools` (`179` source files), `tools.check_migrations` (`9` migrations, `19` `app.*` tables with `FORCE RLS`), `tools.export_openapi --check` (`1.0.0`, zero drift), `176 passed` unit tests (`65.38%` coverage >= `60%`), `pii_eval` (`340/340`, `100.00%` P/R/F1), `guardrails_bench` (`+1.49 ms` added p95), and `gitleaks` (`no leaks found`).
   - **Testcontainers, Compose Smoke & Demo (`148557012703`, `14m59s`)**: **`16 passed`** integration suites (including `test_phase_12_five_moment_demo_walkthrough_end_to_end`), `83.66%` combined coverage (>= `70%` gate), `tools.prover.run` (`12/12` checks `[PASS]` on PostgreSQL `16.16`, `15` Hypothesis traces x `8` steps, `mutation_detected_leak=True`, Artifact ID `16322507129`), `k6` `smoke.js` (`114` reqs, `0.00%` failed, `p95=55.24 ms`), and `make demo` (`orbit_chats=3, vertex_chats=2, guardrail_blocks=1, events_created=540, rated=540, closed_periods=['2026-09', '2026-10', '2026-11'], grafana_ready=True`, `7` Grafana dashboards).
   - Highlights: [`ci-verify-highlights.txt`](./ci-verify-highlights.txt), [`ci-containers-highlights.txt`](./ci-containers-highlights.txt), [`prover-report.json`](./prover-report.json), [`prover-report.html`](./prover-report.html).
2. **Signed `v1.0.0` Container Release (`48374383905` on `v1.0.0` / `ead98a4`, `4m53s`, `conclusion=success`)**:
   - Passed pre-push Trivy gate (`136` targets including `debian 13.8`, `0` critical/high fixed CVEs), pushed immutable GHCR digest **`ghcr.io/maniveed/aegis/aegis-api@sha256:15651c0d5e3ce2b38661dde50d7993369c9ac201f8fc51f146fdd13b2c25d5c9`**, uploaded `release-spdx-sbom` (`410,751 bytes`, Artifact ID `16317744298`), signed & attested both `spdxjson` and `slsaprovenance1` via keyless Cosign OIDC, passed `cosign verify` + both `cosign verify-attestation` checks against Fulcio & transparency log, pulled digest, and passed `/v1/healthz` (`{"status":"ok"}`).
   - Highlights: [`ci-release-cosign.txt`](./ci-release-cosign.txt).
3. **Security Pipeline (`48374383740` on `ead98a4`, `conclusion=success`)**:
   - `tools.check_licenses` (`171 packages audited, 0 denied` frozen sync; `173` full dev locally), `bandit -r apps tools -ll -q` (exit `0`), `pip-audit --strict` (`No known vulnerabilities found`), `gitleaks` (`no leaks found`), `hadolint` (`DL3066 info` only), non-root user `aegis`, zero critical/high fixed CVEs in Trivy FS (`uv.lock`) & Trivy image (`136` targets), and `security-spdx-sbom` (`410,042 bytes`, Artifact ID `16319581168`).
   - Highlights: [`ci-security-highlights.txt`](./ci-security-highlights.txt).
4. **Gauntlet Regression Pipeline (`48374429685` on `ead98a4`, `2m22s`, `conclusion=success`)**:
   - `48` seeds / `480` attacks / `210` benign -> `Baseline ASR=5.4% (95% CI 3.7%-7.8%), HeldOut=7.2%, FPR=0.5%, CrossLeaks=0, p95=429.79ms` -> `Gauntlet regression gate PASSED.` (Artifact ID `16318866115`).
   - Highlights: [`ci-gauntlet-highlights.txt`](./ci-gauntlet-highlights.txt).
5. **Live 5-Moment Compose Video & GIF Capture (`48483837551` on `f5e7258`, `7m55s`, `conclusion=success`)**:
   - Booted `docker compose --profile full` on `ubuntu-24.04` via [`.github/workflows/demo-record.yml`](../../../.github/workflows/demo-record.yml) + [`tools/seed/record_demo.py`](../../../tools/seed/record_demo.py) (after aligning `/loki` + `/var/tempo` non-root UID `10001` volumes, Grafana Postgres `${VAR}` interpolation, and 32-hex `POST /v1/chat` Tempo/Loki trace correlation).
   - Verified `aegis-postgres` datasource health, `Alertmanager Firing (1): CanaryTripped`, `33`-span Tempo trace & correlated Loki log for `trace_id=b770c08ce51696b094822c67dab29a78` (`77` pushed API log entries), and integer micro-USD cost breakdown (`orbit_cost_micros=2029782`, `vertex_cost_micros=1353577`, `platform_total_cost_micros=3383359`).
   - Committed artifacts: [`demo-3min.mp4`](../../assets/demo-3min.mp4) (`192.67s`, `1,281,344 bytes`), [`demo-60s.gif`](../../assets/demo-60s.gif) (`64.13s`, `6,691,163 bytes`), [`demo-recording-manifest.json`](../../assets/demo-recording-manifest.json).

## Scope Notes & Observed Limitations

- **Automated Headless Browser Demo Capture**: Because Docker CLI is absent on the local Windows workstation, [`demo-3min.mp4`](../../assets/demo-3min.mp4) and [`demo-60s.gif`](../../assets/demo-60s.gif) were captured headlessly via Playwright Chromium + `ffmpeg` against the live `docker compose --profile full` stack in `ubuntu-24.04` GitHub Actions (`48483837551`), rather than interactive desktop OBS screen-recording; [`tools/seed/demo_walkthrough.py`](../../../tools/seed/demo_walkthrough.py), `tests/integration/test_phase_12_demo_walkthrough.py`, and [`docs/demo/SCRIPT.md`](../../demo/SCRIPT.md) cover both CI verification and local Docker walkthrough reproduction.
- **Inherited Phase 11 Cloud & PR Boundaries**: Unchanged from [`docs/evidence/phase-11/README.md`](../phase-11/README.md) (`terraform.yml` Checkov `356/0` baseline `48349537592`; no live AWS `terraform apply` without cloud credentials; `actions/attest-build-provenance` gated for public visibility while OCI Cosign handles private-repo signing & SLSA provenance).
