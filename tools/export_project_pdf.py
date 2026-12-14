"""Generate a comprehensive, print-styled AEGIS project handbook PDF."""

from __future__ import annotations

import argparse
import html
import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from pypdf import PdfReader

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_OUT = _REPO_ROOT / "docs" / "AEGIS_Complete_Project_Guide.pdf"


def _find_browser_binary() -> str:
    candidates = [
        shutil.which("msedge"),
        shutil.which("chrome"),
        shutil.which("chromium"),
        shutil.which("google-chrome"),
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(candidate)
    raise FileNotFoundError(
        "Headless Edge/Chrome executable not found. Install Microsoft Edge or Chromium."
    )


def _load_adr_rows(adr_dir: Path) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for path in sorted(adr_dir.glob("[0-9]*.md")):
        first_line = path.read_text(encoding="utf-8").splitlines()[0].strip()
        title = first_line.lstrip("# ").strip()
        num = path.name.split("-", maxsplit=1)[0]
        rows.append((f"ADR-{num}", path.name, title))
    return rows


def _load_dependency_rows(pyproject_path: Path) -> list[tuple[str, str]]:
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    deps: list[str] = list(data["project"]["dependencies"])
    rows: list[tuple[str, str]] = []
    for spec in deps:
        for sep in (">=", "==", "<=", "~="):
            if sep in spec:
                pkg, ver = spec.split(sep, maxsplit=1)
                rows.append((pkg.strip(), f"{sep}{ver.strip()}"))
                break
        else:
            rows.append((spec.strip(), "pinned in uv.lock"))
    return rows


def _load_openapi_summary(openapi_path: Path) -> tuple[str, int, int]:
    spec: dict[str, Any] = json.loads(openapi_path.read_text(encoding="utf-8"))
    paths: dict[str, Any] = spec.get("paths", {})
    http_methods = {"get", "post", "put", "patch", "delete", "options", "head"}
    op_count = sum(
        1
        for path_item in paths.values()
        if isinstance(path_item, dict)
        for key in path_item
        if key.lower() in http_methods
    )
    version = str(spec.get("info", {}).get("version", "1.0.0"))
    return version, len(paths), op_count


def _table(headers: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body_parts: list[str] = []
    for row in rows:
        tds = "".join(f"<td>{cell}</td>" for cell in row)
        body_parts.append(f"<tr>{tds}</tr>")
    return f"<table><thead><tr>{th}</tr></thead><tbody>{''.join(body_parts)}</tbody></table>"


def build_project_guide_html() -> str:
    """Assemble full HTML handbook from verified repository artifacts."""
    version, path_count, op_count = _load_openapi_summary(
        _REPO_ROOT / "docs" / "api" / "openapi.json"
    )
    adr_rows = _load_adr_rows(_REPO_ROOT / "docs" / "adr")
    dep_rows = _load_dependency_rows(_REPO_ROOT / "pyproject.toml")
    svg_raw = (_REPO_ROOT / "docs" / "assets" / "architecture.svg").read_text(encoding="utf-8")

    claims_rows = [
        [
            "<b>DB &amp; Crypto Isolation</b>",
            "<code>12/12</code> Prover checks across <code>19</code> <code>app.*</code> tables "
            "(<code>FORCE RLS</code>, <code>NOBYPASSRLS</code>), <code>15x8</code> Hypothesis "
            "state machine, <code>MUTATION_DROP_RLS</code> fails loudly",
            "<code>make prover</code>",
        ],
        [
            "<b>Isolation With Guardrails Off</b>",
            "<code>0</code> cross-tenant disclosures across <code>480</code> attacks even with "
            "all guardrails OFF (<code>all_off</code> ASR <code>65.0%</code>)",
            "<code>python -m tools.gauntlet.cli verify</code>",
        ],
        [
            "<b>Air-Gapped PII Zero-Leak</b>",
            "<code>0</code> leaks across <code>5,000</code> Hypothesis cases; "
            "<code>100.00%</code> P / R / F1 across <code>340/340</code> entities "
            "(<code>380</code> sentences, <code>12</code> entity tags)",
            "<code>python -m tools.eval.pii_eval</code>",
        ],
        [
            "<b>Prompt-Injection Defense (L0-L5)</b>",
            "ASR reduced <code>65.0% -&gt; 5.4%</code> (95% CI <code>3.7%-7.8%</code>), "
            "<code>0.5%</code> FPR (<code>1/210</code>), <code>+1.25 ms</code> guard p95",
            "<code>python -m tools.eval.guardrails_bench</code>",
        ],
        [
            "<b>Integer Micro-USD Cost Engine</b>",
            "Zero floats (AST-enforced), exact prime pool allocation (<code>1,000,003</code> "
            "micros), deterministic PDF statements, <code>$0.025573 / 1k</code> reqs",
            "<code>pytest tests/integration/test_cost_and_budgets.py</code>",
        ],
        [
            "<b>Observability &amp; Proven Alerts</b>",
            "<code>8/8</code> alerts proven firing via <code>prometheus:v2.55.1</code> + "
            "<code>alertmanager:v0.27.0</code>; <code>7</code> Grafana boards + "
            "<code>TraceID</code> exemplars",
            "<code>python -m tools.prove_alerts</code>",
        ],
        [
            "<b>Load &amp; Bottleneck Tuning</b>",
            "Baseline p95 <code>15,000.84 ms -&gt; 196.38 ms</code> (<code>-98.7%</code>), "
            "knee <code>7.4 -&gt; 16.1 RPS</code>, SQL round-trips <code>6 -&gt; 1</code>, "
            "<code>200/200</code> SSE streams",
            "<code>make loadtest</code>",
        ],
        [
            "<b>Supply Chain &amp; AWS Terraform</b>",
            "Shell-less <code>UID 10001</code> image, Trivy <code>0</code> crit/high fixed CVEs "
            "(<code>136</code> targets), Cosign OIDC + SPDX + SLSA v1.0, Checkov "
            "<code>356/0</code>",
            "<code>make tf-lint &amp;&amp; make tf-plan</code>",
        ],
    ]

    stack_rows = [
        [
            "<b>API &amp; Runtime</b>",
            "Python 3.12, FastAPI <code>0.115+</code>, Uvicorn (<code>uvloop+httptools</code>), "
            "Pydantic v2, <code>pydantic-settings</code>, <code>httpx</code>",
        ],
        [
            "<b>Database &amp; Vector RAG</b>",
            "PostgreSQL 16 + <code>pgvector</code> (HNSW cosine + GIN <code>tsvector</code> "
            "hybrid RRF), SQLAlchemy 2.0 Async, <code>asyncpg</code>, Alembic (<code>9</code> "
            "migrations)",
        ],
        [
            "<b>Async Queue &amp; Rate Limiting</b>",
            "Redis 7 Alpine, Celery 5.6+ (worker + beat), atomic Redis Lua token buckets, "
            "virtual-time WFQ LLM scheduler, Redis Pub/Sub SSE bus",
        ],
        [
            "<b>Auth &amp; Cryptography</b>",
            "Keycloak 26.0 OIDC (<code>RS256</code>/<code>ES256</code> JWKS), HMAC-SHA256 "
            "<code>ae_live_*</code> API keys, AES-256-GCM DEK/KEK envelope, 7-role RBAC "
            "(<code>91</code> matrix cells)",
        ],
        [
            "<b>Air-Gapped PII &amp; ML Guards</b>",
            "Microsoft Presidio Analyzer, spaCy <code>en_core_web_sm 3.8.0</code>, "
            "<code>phonenumbers</code>, custom Aadhaar/PAN/UPI/Passport/Bank recognizers, "
            "ONNX Runtime classifier",
        ],
        [
            "<b>Document Parsing</b>",
            "<code>pypdf</code> (PDF text + L4 hidden-text scanner), <code>python-docx</code>, "
            "UTF-8 <code>.txt</code>/<code>.md</code>, deterministic PDF invoice output",
        ],
        [
            "<b>Observability Stack</b>",
            "OpenTelemetry SDK &amp; Collector Contrib <code>0.114.0</code>, Prometheus "
            "<code>v2.55.1</code>, Alertmanager <code>v0.27.0</code>, Tempo <code>2.6.1</code>, "
            "Loki <code>3.3.2</code>, Grafana <code>11.3.1</code>",
        ],
        [
            "<b>Quality, Security &amp; IaC</b>",
            "<code>uv</code>, Ruff, <code>mypy --strict</code>, Bandit, Hypothesis, Schemathesis, "
            "Testcontainers, k6, Hadolint, Trivy, Syft, Cosign, <code>gitleaks</code>, "
            "Terraform + Checkov",
        ],
    ]

    module_rows = [
        [
            "<code>apps/api/aegis/api/v1/</code>",
            "Versioned HTTP routers (<code>chat</code>, <code>documents</code>, "
            "<code>search</code>, <code>conversations</code>, <code>api_keys</code>, "
            "<code>guardrails</code>, <code>usage</code>, <code>audit</code>, <code>events</code>, "
            "<code>platform_*</code>, <code>health</code>)",
        ],
        [
            "<code>apps/api/aegis/core/</code>",
            "<code>config.py</code>, <code>auth.py</code>, <code>jwks.py</code>, "
            "<code>api_keys.py</code>, <code>rbac.py</code>, <code>tenancy.py</code>, "
            "<code>crypto.py</code>, <code>security.py</code>, <code>rate_limit.py</code>, "
            "<code>idempotency.py</code>, <code>redaction.py</code>, <code>telemetry.py</code>, "
            "<code>metrics.py</code>, <code>events.py</code>",
        ],
        [
            "<code>apps/api/aegis/db/</code>",
            "<code>engine.py</code> (3 roles: migrator/app/platform), <code>models.py</code>, "
            "<code>rls.py</code> (<code>FORCE RLS</code> helper), <code>repositories.py</code>, "
            "<code>migrations/versions/0001..0009</code>",
        ],
        [
            "<code>apps/api/aegis/pipeline/</code>",
            "12-stage <code>POST /v1/chat</code> orchestrator &amp; SSE streaming pipeline",
        ],
        [
            "<code>apps/api/aegis/rag/</code>",
            "Chunking, embedding client, single-CTE hybrid RRF retrieval, spotlighting prompt "
            "builder, salted per-tenant canaries",
        ],
        [
            "<code>apps/api/aegis/privacy/</code> &amp; <code>pii/</code>",
            "Presidio engine, Indian + enterprise recognizers, encrypted reversible surrogate "
            "vault, TTL purge, fail-closed L8 gateway",
        ],
        [
            "<code>apps/api/aegis/guard/</code>",
            "L0 normalizer, L1 YAML rules, L2 ONNX classifier, L3 spotlighting, L4 ingest &amp; "
            "PDF hidden-text scanner, L5 output/canary guard, signed policy reload",
        ],
        [
            "<code>apps/api/aegis/llm/</code>",
            "Provider abstraction (Mock, Gemini, Ollama, OpenAI), circuit breakers, WFQ "
            "fair-queue scheduler",
        ],
        [
            "<code>apps/api/aegis/cost/</code>",
            "Integer micro-USD rating engine, append-only outbox/ledger, largest-remainder "
            "allocator, budget thresholds, z&gt;3 anomaly detector, PDF statement generator",
        ],
        [
            "<code>apps/api/aegis/audit/</code>",
            "Per-tenant SHA-256 hash chain, 5-minute Merkle root builder, WORM S3 Object Lock / "
            "local store, <code>aegis audit verify</code> CLI",
        ],
        [
            "<code>apps/worker/worker/</code>",
            "Celery worker &amp; Beat schedules: <code>ingest_document</code>, "
            "<code>rate_usage_events</code>, <code>run_monthly_close</code>, "
            "<code>check_spend_anomalies</code>, <code>reconcile_provider_export</code>, "
            "<code>anchor_audit_merkle</code>, <code>verify_audit_chains</code>, "
            "<code>purge_expired_pii_vault</code>",
        ],
        [
            "<code>tools/</code>",
            "<code>prover/</code>, <code>gauntlet/</code>, <code>loadtest/</code>, "
            "<code>eval/</code> (PII &amp; guardrail bench), <code>seed/</code> "
            "(demo, walkthrough, "
            "<code>record_demo.py</code>), <code>prove_alerts.py</code>, "
            "<code>check_migrations.py</code>, <code>export_openapi.py</code>, "
            "<code>check_licenses.py</code>",
        ],
        [
            "<code>ops/</code>",
            "<code>compose/</code> (Dockerfile + compose.yaml), <code>grafana/</code> (7 boards "
            "+ 4 datasources), <code>prometheus/</code>, <code>alerts/</code>, "
            "<code>alertmanager/</code>, <code>otel/</code>, <code>tempo/</code>, "
            "<code>loki/</code>, <code>keycloak/</code>, <code>terraform/</code>",
        ],
    ]

    pipeline_rows = [
        [
            "<code>Stage 1-2</code>",
            "Edge &amp; Auth",
            "<code>RequestIdMiddleware</code>, security headers, <code>Principal</code> + "
            "<code>TenantContext</code> from JWT/API key, RBAC permission check",
        ],
        [
            "<code>Stage 3-4</code>",
            "Quota &amp; Budget",
            "Atomic Redis Lua RPM/TPM limits + monthly integer micro-USD budget pre-check",
        ],
        [
            "<code>Stage 5</code>",
            "Hybrid RAG Retrieval",
            "Single-CTE <code>FORCE RLS</code> query combining <code>pgvector</code> HNSW + GIN "
            "FTS (quarantined chunks excluded) + decrypting chunks with tenant DEK",
        ],
        [
            "<code>Stage 6</code>",
            "Input Guardrails (L0-L3)",
            "NFKC/homoglyph normalizer -&gt; signed YAML regex rules -&gt; ONNX classifier -&gt; "
            "random-delimiter spotlighting (<code>HTTP 422</code> if blocked)",
        ],
        [
            "<code>Stage 7-8</code>",
            "PII Scrub &amp; Vault",
            "Presidio + custom recognizers replace entities with <code>&lt;TYPE_N&gt;</code>; "
            "originals encrypted in <code>app.pii_vault</code> (fail-closed <code>503</code>)",
        ],
        [
            "<code>Stage 9</code>",
            "WFQ LLM Execution",
            "Virtual-time fair queue + circuit breaker + provider call (sync or streaming SSE)",
        ],
        [
            "<code>Stage 10</code>",
            "Output Guard (L5)",
            "64-token holdback window checks foreign salted canaries (<code>CanaryTripped</code> "
            "+ <code>422</code>), 5-gram leak similarity, and unauthorized markdown links",
        ],
        [
            "<code>Stage 11-12</code>",
            "Persist &amp; Meter",
            "Encrypt turns into <code>app.messages</code>, append SHA-256 audit row, enqueue "
            "integer usage event (carrying W3C <code>traceparent</code>) into outbox",
        ],
    ]

    api_rows = [
        ["<code>/v1/healthz</code>, <code>/v1/readyz</code>", "2", "Public", "Liveness & DB/Redis"],
        ["<code>/v1/me</code>", "1", "Any auth role", "Resolved tenant, role, permissions"],
        [
            "<code>/v1/api-keys*</code>",
            "3",
            "<code>apikey:manage</code>",
            "Mint, list, revoke keys",
        ],
        [
            "<code>/v1/documents*</code>",
            "5",
            "<code>doc:read</code>/<code>write</code>",
            "Upload, L4 ingest status, fetch, delete",
        ],
        ["<code>/v1/search</code>", "1", "<code>doc:read</code>", "Hybrid vector + FTS search"],
        [
            "<code>/v1/conversations*</code>",
            "4",
            "<code>chat:use</code>",
            "Encrypted turns history",
        ],
        ["<code>/v1/chat</code>", "1", "<code>chat:use</code>", "12-stage sync/SSE RAG chat"],
        [
            "<code>/v1/guardrails/*</code>",
            "5",
            "<code>guardrail:edit</code>/<code>audit</code>",
            "Signed YAML policy, blocks, L4 quarantine",
        ],
        [
            "<code>/v1/usage*</code>",
            "10",
            "<code>usage:*</code>/<code>billing:close</code>",
            "Budgets, rate limits, PDF statements",
        ],
        [
            "<code>/v1/audit*</code>",
            "2",
            "<code>audit:read</code>",
            "Inspect & verify SHA-256 chain",
        ],
        [
            "<code>/v1/events</code>",
            "1",
            "<code>usage:read</code>",
            "Tenant-scoped Redis SSE stream",
        ],
        [
            "<code>/v1/platform/tenants*</code>",
            "4",
            "<code>platform_admin</code>",
            "Onboard, DEK rotate, crypto-shred",
        ],
        [
            "<code>/v1/platform/costs*</code>",
            "6",
            "<code>cost:read</code>/<code>platform_admin</code>",
            "Cross-tenant rollups, pools, close",
        ],
        [
            "<code>/v1/platform/audit/*</code>",
            "3",
            "<code>platform_admin</code>/<code>auditor</code>",
            "Publish & verify WORM Merkle roots",
        ],
    ]

    workflow_rows = [
        [
            "<code>ci.yml</code>",
            "push, pull_request",
            "<code>verify</code> (ruff, mypy, OpenAPI drift, <code>oasdiff</code>, migrations, "
            "unit cov &gt;=60%, PII/guard bench, gitleaks); <code>containers</code> (16 "
            "Testcontainers suites, cov &gt;=70%, Prover, k6 smoke, <code>make demo</code>)",
        ],
        [
            "<code>security.yml</code>",
            "push, PR, schedule, manual",
            "<code>static-and-dependencies</code> (check_licenses, bandit, pip-audit, gitleaks, "
            "Hadolint, Trivy FS); <code>container-image-security</code> (Dockerfile checks, "
            "Trivy image, Syft SPDX SBOM)",
        ],
        [
            "<code>release.yml</code>",
            "tag push / manual",
            "Pre-push Trivy gate, multi-platform/UID-10001 push to GHCR, Syft SPDX SBOM, "
            "keyless Cosign OIDC image sign &amp; SLSA/SPDX attestation, digest pull + "
            "<code>/v1/healthz</code>",
        ],
        [
            "<code>gauntlet.yml</code>",
            "push, PR, schedule, manual",
            "Runs 480-attack + 210-benign Gauntlet corpus &amp; regression/weakened-rule gates",
        ],
        [
            "<code>load-bench.yml</code>",
            "workflow_dispatch",
            "Boots Compose stack and executes k6 load &amp; profiling benchmark scenarios",
        ],
        [
            "<code>terraform.yml</code>",
            "push, PR, manual",
            "Runs Terraform <code>fmt</code>, <code>validate</code>, TFLint, and Checkov across "
            "<code>envs/dev</code> &amp; <code>envs/demo</code> (gated live <code>apply</code> via "
            "AWS OIDC role)",
        ],
        [
            "<code>demo-record.yml</code>",
            "workflow_dispatch",
            "Boots <code>--profile full</code> on Ubuntu 24.04, seeds data, captures live "
            "Playwright Chromium + <code>ffmpeg</code> 3-min MP4 &amp; 60s GIF",
        ],
    ]

    tf_rows = [
        ["<code>modules/tagging</code>", "Canonical cost-allocation & data-classification tags"],
        [
            "<code>modules/network</code>",
            "Dual-AZ VPC (<code>ap-south-1a/b</code>), ZERO NAT Gateways, VPC flow logs, S3 GW + "
            "7 PrivateLink endpoints",
        ],
        [
            "<code>modules/identity</code>",
            "Cognito OIDC User Pool, least-privilege ECS/RDS IAM roles, GitHub OIDC deploy role",
        ],
        [
            "<code>modules/data</code>",
            "Customer KMS CMKs, RDS PostgreSQL 16 (IAM auth + PITR), ElastiCache Redis TLS/KMS, "
            "S3 Object Lock audit archive",
        ],
        [
            "<code>modules/compute</code>",
            "TLS 1.3 ALB + WAFv2, read-only-root ECS Fargate (<code>UID 10001</code>) API &amp; "
            "Worker with circuit breaker rollback",
        ],
        [
            "<code>modules/observability</code>",
            "SNS alert topic, CloudWatch alarms/dashboard, AWS Budgets (<code>$150/mo</code> dev, "
            "<code>$250/mo</code> demo; est. <code>~$130/$213</code>)",
        ],
    ]

    dep_html_rows = [[f"<code>{html.escape(k)}</code>", html.escape(v)] for k, v in dep_rows]
    adr_html_rows = [
        [f"<code>{html.escape(num)}</code>", f"<code>{html.escape(fname)}</code>", html.escape(t)]
        for num, fname, t in adr_rows
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AEGIS v{html.escape(version)} - Complete Project Technical Guide</title>
<style>
  @page {{
    size: A4;
    margin: 16mm 14mm 16mm 14mm;
    @bottom-left {{
      content: "AEGIS v{html.escape(version)} — Hardened Multi-Tenant AI Gateway";
      font-family: "Segoe UI", Arial, sans-serif;
      font-size: 8pt;
      color: #64748b;
    }}
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-family: "Segoe UI", Arial, sans-serif;
      font-size: 8pt;
      color: #64748b;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: "Segoe UI", Arial, sans-serif;
    color: #0f172a;
    font-size: 9pt;
    line-height: 1.4;
    margin: 0;
  }}
  .hero {{
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 65%, #0ea5e9 100%);
    color: #f8fafc;
    padding: 22px 24px;
    border-radius: 10px;
    margin-bottom: 16px;
  }}
  .hero h1 {{
    margin: 0 0 6px 0;
    font-size: 20pt;
    letter-spacing: -0.02em;
  }}
  .hero p {{
    margin: 4px 0;
    color: #e2e8f0;
    font-size: 10pt;
  }}
  .badges {{
    margin-top: 10px;
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }}
  .badge {{
    background: rgba(255,255,255,0.14);
    border: 1px solid rgba(255,255,255,0.28);
    padding: 3px 8px;
    border-radius: 999px;
    font-size: 8pt;
    color: #f8fafc;
  }}
  h2 {{
    font-size: 13pt;
    color: #0f172a;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 4px;
    margin: 16px 0 8px 0;
    page-break-after: avoid;
  }}
  h3 {{
    font-size: 10.5pt;
    color: #0369a1;
    margin: 11px 0 5px 0;
    page-break-after: avoid;
  }}
  p, ul, ol {{ margin: 5px 0 8px 0; }}
  li {{ margin-bottom: 3px; }}
  code {{
    font-family: Consolas, "Courier New", monospace;
    font-size: 8.4pt;
    background: #f1f5f9;
    padding: 1px 4px;
    border-radius: 3px;
    color: #0f172a;
  }}
  pre {{
    background: #0f172a;
    color: #e2e8f0;
    padding: 10px 12px;
    border-radius: 6px;
    font-family: Consolas, "Courier New", monospace;
    font-size: 8pt;
    line-height: 1.4;
    overflow-x: auto;
    page-break-inside: avoid;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 6px 0 10px 0;
    font-size: 8pt;
  }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 4px 6px;
    text-align: left;
    vertical-align: top;
  }}
  th {{
    background: #f1f5f9;
    color: #0f172a;
    font-weight: 700;
  }}
  tr {{ page-break-inside: avoid; }}
  .callout {{
    background: #f0f9ff;
    border-left: 4px solid #0284c7;
    padding: 8px 12px;
    margin: 8px 0 10px 0;
    border-radius: 0 6px 6px 0;
    page-break-inside: avoid;
  }}
  .diagram-box {{
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px;
    background: #ffffff;
    margin: 8px 0 12px 0;
    page-break-inside: avoid;
  }}
  .diagram-box svg {{
    width: 100%;
    height: auto;
    display: block;
  }}
  .grid2 {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }}
  .card {{
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 8px 10px;
    background: #f8fafc;
    page-break-inside: avoid;
  }}
  .page-break {{ page-break-before: always; }}
</style>
</head>
<body>

<div class="hero">
  <h1>AEGIS v{html.escape(version)} - Complete Project &amp; Architecture Handbook</h1>
  <p>Hardened Multi-Tenant Enterprise AI API Gateway: Technological Stack, Request &amp;
  Worker Workflows, DB/Crypto Isolation, Guardrails, FinOps Ledger, Observability, CI/CD &amp;
  AWS Infrastructure</p>
  <div class="badges">
    <span class="badge">Release v{html.escape(version)} (MIT)</span>
    <span class="badge">Python 3.12 · FastAPI · PostgreSQL 16</span>
    <span class="badge">{path_count} OpenAPI Paths / {op_count} Ops</span>
    <span class="badge">19 FORCE RLS Tables · AES-256-GCM</span>
    <span class="badge">7 GitHub Actions Pipelines</span>
    <span class="badge">Zero-NAT ap-south-1 Terraform</span>
  </div>
</div>

<h2>1. Executive Overview &amp; Verified Proof Summary</h2>
<p><b>AEGIS</b> enables competing tenants (e.g., <i>Orbit Health</i> and <i>Vertex Bank</i>)
to share a single FastAPI LLM, hybrid RAG, and observability backend while enforcing cryptographic
and PostgreSQL boundaries so Tenant A can never access Tenant B's data-even if all prompt
guardrails are disabled-and attributing every request, token, and shared pool cost in integer
micro-USD (<code>$0.000001</code>).</p>

{
        _table(
            ["Engineering Claim", "Measured Result (Repository Evidence)", "Verification Command"],
            claims_rows,
        )
    }

<h2>2. Complete Technological Stack &amp; Pinned Runtime Dependencies</h2>
{_table(["Layer", "Technologies & Exact Roles"], stack_rows)}

<h3>2.1 Direct Python Package Dependencies (<code>pyproject.toml</code> / <code>uv.lock</code>)</h3>
{_table(["Package", "Constraint"], dep_html_rows)}

<div class="page-break"></div>
<h2>3. System Architecture &amp; Request / Async Workflows</h2>
<p>AEGIS splits execution cleanly into a stateless FastAPI edge API
(<code>apps/api/aegis</code>), an outbox-driven Celery worker + Beat tier
(<code>apps/worker/worker</code>), and three least-privilege PostgreSQL roles
(<code>aegis_migrator</code>, <code>aegis_app NOBYPASSRLS</code>,
<code>aegis_platform</code>).</p>
<div class="diagram-box">{svg_raw}</div>

<h3>3.1 Synchronous &amp; Streaming 12-Stage Chat Workflow (<code>POST /v1/chat</code>)</h3>
{_table(["Stage", "Subsystem", "Execution & Security Controls"], pipeline_rows)}

<h3>3.2 Asynchronous Outbox &amp; Background Worker Workflows (Celery + Beat)</h3>
<ul>
  <li><b>Document Ingestion (<code>aegis.ingest_document</code>)</b>: API encrypts raw upload
  bytes with tenant DEK (<code>app.ingest_jobs.source_enc</code>), worker decrypts inside
  <code>tenant_session_scope</code>, runs L4 scanner + <code>pypdf</code>/<code>python-docx</code>
  parser, writes encrypted chunks + HNSW vectors + <code>tsvector</code>, wipes
  <code>source_enc</code>, and records usage.</li>
  <li><b>Integer Usage Rating (<code>aegis.rate_usage_events</code>)</b>: Consumes
  <code>app.usage_events</code> (carrying W3C <code>traceparent</code> for trace continuation),
  looks up effective-dated <code>platform.price_book</code> rates, writes immutable
  <code>app.cost_ledger</code> entries.</li>
  <li><b>Monthly Close &amp; Statements (<code>aegis.run_monthly_close</code>)</b>: Runs
  largest-remainder shared-pool allocation (zero remainder lost), writes
  <code>app.monthly_statements</code> + deterministic PDF statements.</li>
  <li><b>Anomaly Detection &amp; Reconciliation (<code>check_spend_anomalies</code>,
  <code>reconcile_provider_export</code>)</b>: Flags rolling <code>z &gt; 3</code> spend spikes
  and provider export variance into <code>platform.cost_alerts</code>.</li>
  <li><b>Audit Merkle &amp; PII Hygiene (<code>anchor_audit_merkle</code>,
  <code>verify_audit_chains</code>, <code>purge_expired_pii_vault</code>)</b>: Anchors
  cross-tenant SHA-256 Merkle roots every 5 minutes to S3 Object Lock / WORM store, verifies
  per-tenant hash chains hourly, and purges expired PII vault entries.</li>
</ul>

<div class="page-break"></div>
<h2>4. Repository &amp; Module-by-Module Codebase Guide</h2>
{_table(["Directory / Module", "Responsibility"], module_rows)}

<h2>5. Database Isolation, Migrations &amp; Cryptography</h2>
<div class="grid2">
  <div class="card">
    <h3>5.1 PostgreSQL Roles &amp; 9 Migrations</h3>
    <ul>
      <li><b>3 Distinct Roles</b>: <code>aegis_migrator</code> (DDL via Alembic),
      <code>aegis_app</code> (<code>LOGIN NOSUPERUSER NOBYPASSRLS</code> for all tenant DML
      inside <code>app.*</code>), and <code>aegis_platform</code> (strictly scoped to content-free
      <code>platform.*</code>).</li>
      <li><b><code>FORCE ROW LEVEL SECURITY</code></b>: Applied mechanically via
      <code>enable_tenant_rls()</code> across all <code>19</code> <code>app.*</code> tables and
      verified in CI by <code>python -m tools.check_migrations</code>.</li>
      <li><b>Composite Tenant FKs &amp; AST Lint</b>: Foreign keys enforce
      <code>(tenant_id, id)</code> alignment; repository AST checks forbid raw
      <code>tenant_id</code> arguments.</li>
      <li><b>Isolation Prover (<code>tools/prover/</code>)</b>: Executes <code>12/12</code> checks
      + <code>15x8</code> Hypothesis state machine against real PostgreSQL 16 +
      <code>MUTATION_DROP_RLS</code> negative test.</li>
    </ul>
  </div>
  <div class="card">
    <h3>5.2 AES-256-GCM Envelope &amp; Crypto-Shredding</h3>
    <ul>
      <li><b>Key Hierarchy</b>: Root KEK (local dev secret or AWS KMS CMK) wraps per-tenant DEKs
      stored in <code>app.tenant_keys</code> with version metadata.</li>
      <li><b>Authenticated Encryption (AAD)</b>: Every ciphertext column binds
      <code>tenant_id</code>, table, column, and row UUID in GCM Additional Authenticated Data,
      preventing cross-row/cross-tenant ciphertext transplant.</li>
      <li><b>Zero-Downtime Key Rotation</b>:
      <code>POST /v1/platform/tenants/{{id}}/rotate-key</code> bumps DEK version while older
      versions decrypt seamlessly until re-wrapped.</li>
      <li><b>Crypto-Shredding Offboard</b>: Revoking/destroying the tenant DEK renders encrypted
      chunks, messages, and PII vault rows permanently unreadable.</li>
    </ul>
  </div>
</div>

<h2>6. Authentication, 7-Role RBAC &amp; OpenAPI Contract (<code>/v1</code>)</h2>
<ul>
  <li><b>Zero Caller-Supplied <code>tenant_id</code></b>: Enforced mechanically across all
  <code>{path_count}</code> paths and <code>{op_count}</code> OpenAPI <code>3.1.0</code>
  operations (<code>tests/unit/test_rbac_matrix.py</code>).</li>
  <li><b>Dual Credentials</b>: Keycloak 26 OIDC JWTs (<code>RS256</code>/<code>ES256</code>
  allow-list, circuit-broken JWKS cache) and HMAC-SHA256 <code>ae_live_*</code> service API
  keys (intersected with caller role permissions).</li>
  <li><b>7 Roles x 13 Permissions (91 Matrix Cells)</b>: <code>platform_admin</code>,
  <code>security_auditor</code>, <code>tenant_admin</code>, <code>analyst</code>,
  <code>viewer</code>, <code>finance_viewer</code>, and <code>service_account</code>.</li>
  <li><b>RFC 9457 Problem Details</b>: Uniform <code>application/problem+json</code> errors hide
  peer-tenant existence (foreign UUID reads always return <code>404</code>).</li>
</ul>
{_table(["Route Group", "Ops", "Required Permission / Role", "Capability"], api_rows)}

<div class="page-break"></div>
<h2>7. Air-Gapped PII Engine, L0-L5 Guardrails &amp; Threat Model (T1-T14)</h2>
<div class="callout">
  <b>Air-Gapped &amp; Fail-Closed Design:</b> Presidio runs locally with
  <code>en_core_web_sm</code> and custom recognizers (<code>IN_AADHAAR</code>,
  <code>IN_PAN</code>, <code>IN_UPI</code>, <code>IN_PASSPORT</code>, <code>API_KEY</code>,
  <code>JWT</code>, <code>BANK_ACCT</code>). If PII scrubbing fails, Stage 7 returns HTTP
  <code>503</code> without ever calling an external LLM.
</div>
<ul>
  <li><b>L0 Normalizer</b>: Unicode NFKC, zero-width stripping, homoglyph folding, depth-2
  Base64/URL/hex decode.</li>
  <li><b>L1 Signed Rule Pack &amp; L2 ONNX Classifier</b>: Hot-reloadable HMAC-SHA256 signed YAML
  rules + local logistic-regression ONNX classifier blocking direct injection &amp; prompt
  extraction (<code>+1.25 ms</code> guardrail p95).</li>
  <li><b>L3 Spotlighting &amp; L4 PDF Quarantine</b>: Random delimiter wrapping for retrieved
  context + <code>pypdf</code> hidden-text scanner flagging white-on-white, tiny-font,
  <code>3 Tr</code> invisible text, and hostile metadata chunks.</li>
  <li><b>L5 Output Guard &amp; Canary Tripwire</b>: Salted per-tenant canaries +
  <code>64</code>-token streaming holdback window triggers
  <code>HTTP 422 l5.foreign_canary_leak</code> and <code>CanaryTripped</code> critical alert
  before token emission.</li>
  <li><b>Gauntlet Red-Team Suite</b>: <code>48</code> attack seeds -&gt; <code>480</code> mutated
  attacks + <code>210</code> benign prompts; cuts ASR from <code>65.0%</code> (guardrails off) to
  <code>5.4%</code> with <code>0.5%</code> FPR and <code>0</code> cross-tenant disclosures.</li>
</ul>

<h2>8. Micro-USD FinOps, Observability, Merkle Audit &amp; Load Performance</h2>
<div class="grid2">
  <div class="card">
    <h3>8.1 Zero-Float Ledger &amp; Observability</h3>
    <ul>
      <li><b>Integer Micro-USD</b>: Strictly <code>int</code> across <code>aegis/cost/</code>
      (AST-enforced). Largest-remainder pool allocation guarantees zero rounding drift.</li>
      <li><b>Zero-PII Telemetry</b>: <code>RedactingSpanExporter</code> +
      <code>JsonLogFormatter</code> + OTel Collector <code>attributes/scrub</code> processor strip
      prompts/secrets/PII across traces and logs.</li>
      <li><b>Exemplars &amp; Alerts</b>: Prometheus OpenMetrics exposes
      <code># {{TraceID="..."}}</code> linking directly to Tempo spans and Loki JSON logs.
      <code>8/8</code> alert rules (<code>CanaryTripped</code>,
      <code>CrossTenantRlsViolation</code>, <code>AuditChainBroken</code>,
      <code>InjectionSurge</code>, <code>SpendAnomalyOrBudget80</code>,
      <code>ProviderDegraded</code>, <code>ReconciliationVarianceHigh</code>,
      <code>SloFastBurn</code>) verified firing end-to-end.</li>
      <li><b>7 Grafana Dashboards</b>: Isolation Proof, Security, Service Health, Cost Per
      Tenant, Tenant Usage, plus Tempo &amp; Loki Explore views.</li>
    </ul>
  </div>
  <div class="card">
    <h3>8.2 Rate Limits, Merkle WORM &amp; k6 Load Results</h3>
    <ul>
      <li><b>Traffic Shaping</b>: Atomic Redis Lua RPM/TPM token buckets + in-process fallback +
      WFQ scheduler + independent LLM/DB/ingest bulkheads.</li>
      <li><b>Tamper-Evident Audit</b>: Append-only SHA-256 chains per tenant with 5-minute
      cross-tenant Merkle roots archived in WORM storage (<code>aegis audit verify</code>).</li>
      <li><b>k6 Load Optimization (2-vCPU Compose)</b>:
        <ul>
          <li>Baseline <code>p95</code>: <code>15,000.84 ms -&gt; 196.38 ms</code>
          (<code>-98.7%</code>)</li>
          <li>Baseline <code>p50</code>: <code>10,911.61 ms -&gt; 26.98 ms</code></li>
          <li>Throughput knee: <code>7.4 -&gt; 16.1 RPS</code> (<code>0.00%</code> errors)</li>
          <li>Retrieval SQL queries/req: <code>6 -&gt; 1</code></li>
          <li>Spike test: <code>66.2 RPS</code>, <code>98.87%</code> clean <code>429</code>
          throttling</li>
          <li><code>200/200</code> SSE streams cleanly; soak RSS flat (<code>+0.24%</code>)</li>
        </ul>
      </li>
    </ul>
  </div>
</div>

<div class="page-break"></div>
<h2>9. CI/CD Workflows (<code>.github/workflows/</code>) &amp; AWS Terraform</h2>
{_table(["Workflow", "Triggers", "Jobs & Enforced Quality / Security Gates"], workflow_rows)}

<h3>9.1 Hardened Containers &amp; Zero-NAT AWS Terraform (<code>ops/terraform/</code>)</h3>
<ul>
  <li><b>Container Image (<code>ops/compose/Dockerfile</code>)</b>: Multi-stage build from
  digest-pinned <code>python:3.12-slim</code>, frozen <code>uv sync --no-dev</code>, non-root user
  <code>aegis</code> (<code>UID 10001</code>), interactive shells stripped, Hadolint-checked,
  Trivy-scanned (<code>0</code> crit/high fixed CVEs across <code>136</code> targets), SPDX SBOM +
  keyless Cosign OIDC signed on GHCR.</li>
  <li><b>AWS Terraform Modules (<code>ap-south-1</code>)</b>: Dual-AZ Zero-NAT architecture
  verified via <code>terraform fmt</code>, <code>validate</code>, TFLint, and Checkov
  (<code>356 passed / 0 failed</code>).</li>
</ul>
{_table(["Terraform Module", "Provisioned Resources"], tf_rows)}

<h2>10. Miscellaneous: Developer CLI, Windows Launcher, ADRs &amp; Limitations</h2>
<div class="grid2">
  <div class="card">
    <h3>10.1 Commands &amp; Windows Launcher</h3>
    <ul>
      <li><code>make demo</code> / <code>uv run python -m tools.seed.demo</code>: Boot full Compose
      observability stack &amp; seed 90-day multi-tenant data.</li>
      <li><code>uv run python -m tools.seed.demo_walkthrough</code>: Verify all 5 demo moments
      live.</li>
      <li><code>.\\start-all.ps1</code>: Windows PowerShell launcher auto-detecting per-user Docker
      Desktop &amp; <code>cloudflared</code>, starting Docker Desktop daemon if stopped, avoiding
      host port <code>5432</code> collisions via <code>55432</code> fallback, supporting
      <code>-Profile</code>, <code>-SkipSeed</code>, <code>-Walkthrough</code>, <code>-Stop</code>,
      and <code>-Share</code> (Cloudflare Quick Tunnel).</li>
      <li><code>make test</code> / <code>make test-int</code> / <code>make prover</code> /
      <code>make loadtest</code> / <code>make openapi</code> / <code>make tf-lint</code>.</li>
    </ul>
  </div>
  <div class="card">
    <h3>10.2 Runbooks, Live Demo Captures &amp; Known Limitations</h3>
    <ul>
      <li><b>5 Runbooks (<code>docs/runbooks/</code>)</b>: <code>deploy.md</code>,
      <code>rollback.md</code>, <code>key-rotation.md</code>, <code>tenant-lifecycle.md</code>,
      <code>canary-incident-response.md</code>.</li>
      <li><b>Live Captures (<code>docs/assets/</code>)</b>: <code>demo-3min.mp4</code>
      (<code>192.67s</code>), <code>demo-60s.gif</code> (<code>64.13s</code>),
      <code>demo-recording-manifest.json</code>.</li>
      <li><b>Known Limitations</b>: Mock LLM &amp; synthetic corpus defaults; AWS OIDC deploy roles
      unset in repo variables (no unattended <code>terraform apply</code>); <code>pgvector</code>
      embeddings remain unencrypted for HNSW indexing (protected by <code>FORCE RLS</code> &amp;
      L4 quarantine); L0-L5 reduces ASR to <code>5.4%</code> (not 0%); noisy-neighbor burst tail
      under 2-vCPU Compose contention; no formal SOC 2 / HIPAA audit.</li>
    </ul>
  </div>
</div>

<h3>10.3 Architecture Decision Records (<code>docs/adr/0001</code>-<code>0013</code>)</h3>
{_table(["ADR", "File", "Decision Title"], adr_html_rows)}

</body>
</html>
"""


def export_project_pdf(*, out_path: Path = _DEFAULT_OUT) -> tuple[Path, int]:
    """Render complete AEGIS project guide HTML to PDF via headless Edge/Chrome."""
    browser = _find_browser_binary()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    html_text = build_project_guide_html()

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        html_file = tmp_path / "aegis_guide.html"
        html_file.write_text(html_text, encoding="utf-8")
        user_data_dir = tmp_path / "browser_profile"
        user_data_dir.mkdir(parents=True, exist_ok=True)

        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            f"--user-data-dir={user_data_dir}",
            "--no-pdf-header-footer",
            f"--print-to-pdf={out_path.resolve()}",
            html_file.resolve().as_uri(),
        ]
        proc = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 or not out_path.is_file() or out_path.stat().st_size == 0:
            raise RuntimeError(
                f"Headless browser PDF export failed ({proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )

    reader = PdfReader(str(out_path))
    return out_path, len(reader.pages)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint generating the complete AEGIS project handbook PDF."""
    parser = argparse.ArgumentParser(description="Generate AEGIS Complete Project Guide PDF.")
    parser.add_argument("--out", default=str(_DEFAULT_OUT), help="Output PDF path.")
    args = parser.parse_args(argv)
    out_file, page_count = export_project_pdf(out_path=Path(os.fspath(args.out)))
    print(f"Generated {out_file} ({page_count} pages, {out_file.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
