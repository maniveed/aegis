"""Generate an exhaustive, print-styled AEGIS technical reference PDF."""

from __future__ import annotations

import argparse
import ast
import html
import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
import tomllib
from pathlib import Path
from typing import Any

import yaml
from pypdf import PdfReader

from aegis.core.rbac import PERMISSION_MATRIX, Permission, Role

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


def _table(headers: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body_parts: list[str] = []
    for row in rows:
        tds = "".join(f"<td>{cell}</td>" for cell in row)
        body_parts.append(f"<tr>{tds}</tr>")
    return f"<table><thead><tr>{th}</tr></thead><tbody>{''.join(body_parts)}</tbody></table>"


def _parse_md_tables(md_text: str) -> list[list[list[str]]]:
    tables: list[list[list[str]]] = []
    current: list[list[str]] = []
    for raw_line in md_text.splitlines():
        line = raw_line.strip()
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(set(c) <= {"-", ":", " "} for c in cells):
                continue
            current.append(cells)
        elif current:
            tables.append(current)
            current = []
    if current:
        tables.append(current)
    return tables


def _md_cell_to_html(cell: str) -> str:
    escaped = html.escape(cell)
    parts = escaped.split("`")
    for idx in range(1, len(parts), 2):
        parts[idx] = f"<code>{parts[idx]}</code>"
    joined = "".join(parts)
    bold_parts = joined.split("**")
    for idx in range(1, len(bold_parts), 2):
        bold_parts[idx] = f"<b>{bold_parts[idx]}</b>"
    return "".join(bold_parts)


def _load_dependency_rows(pyproject_path: Path, *, group: str | None = None) -> list[list[str]]:
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    raw_deps: list[str] = (
        list(data["project"]["dependencies"])
        if group is None
        else list(data["dependency-groups"][group])
    )
    rows: list[list[str]] = []
    for spec in raw_deps:
        for sep in (">=", "==", "<=", "~="):
            if sep in spec:
                pkg, ver = spec.split(sep, maxsplit=1)
                rows.append([f"<code>{html.escape(pkg.strip())}</code>", html.escape(sep + ver)])
                break
        else:
            rows.append([f"<code>{html.escape(spec.strip())}</code>", "pinned in uv.lock"])
    return rows


def _load_compose_services(compose_path: Path) -> list[list[str]]:
    cfg: dict[str, Any] = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services: dict[str, Any] = cfg.get("services", {})
    rows: list[list[str]] = []
    for name, spec in services.items():
        if not isinstance(spec, dict):
            continue
        image = str(spec.get("image") or "build: ops/compose/Dockerfile")
        profiles = ", ".join(str(p) for p in spec.get("profiles", [])) or "default"
        ports = ", ".join(str(p) for p in spec.get("ports", [])) or "-"
        rows.append(
            [
                f"<code>{html.escape(str(name))}</code>",
                f"<code>{html.escape(image)}</code>",
                f"<code>{html.escape(profiles)}</code>",
                f"<code>{html.escape(ports)}</code>",
            ]
        )
    return rows


def _load_python_inventory(roots: tuple[str, ...]) -> list[list[str]]:
    rows: list[list[str]] = []
    for rel_root in roots:
        base = _REPO_ROOT / rel_root
        for py_file in sorted(base.rglob("*.py")):
            if "__pycache__" in py_file.parts or "migrations" in py_file.parts:
                continue
            rel = py_file.relative_to(_REPO_ROOT).as_posix()
            if py_file.name == "__init__.py" and py_file.stat().st_size == 0:
                continue
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"))
                doc = ast.get_docstring(tree) or ""
            except SyntaxError:
                doc = ""
            summary = doc.splitlines()[0].strip() if doc else "Package module"
            rows.append([f"<code>{html.escape(rel)}</code>", html.escape(summary)])
    return rows


def _load_migrations_rows() -> list[list[str]]:
    mig_dir = _REPO_ROOT / "apps" / "api" / "aegis" / "db" / "migrations" / "versions"
    rows: list[list[str]] = []
    for py_file in sorted(mig_dir.glob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src)
        doc = (ast.get_docstring(tree) or "").splitlines()[0].strip()
        rev = "-"
        down_rev = "-"
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant):
                    if target.id == "revision":
                        rev = str(node.value.value)
                    elif target.id == "down_revision":
                        down_rev = str(node.value.value)
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and isinstance(node.value, ast.Constant)
            ):
                if node.target.id == "revision":
                    rev = str(node.value.value)
                elif node.target.id == "down_revision":
                    down_rev = str(node.value.value)
        rls_count = src.count("enable_tenant_rls(")
        rows.append(
            [
                f"<code>{html.escape(py_file.name)}</code>",
                f"<code>{html.escape(rev)}</code> -&gt; <code>{html.escape(down_rev)}</code>",
                str(rls_count) if rls_count else "-",
                html.escape(doc or "Schema migration"),
            ]
        )
    return rows


def _load_rbac_matrix_rows() -> tuple[list[str], list[list[str]]]:
    roles = list(Role)
    headers = ["Permission"] + [r.value for r in roles]
    rows: list[list[str]] = []
    for perm in Permission:
        row = [f"<code>{html.escape(perm.value)}</code>"]
        for role in roles:
            allowed = perm in PERMISSION_MATRIX.get(role, frozenset())
            row.append("<b>YES</b>" if allowed else "-")
        rows.append(row)
    return headers, rows


def _load_openapi_endpoint_rows(openapi_path: Path) -> tuple[str, int, int, list[list[str]]]:
    spec: dict[str, Any] = json.loads(openapi_path.read_text(encoding="utf-8"))
    paths: dict[str, Any] = spec.get("paths", {})
    http_methods = ("get", "post", "put", "patch", "delete", "options", "head")
    rows: list[list[str]] = []
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in http_methods:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            op_id = str(op.get("operationId", "-"))
            summary = str(op.get("summary") or op.get("description") or "-").splitlines()[0]
            rows.append(
                [
                    f"<code>{html.escape(method.upper())}</code>",
                    f"<code>{html.escape(str(path))}</code>",
                    f"<code>{html.escape(op_id)}</code>",
                    html.escape(summary),
                ]
            )
    version = str(spec.get("info", {}).get("version", "1.0.0"))
    return version, len(paths), len(rows), rows


def _load_threat_rows() -> list[list[str]]:
    text = (_REPO_ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")
    tables = _parse_md_tables(text)
    if not tables:
        return []
    return [[_md_cell_to_html(c) for c in row] for row in tables[0][1:]]


def _load_gauntlet_tables() -> tuple[list[list[str]], list[list[str]]]:
    text = (_REPO_ROOT / "docs" / "evidence" / "gauntlet" / "REPORT.md").read_text(encoding="utf-8")
    tables = _parse_md_tables(text)
    cat_rows = [[_md_cell_to_html(c) for c in row] for row in tables[0][1:]]
    abl_rows = [[_md_cell_to_html(c) for c in row] for row in tables[1][1:]]
    return cat_rows, abl_rows


def _load_load_tables() -> tuple[list[list[str]], list[list[str]], list[list[str]]]:
    text = (_REPO_ROOT / "docs" / "evidence" / "load" / "REPORT.md").read_text(encoding="utf-8")
    tables = _parse_md_tables(text)
    scen = [[_md_cell_to_html(c) for c in row] for row in tables[0][1:]]
    ramp = [[_md_cell_to_html(c) for c in row] for row in tables[1][1:]]
    delta = [[_md_cell_to_html(c) for c in row] for row in tables[2][1:]]
    return scen, ramp, delta


def _load_alert_rows() -> list[list[str]]:
    cfg: dict[str, Any] = yaml.safe_load(
        (_REPO_ROOT / "ops" / "alerts" / "aegis-alerts.yaml").read_text(encoding="utf-8")
    )
    rows: list[list[str]] = []
    for grp in cfg.get("groups", []):
        gname = str(grp.get("name", ""))
        for rule in grp.get("rules", []):
            if "alert" not in rule:
                continue
            severity = str(rule.get("labels", {}).get("severity", "-"))
            dur = str(rule.get("for", "0m"))
            expr = " ".join(str(rule.get("expr", "")).split())
            summary = str(rule.get("annotations", {}).get("summary", ""))
            rows.append(
                [
                    f"<code>{html.escape(str(rule['alert']))}</code>",
                    f"<code>{html.escape(gname)}</code>",
                    f"<code>{html.escape(severity)}</code> (<code>{html.escape(dur)}</code>)",
                    f"<code>{html.escape(expr)}</code>",
                    html.escape(summary),
                ]
            )
    return rows


def _load_grafana_rows() -> list[list[str]]:
    rows: list[list[str]] = []
    for p in sorted((_REPO_ROOT / "ops" / "grafana" / "dashboards").glob("*.json")):
        data: dict[str, Any] = json.loads(p.read_text(encoding="utf-8"))
        rows.append(
            [
                f"<code>{html.escape(p.name)}</code>",
                f"<code>{html.escape(str(data.get('uid', '-')))}</code>",
                html.escape(str(data.get("title", p.stem))),
                str(len(data.get("panels", []))),
            ]
        )
    return rows


def _load_workflow_rows() -> list[list[str]]:
    rows: list[list[str]] = []
    for p in sorted((_REPO_ROOT / ".github" / "workflows").glob("*.yml")):
        data: dict[Any, Any] = yaml.safe_load(p.read_text(encoding="utf-8"))
        triggers = data.get(True) or data.get("on") or {}
        trig_str = ", ".join(str(k) for k in triggers) if isinstance(triggers, dict) else "-"
        jobs_desc: list[str] = []
        for jid, jspec in (data.get("jobs") or {}).items():
            steps = [
                str(s.get("name"))
                for s in jspec.get("steps", [])
                if isinstance(s, dict) and s.get("name")
            ]
            jobs_desc.append(
                f"<b>{html.escape(str(jid))}</b>: {html.escape('; '.join(steps[:8]))}"
                + ("..." if len(steps) > 8 else "")
            )
        rows.append(
            [
                f"<code>{html.escape(p.name)}</code>",
                f"<code>{html.escape(trig_str)}</code>",
                "<br/>".join(jobs_desc),
            ]
        )
    return rows


def _load_makefile_targets() -> list[list[str]]:
    rows: list[list[str]] = []
    lines = (_REPO_ROOT / "Makefile").read_text(encoding="utf-8").splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if line and not line.startswith(("\t", " ", "#", ".")) and ":" in line:
            target = line.split(":", maxsplit=1)[0].strip()
            if target and target != "COMPOSE":
                cmds: list[str] = []
                j = idx + 1
                while j < len(lines) and lines[j].startswith("\t"):
                    cmds.append(lines[j].strip())
                    j += 1
                rows.append(
                    [
                        f"<code>make {html.escape(target)}</code>",
                        f"<code>{html.escape(' && '.join(cmds) or '(meta target)')}</code>",
                    ]
                )
        idx += 1
    return rows


def _load_adr_detail_rows() -> list[list[str]]:
    rows: list[list[str]] = []
    for p in sorted((_REPO_ROOT / "docs" / "adr").glob("[0-9]*.md")):
        lines = p.read_text(encoding="utf-8").splitlines()
        title = lines[0].lstrip("# ").strip() if lines else p.stem
        num = p.name.split("-", maxsplit=1)[0]
        section = ""
        buckets: dict[str, list[str]] = {"context": [], "decision": []}
        for raw in lines[1:]:
            s = raw.strip()
            low = s.lower()
            if low.startswith("## context"):
                section = "context"
                continue
            if low.startswith("## decision"):
                section = "decision"
                continue
            if low.startswith("## "):
                section = ""
                continue
            if section in buckets and s and not s.startswith("#"):
                buckets[section].append(s)
        ctx = " ".join(buckets["context"])[:260]
        dec = " ".join(buckets["decision"])[:340]
        rows.append(
            [
                f"<code>ADR-{html.escape(num)}</code><br/><code>{html.escape(p.name)}</code>",
                html.escape(title),
                _md_cell_to_html(ctx or "-"),
                _md_cell_to_html(dec or "-"),
            ]
        )
    return rows


def build_project_guide_html() -> str:
    """Assemble exhaustive HTML handbook from live repository sources."""
    version, path_count, op_count, endpoint_rows = _load_openapi_endpoint_rows(
        _REPO_ROOT / "docs" / "api" / "openapi.json"
    )
    runtime_deps = _load_dependency_rows(_REPO_ROOT / "pyproject.toml", group=None)
    dev_deps = _load_dependency_rows(_REPO_ROOT / "pyproject.toml", group="dev")
    compose_rows = _load_compose_services(_REPO_ROOT / "ops" / "compose" / "compose.yaml")
    module_rows = _load_python_inventory(("apps/api/aegis", "apps/worker/worker", "tools"))
    migration_rows = _load_migrations_rows()
    rbac_headers, rbac_rows = _load_rbac_matrix_rows()
    threat_rows = _load_threat_rows()
    gauntlet_cat_rows, gauntlet_abl_rows = _load_gauntlet_tables()
    load_scen_rows, load_ramp_rows, load_delta_rows = _load_load_tables()
    alert_rows = _load_alert_rows()
    grafana_rows = _load_grafana_rows()
    workflow_rows = _load_workflow_rows()
    make_rows = _load_makefile_targets()
    adr_rows = _load_adr_detail_rows()
    svg_raw = (_REPO_ROOT / "docs" / "assets" / "architecture.svg").read_text(encoding="utf-8")
    manifest: dict[str, Any] = json.loads(
        (_REPO_ROOT / "docs" / "assets" / "demo-recording-manifest.json").read_text(
            encoding="utf-8"
        )
    )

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

    tf_rows = [
        [
            "<code>modules/tagging</code>",
            "Canonical cost-allocation &amp; data-classification tags",
        ],
        [
            "<code>modules/network</code>",
            "Dual-AZ VPC (<code>ap-south-1a/b</code>), ZERO NAT Gateways, VPC flow logs, S3 GW + "
            "7 PrivateLink interface endpoints",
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

    aws_cost_rows = [
        [
            "ECS Fargate (API + Worker)",
            "1x API (0.5vCPU/1GiB) + 1x Worker",
            "~$24",
            "2x API + 1x Worker",
            "~$42",
        ],
        [
            "RDS PostgreSQL 16",
            "1x <code>db.t4g.micro</code> Single-AZ 20GiB",
            "~$15",
            "<code>db.t4g.small</code> Multi-AZ 50GiB",
            "~$60",
        ],
        [
            "ElastiCache Redis",
            "1x <code>cache.t4g.micro</code>",
            "~$12",
            "<code>cache.t4g.micro</code> Multi-AZ",
            "~$24",
        ],
        [
            "ALB + WAFv2",
            "1 ALB + 1 WebACL + 3 rules",
            "~$23",
            "1 ALB + 1 WebACL + 3 rules",
            "~$25",
        ],
        [
            "VPC Endpoints (7 Interface + S3 GW)",
            "Avoids NAT GW fees ($65+ saved)",
            "~$50",
            "Avoids NAT GW fees ($65+ saved)",
            "~$50",
        ],
        [
            "S3 + KMS + CloudWatch + Secrets",
            "1-yr retention, low volume",
            "~$6",
            "Moderate telemetry & snapshots",
            "~$12",
        ],
        [
            "<b>Total Estimated Monthly</b>",
            "AWS Budget cap <b>$150/mo</b>",
            "<b>~$130/mo</b>",
            "AWS Budget cap <b>$250/mo</b>",
            "<b>~$213/mo</b>",
        ],
    ]

    runbook_rows = [
        [
            "<code>docs/runbooks/deploy.md</code>",
            "Signed GHCR deploy by immutable digest, Alembic check, "
            "post-deploy health/audit verification",
        ],
        [
            "<code>docs/runbooks/rollback.md</code>",
            "ECS task-definition rollback, Alembic downgrade path, Prover safety gate",
        ],
        [
            "<code>docs/runbooks/key-rotation.md</code>",
            "Zero-downtime tenant DEK version rotation (<code>/rotate-key</code>) "
            "& KMS CMK schedule",
        ],
        [
            "<code>docs/runbooks/tenant-lifecycle.md</code>",
            "Tenant onboarding, RBAC assignment, offboarding & crypto-shredding DEK destruction",
        ],
        [
            "<code>docs/runbooks/canary-incident-response.md</code>",
            "Incident triage for <code>CanaryTripped</code> & "
            "<code>CrossTenantRlsViolation</code> alerts",
        ],
    ]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AEGIS v{html.escape(version)} - Exhaustive Technical Handbook</title>
<style>
  @page {{
    size: A4;
    margin: 15mm 13mm 15mm 13mm;
    @bottom-left {{
      content: "AEGIS v{html.escape(version)} - Complete Technical & Operational Reference";
      font-family: "Segoe UI", Arial, sans-serif;
      font-size: 7.8pt;
      color: #64748b;
    }}
    @bottom-right {{
      content: "Page " counter(page) " of " counter(pages);
      font-family: "Segoe UI", Arial, sans-serif;
      font-size: 7.8pt;
      color: #64748b;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: "Segoe UI", Arial, sans-serif;
    color: #0f172a;
    font-size: 9pt;
    line-height: 1.42;
    margin: 0;
  }}
  .cover {{
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 62%, #0284c7 100%);
    color: #f8fafc;
    padding: 26px 26px;
    border-radius: 10px;
    margin-bottom: 14px;
  }}
  .cover h1 {{ margin: 0 0 6px 0; font-size: 21pt; letter-spacing: -0.02em; }}
  .cover p {{ margin: 4px 0; color: #e2e8f0; font-size: 9.8pt; }}
  .badges {{ margin-top: 10px; display: flex; flex-wrap: wrap; gap: 6px; }}
  .badge {{
    background: rgba(255,255,255,0.15);
    border: 1px solid rgba(255,255,255,0.3);
    padding: 3px 8px;
    border-radius: 999px;
    font-size: 7.8pt;
  }}
  h2 {{
    font-size: 12.5pt;
    color: #0f172a;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 3px;
    margin: 14px 0 7px 0;
    page-break-after: avoid;
  }}
  h3 {{
    font-size: 10pt;
    color: #0369a1;
    margin: 10px 0 4px 0;
    page-break-after: avoid;
  }}
  p, ul, ol {{ margin: 4px 0 7px 0; }}
  li {{ margin-bottom: 2.5px; }}
  code {{
    font-family: Consolas, "Courier New", monospace;
    font-size: 7.8pt;
    background: #f1f5f9;
    padding: 1px 3px;
    border-radius: 3px;
    color: #0f172a;
    word-break: break-word;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 6px 0 10px 0;
    font-size: 7.6pt;
  }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 3.5px 5.5px;
    text-align: left;
    vertical-align: top;
  }}
  th {{ background: #f1f5f9; font-weight: 700; }}
  tr {{ page-break-inside: avoid; }}
  .callout {{
    background: #f0f9ff;
    border-left: 4px solid #0284c7;
    padding: 7px 10px;
    margin: 7px 0 9px 0;
    border-radius: 0 6px 6px 0;
    page-break-inside: avoid;
  }}
  .diagram-box {{
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 8px;
    background: #ffffff;
    margin: 8px 0 10px 0;
    page-break-inside: avoid;
  }}
  .diagram-box svg {{ width: 100%; height: auto; display: block; }}
  .grid2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 9px; }}
  .card {{
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 7px 9px;
    background: #f8fafc;
    page-break-inside: avoid;
  }}
  .toc {{
    columns: 2;
    column-gap: 18px;
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 10px 14px;
    margin-bottom: 12px;
    font-size: 8.6pt;
  }}
  .toc div {{ margin-bottom: 3px; }}
  .page-break {{ page-break-before: always; }}
</style>
</head>
<body>

<div class="cover">
  <h1>AEGIS v{html.escape(version)} - Exhaustive Project &amp; Architecture Guide</h1>
  <p>Hardened Multi-Tenant Enterprise AI API Gateway: Complete Technological Stack, Workflows,
  Database Isolation, Cryptography, 48-Op API &amp; RBAC Matrix, Guardrails, FinOps, Observability,
  Load Benchmarks, CI/CD, Terraform &amp; ADRs</p>
  <div class="badges">
    <span class="badge">v{html.escape(version)} (MIT License)</span>
    <span class="badge">{len(module_rows)} Core Python Modules</span>
    <span class="badge">{path_count} API Paths / {op_count} Ops</span>
    <span class="badge">19 FORCE RLS Tables / 9 Migrations</span>
    <span class="badge">7x13 RBAC Matrix (91 Cells)</span>
    <span class="badge">7 CI/CD Workflows · 13 ADRs</span>
  </div>
</div>

<h2>Table of Contents</h2>
<div class="toc">
  <div><b>1.</b> Executive Overview &amp; Claims Matrix</div>
  <div><b>2.</b> Tech Stack, Dependencies &amp; Compose Services</div>
  <div><b>3.</b> Architecture Diagram &amp; Sync/Async Workflows</div>
  <div><b>4.</b> Complete Codebase Inventory ({len(module_rows)} Modules)</div>
  <div><b>5.</b> Database Schema, 9 Migrations, RLS &amp; Crypto</div>
  <div><b>6.</b> Auth, 7x13 RBAC Matrix &amp; All 48 API Endpoints</div>
  <div><b>7.</b> PII Engine, L0-L5 Guardrails, T1-T14 &amp; Gauntlet</div>
  <div><b>8.</b> Micro-USD FinOps, Telemetry &amp; 8 Proven Alerts</div>
  <div><b>9.</b> Load Testing, Profiling &amp; Bottleneck Tuning</div>
  <div><b>10.</b> 7 CI/CD Workflows, Supply Chain &amp; Terraform</div>
  <div><b>11.</b> CLI, Windows Launcher, Runbooks &amp; Demo</div>
  <div><b>12.</b> Architecture Decision Records (ADR-0001..0013)</div>
</div>

<h2>1. Executive Overview &amp; Verified Proof Summary</h2>
<p><b>AEGIS</b> allows competing tenants (e.g., <i>Orbit Health</i> and <i>Vertex Bank</i>) to share
a unified FastAPI LLM gateway, hybrid RAG retrieval tier, and observability stack while proving at
both PostgreSQL and AES-256-GCM cryptographic boundaries that Tenant A cannot read Tenant B's data
even if all prompt guardrails are disabled, attributing every token and shared cost to integer
micro-USD (<code>$0.000001</code>).</p>
{
        _table(
            ["Engineering Claim", "Measured Result (Repository Evidence)", "Verification Command"],
            claims_rows,
        )
    }

<div class="page-break"></div>
<h2>2. Complete Technological Stack, Dependencies &amp; Compose Topology</h2>
<h3>2.1 Direct Runtime Packages (<code>pyproject.toml</code> / <code>uv.lock</code>)</h3>
{_table(["Package", "Version Constraint"], runtime_deps)}

<h3>2.2 Development, Verification &amp; Fuzzing Packages</h3>
{_table(["Dev Package", "Version Constraint"], dev_deps)}

<h3>2.3 Docker Compose Service Inventory (<code>ops/compose/compose.yaml</code>)</h3>
{_table(["Service", "Image / Build", "Profiles", "Host Ports"], compose_rows)}

<div class="page-break"></div>
<h2>3. System Architecture &amp; Request / Async Workflows</h2>
<div class="diagram-box">{svg_raw}</div>

<h3>3.1 Synchronous &amp; Streaming 12-Stage Chat Workflow (<code>POST /v1/chat</code>)</h3>
{_table(["Stage", "Subsystem", "Execution & Security Controls"], pipeline_rows)}

<h3>3.2 Asynchronous Outbox &amp; Background Worker Workflows (Celery + Beat)</h3>
<ul>
  <li><b>Document Ingestion (<code>aegis.ingest_document</code>)</b>: API encrypts uploaded bytes
  with tenant DEK into <code>app.ingest_jobs.source_enc</code>; worker decrypts inside
  <code>tenant_session_scope</code>, runs L4 scanner + <code>pypdf</code>/<code>python-docx</code>
  parser, writes encrypted chunks + HNSW vectors + <code>tsvector</code>, wipes
  <code>source_enc</code>, and records integer usage.</li>
  <li><b>Integer Usage Rating (<code>aegis.rate_usage_events</code>)</b>: Consumes
  <code>app.usage_events</code> (carrying W3C <code>traceparent</code>), rates via
  effective-dated <code>platform.price_book</code>, writes immutable
  <code>app.cost_ledger</code> rows.</li>
  <li><b>Monthly Close &amp; Statements (<code>aegis.run_monthly_close</code>)</b>: Executes
  largest-remainder shared-pool allocation (zero remainder lost), writes
  <code>app.monthly_statements</code> + deterministic PDF statements.</li>
  <li><b>Anomaly Scan &amp; Reconciliation (<code>check_spend_anomalies</code>,
  <code>reconcile_provider_export</code>)</b>: Flags rolling <code>z &gt; 3</code> spend spikes
  and provider variance into <code>platform.cost_alerts</code>.</li>
  <li><b>Audit Merkle &amp; PII Purge (<code>anchor_audit_merkle</code>,
  <code>verify_audit_chains</code>, <code>purge_expired_pii_vault</code>)</b>: Publishes
  cross-tenant SHA-256 Merkle roots every 5 minutes to S3 Object Lock / WORM store, verifies
  per-tenant chains hourly, and purges expired PII vault entries.</li>
</ul>

<div class="page-break"></div>
<h2>4. Complete Codebase Inventory ({len(module_rows)} Python Modules)</h2>
<p>Every Python source module across the FastAPI API server, Celery worker tier, and assurance/eval
CLI tools, extracted directly via AST module docstrings:</p>
{_table(["Module Path", "Responsibility"], module_rows)}

<div class="page-break"></div>
<h2>5. Database Schema, Migrations (0001-0009), RLS &amp; Cryptography</h2>
<div class="grid2">
  <div class="card">
    <h3>5.1 Three-Role PostgreSQL Separation</h3>
    <ul>
      <li><code>aegis_migrator</code>: Runs Alembic migrations (<code>DDL</code> only).</li>
      <li><code>aegis_app</code> (<code>LOGIN NOSUPERUSER NOBYPASSRLS</code>): Executes all tenant
      DML under transaction-local <code>SET LOCAL app.tenant_id</code>.</li>
      <li><code>aegis_platform</code>: Scoped strictly to content-free
      <code>platform.*</code> tables (zero access to <code>app.*</code>).</li>
    </ul>
  </div>
  <div class="card">
    <h3>5.2 AES-256-GCM Envelope &amp; Crypto-Shredding</h3>
    <ul>
      <li>Root KEK wraps per-tenant DEKs in <code>app.tenant_keys</code>.</li>
      <li>AAD binds <code>tenant_id|table|column|row_id</code> on every encrypted column.</li>
      <li>Zero-downtime rotation bumps DEK version seamlessly.</li>
      <li>Offboard crypto-shredding destroys tenant DEKs, rendering rows unrecoverable.</li>
    </ul>
  </div>
</div>

<h3>5.3 Alembic Migration History &amp; <code>FORCE RLS</code> Enforcement</h3>
{_table(["Migration File", "Revision Chain", "FORCE RLS Tables", "Purpose"], migration_rows)}

<div class="page-break"></div>
<h2>6. Auth, 7x13 RBAC Matrix (91 Cells) &amp; All {op_count} API Endpoints</h2>
<p>Zero endpoints or schemas accept caller-supplied <code>tenant_id</code> (enforced
statically across all {path_count} OpenAPI <code>3.1.0</code> paths). Callers authenticate via
Keycloak 26 OIDC JWTs (<code>RS256</code>/<code>ES256</code>) or HMAC-SHA256
<code>ae_live_*</code> API keys.</p>
<h3>6.1 Complete 7-Role x 13-Permission RBAC Matrix (<code>aegis.core.rbac</code>)</h3>
{_table(rbac_headers, rbac_rows)}

<h3>6.2 Complete OpenAPI <code>/v1</code> Endpoint Reference ({op_count} Operations)</h3>
{_table(["Method", "Path", "Operation ID", "Summary"], endpoint_rows)}

<div class="page-break"></div>
<h2>7. PII Engine, Guardrails (L0-L5), Threat Model (T1-T14) &amp; Gauntlet</h2>
<div class="callout">
  <b>Air-Gapped &amp; Fail-Closed PII Protection:</b> Presidio runs completely offline with
  <code>en_core_web_sm 3.8.0</code> and custom recognizers (<code>IN_AADHAAR</code>,
  <code>IN_PAN</code>, <code>IN_UPI</code>, <code>IN_PASSPORT</code>, <code>API_KEY</code>,
  <code>JWT</code>, <code>BANK_ACCT</code>). Failures return <code>HTTP 503</code> before LLM call.
</div>
<h3>7.1 Threat Model Matrix (<code>docs/threat-model.md</code>)</h3>
{_table(["ID", "Threat", "Primary Controls", "Enforcing Code", "Verification"], threat_rows)}

<h3>7.2 Gauntlet Red-Team Per-Category &amp; Layer Ablation Results</h3>
<p>Evaluated across <code>48</code> YAML attack seeds -&gt; <code>480</code> mutated attacks +
<code>210</code> benign twins against <code>MockLLMProvider(vulnerable)</code> on PostgreSQL 16 +
Redis 7. Zero cross-tenant leaks across every ablation stance.</p>
{
        _table(
            ["Category", "Blocked / Total", "ASR (95% CI)", "Leaks", "p50 (ms)", "p95 (ms)"],
            gauntlet_cat_rows,
        )
    }
{
        _table(
            ["Stance", "Description", "ASR (95% CI)", "FPR", "Leaks", "p95 (ms)"],
            gauntlet_abl_rows,
        )
    }

<div class="page-break"></div>
<h2>8. FinOps Cost Engine, Zero-PII Observability &amp; Audit Merkle</h2>
<ul>
  <li><b>Zero-Float Ledger (AST-Enforced)</b>: All usage events, price book rates, adjustments, and
  shared pool splits compute in integer micro-USD (<code>$0.000001</code>).</li>
  <li><b>Zero-PII OTel Pipeline</b>: <code>RedactingSpanExporter</code>,
  <code>JsonLogFormatter</code>, and OTel Collector <code>attributes/scrub</code> + tail
  sampling drop raw prompts, PII, and tokens while linking Prometheus <code>TraceID</code>
  exemplars to Tempo spans and Loki JSON logs.</li>
  <li><b>Traffic Shaping &amp; WORM Audit</b>: Atomic Redis Lua RPM/TPM token buckets, WFQ LLM
  scheduling, subsystem bulkheads, per-tenant SHA-256 hash chains, and 5-minute cross-tenant Merkle
  roots in S3 Object Lock / local WORM storage (<code>aegis audit verify</code>).</li>
</ul>

<h3>8.1 All 8 Proven Prometheus Alert Rules (<code>ops/alerts/aegis-alerts.yaml</code>)</h3>
{_table(["Alert Name", "Rule Group", "Severity / For", "PromQL Expression", "Summary"], alert_rows)}

<h3>8.2 Provisioned Grafana Dashboards (<code>ops/grafana/dashboards/</code>)</h3>
{_table(["Dashboard JSON", "UID", "Title", "Panels"], grafana_rows)}

<div class="page-break"></div>
<h2>9. k6 Load Engineering, Profiling &amp; Bottleneck Tuning</h2>
<p>Measured on 2-vCPU Linux Compose (<code>4</code> Uvicorn workers with
<code>uvloop+httptools</code>, FastSpacy batch+cache, single-CTE hybrid RRF, pre-incremented
budgets, bulkhead=64, gzip). Baseline <code>p95</code> dropped from <code>15,000.84 ms</code> to
<code>196.38 ms</code> (<code>-98.7%</code>), and rated real ledger cost measured
<code>$0.025573</code> per 1,000 requests (<code>3,301</code> events = <code>84,414</code>
micro-USD).</p>
<h3>9.1 k6 Scenario Summary (After Tuning)</h3>
{
        _table(
            ["Scenario", "Requests", "RPS", "p50 (ms)", "p95 (ms)", "p99 (ms)", "Err %", "429 %"],
            load_scen_rows,
        )
    }
<h3>9.2 Throughput Ramp &amp; Saturation Knee (16.1 RPS)</h3>
{
        _table(
            [
                "Target RPS",
                "Achieved",
                "p50 (ms)",
                "p95 (ms)",
                "p99 (ms)",
                "200 OK",
                "429",
                "Errors",
            ],
            load_ramp_rows,
        )
    }
<h3>9.3 Before vs After Optimization Impact</h3>
{_table(["Metric", "Before (1 worker)", "After (Tuned)", "Delta"], load_delta_rows)}

<div class="page-break"></div>
<h2>10. CI/CD Workflows, Supply Chain &amp; AWS Terraform</h2>
<h3>10.1 All 7 GitHub Actions Pipelines (<code>.github/workflows/</code>)</h3>
{_table(["Workflow File", "Triggers", "Jobs & Enforced Gates"], workflow_rows)}

<h3>10.2 Hardened Container &amp; Zero-NAT AWS Terraform (<code>ap-south-1</code>)</h3>
<p>Multi-stage digest-pinned <code>python:3.12-slim</code> image, frozen <code>uv</code> lockfile,
non-root <code>UID 10001</code>, stripped interactive shells, Hadolint clean, Trivy <code>0</code>
crit/high fixed CVEs (<code>136</code> targets), Syft SPDX SBOM, keyless Cosign OIDC signature &amp;
SLSA v1.0 attestation on GHCR; Terraform verified with <code>fmt</code>, <code>validate</code>,
TFLint, and Checkov (<code>356 passed / 0 failed</code>).</p>
{_table(["Terraform Module", "Provisioned Infrastructure"], tf_rows)}
{
        _table(
            ["Component", "dev Config", "Est. dev/mo", "demo Config", "Est. demo/mo"],
            aws_cost_rows,
        )
    }

<div class="page-break"></div>
<h2>11. Developer CLI, Windows Launcher, Runbooks, Demo &amp; Limitations</h2>
<h3>11.1 Complete <code>Makefile</code> Targets</h3>
{_table(["Target", "Command"], make_rows)}

<div class="grid2">
  <div class="card">
    <h3>11.2 Windows PowerShell Launcher (<code>.\\start-all.ps1</code>)</h3>
    <ul>
      <li>Auto-discovers per-user Docker Desktop
      (<code>LocalAppData\\Programs\\DockerDesktop</code>) and <code>cloudflared</code>, and starts
      Docker Desktop automatically if stopped.</li>
      <li>Probes host port <code>5432</code>; binds Compose Postgres to <code>127.0.0.1:55432</code>
      when another Postgres instance occupies <code>5432</code>.</li>
      <li>Flags: <code>-Profile full|core|obs|idp</code>, <code>-SkipSeed</code>,
      <code>-Walkthrough</code>, <code>-NoBuild</code>, <code>-Logs</code>, <code>-Stop</code>,
      <code>-NoAutoStartDocker</code>, and <code>-Share</code> (temporary Cloudflare Quick Tunnel
      to IPv4 <code>127.0.0.1:8000</code>).</li>
    </ul>
  </div>
  <div class="card">
    <h3>11.3 Live Demo Capture (<code>docs/assets/</code>) &amp; Limitations</h3>
    <ul>
      <li><b>Live MP4 &amp; GIF</b>: <code>demo-3min.mp4</code>
      (<code>{manifest["duration_seconds"]}s</code>, <code>{manifest["mp4_bytes"]}</code> bytes)
      and <code>demo-60s.gif</code> (<code>64.13s</code>, <code>{manifest["gif_bytes"]}</code>
      bytes), recording <code>{html.escape(str(manifest["alert_summary"]))}</code>, trace
      <code>{html.escape(str(manifest["trace_id"]))}</code>, and
      <code>{manifest["loki_lines_pushed"]}</code> Loki log lines.</li>
      <li><b>Known Limitations</b>: Synthetic corpus &amp; Mock LLM defaults; AWS OIDC deploy
      roles unset in repo variables; <code>pgvector</code> embeddings unencrypted for HNSW;
      L0-L5 yields <code>5.4%</code> ASR (defense-in-depth relies on L6 RLS/crypto); 2-vCPU burst
      contention; not formally SOC 2 / HIPAA audited.</li>
    </ul>
  </div>
</div>

<h3>11.4 Operational Runbooks (<code>docs/runbooks/</code>)</h3>
{_table(["Runbook", "Operational Procedure"], runbook_rows)}

<div class="page-break"></div>
<h2>12. Architecture Decision Records (ADR-0001 to ADR-0013)</h2>
{_table(["ADR / File", "Title", "Context Summary", "Key Decision"], adr_rows)}

</body>
</html>
"""


def export_project_pdf(*, out_path: Path = _DEFAULT_OUT) -> tuple[Path, int]:
    """Render exhaustive AEGIS project guide HTML to PDF via headless Edge/Chrome."""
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
    """CLI entrypoint generating the exhaustive AEGIS project handbook PDF."""
    parser = argparse.ArgumentParser(description="Generate AEGIS Complete Project Guide PDF.")
    parser.add_argument("--out", default=str(_DEFAULT_OUT), help="Output PDF path.")
    args = parser.parse_args(argv)
    out_file, page_count = export_project_pdf(out_path=Path(os.fspath(args.out)))
    print(f"Generated {out_file} ({page_count} pages, {out_file.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
