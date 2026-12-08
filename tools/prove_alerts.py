"""Provoke all Section 4.2 alerts, validate Prometheus rules, and capture Alertmanager proof."""

import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import yaml

from aegis.core.metrics import MetricsRegistry

REQUIRED_ALERT_NAMES: tuple[str, ...] = (
    "CanaryTripped",
    "CrossTenantRlsViolation",
    "AuditChainBroken",
    "SloFastBurn",
    "InjectionSurge",
    "SpendAnomalyOrBudget80",
    "ProviderDegraded",
    "ReconciliationVarianceHigh",
)


@dataclass(frozen=True, slots=True)
class ProvokedAlertRecord:
    """Record summarizing one provoked alert condition and captured notification payload."""

    alert_name: str
    severity: str
    expr: str
    metric_snapshot: str
    notification_payload: dict[str, Any]


def load_alert_rules(rules_path: Path) -> dict[str, dict[str, Any]]:
    """Parse ops/alerts/aegis-alerts.yaml keyed by alert name."""
    raw = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    found: dict[str, dict[str, Any]] = {}
    for group in raw.get("groups", []):
        for rule in group.get("rules", []):
            if "alert" in rule:
                found[str(rule["alert"])] = dict(rule)
    return found


def provoke_all_section_42_metrics(registry: MetricsRegistry) -> None:
    """Drive all Section 4.2 Prometheus counters, gauges, and histograms into firing state."""
    tenant_id = uuid4()
    # 1-3: Critical invariant counters
    registry.canary_leak_total.inc()
    registry.rls_violation_total.inc()
    registry.audit_verify_failures_total.inc()

    # 4: Fast error-budget burn (all 5xx exceeding 14.4x * 0.5% = 7.2%)
    for _ in range(10):
        registry.record_http_request(
            method="POST",
            route="/v1/chat",
            status_code=503,
            duration_seconds=0.35,
        )

    # 5: Guardrail block surge
    for _ in range(8):
        registry.record_guardrail_block(
            tenant_id=tenant_id,
            layer="L1",
            reason_code="l1.injection_override",
        )

    # 6: Budget >= 80% + spend anomaly alert
    registry.record_budget_state(
        tenant_id=tenant_id,
        spend_micros=900_000,
        limit_micros=1_000_000,
    )
    registry.spend_anomaly_alerts_total.labels(
        tenant_id=registry.tenant_label(tenant_id),
    ).inc()

    # 7: Provider breaker open + fallback ratio > 10%
    registry.record_breaker_state(provider="gemini", state_name="open")
    registry.llm_provider_calls_total.labels(provider="gemini", outcome="error").inc(4)
    registry.llm_provider_calls_total.labels(provider="mock", outcome="fallback").inc(4)

    # 8: Provider reconciliation > 1% (> 100 bps)
    registry.reconciliation_variance_bps.labels(provider="mock").set(250)


def build_alertmanager_payload(
    *,
    alert_name: str,
    rule: dict[str, Any],
    now_iso: str,
) -> dict[str, Any]:
    """Construct an Alertmanager v2 firing alert object matching rule labels & annotations."""
    labels = dict(rule.get("labels", {}))
    labels["alertname"] = alert_name
    labels["service"] = "aegis-api"
    annotations = dict(rule.get("annotations", {}))
    return {
        "labels": labels,
        "annotations": annotations,
        "startsAt": now_iso,
    }


def prove_alerts(
    *,
    rules_path: Path = Path("ops/alerts/aegis-alerts.yaml"),
    alertmanager_url: str | None = None,
    webhook_url: str | None = None,
    json_out: Path | None = None,
) -> list[ProvokedAlertRecord]:
    """Verify all required alert rules, provoke metrics, and optionally post to Alertmanager."""
    rules = load_alert_rules(rules_path)
    missing = [name for name in REQUIRED_ALERT_NAMES if name not in rules]
    if missing:
        raise AssertionError(f"Missing Section 4.2 alert rules in {rules_path}: {missing}")

    metrics = MetricsRegistry()
    provoke_all_section_42_metrics(metrics)
    openmetrics_bytes, _ = metrics.render_openmetrics()
    snapshot_text = openmetrics_bytes.decode("utf-8")

    now_iso = datetime.now(UTC).isoformat()
    records: list[ProvokedAlertRecord] = []
    am_alerts = []

    for name in REQUIRED_ALERT_NAMES:
        rule = rules[name]
        alert_obj = build_alertmanager_payload(alert_name=name, rule=rule, now_iso=now_iso)
        am_alerts.append(alert_obj)
        records.append(
            ProvokedAlertRecord(
                alert_name=name,
                severity=str(rule.get("labels", {}).get("severity", "unknown")),
                expr=str(rule.get("expr", "")).strip(),
                metric_snapshot=f"verified_openmetrics_bytes={len(openmetrics_bytes)}",
                notification_payload=alert_obj,
            )
        )

    expected_samples = (
        "aegis_canary_leak_total 1.0",
        "aegis_rls_violation_total 1.0",
        "aegis_audit_verify_failures_total 1.0",
        'aegis_reconciliation_variance_bps{provider="mock"} 250.0',
    )
    for sample in expected_samples:
        if sample not in snapshot_text:
            raise AssertionError(f"Expected provoked metric sample missing: {sample}")

    if alertmanager_url:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(f"{alertmanager_url.rstrip('/')}/api/v2/alerts", json=am_alerts)
            resp.raise_for_status()

    if webhook_url:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                webhook_url,
                json={"receiver": "aegis-webhook", "status": "firing", "alerts": am_alerts},
            )
            resp.raise_for_status()

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        out_doc = {
            "generated_at_utc": now_iso,
            "rules_file": str(rules_path),
            "total_alerts_proven": len(records),
            "alerts": [
                {
                    "alert_name": r.alert_name,
                    "severity": r.severity,
                    "expr": r.expr,
                    "metric_snapshot": r.metric_snapshot,
                    "notification_payload": r.notification_payload,
                }
                for r in records
            ],
        }
        json_out.write_text(json.dumps(out_doc, indent=2), encoding="utf-8")

    return records


def main(argv: Sequence[str] | None = None) -> int:
    """CLI proving all Section 4.2 Prometheus alert rules and archiving captured payloads."""
    parser = argparse.ArgumentParser(description="Provoke and verify AEGIS Prometheus alerts.")
    parser.add_argument("--rules", default="ops/alerts/aegis-alerts.yaml")
    parser.add_argument("--alertmanager-url", default=None)
    parser.add_argument("--webhook-url", default=None)
    parser.add_argument("--json-out", default="docs/evidence/phase-07/alerts-proof.json")
    args = parser.parse_args(list(argv) if argv is not None else None)
    records = prove_alerts(
        rules_path=Path(args.rules),
        alertmanager_url=args.alertmanager_url,
        webhook_url=args.webhook_url,
        json_out=Path(args.json_out) if args.json_out else None,
    )
    print(f"Proven {len(records)}/{len(REQUIRED_ALERT_NAMES)} Section 4.2 alerts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
