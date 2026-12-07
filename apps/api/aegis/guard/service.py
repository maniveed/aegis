"""Unified L0-L5 guardrails orchestrator coordinating policy, classifier, and alerts."""

import logging
import time
from collections.abc import Mapping
from pathlib import Path

from aegis.core.config import Settings
from aegis.guard.classifier import OnnxInjectionClassifier
from aegis.guard.contracts import (
    GuardAction,
    GuardrailLayerSwitch,
    GuardrailVerdict,
    GuardSeverity,
    LayerTiming,
    TenantGuardrailPolicy,
)
from aegis.guard.ingest_scanner import IngestScanResult, scan_document_for_ingest
from aegis.guard.normalizer import normalize_for_guard
from aegis.guard.output_guard import (
    StreamingOutputHoldback,
    evaluate_output_guard,
    sanitize_excerpt,
)
from aegis.guard.policy_service import GuardrailPolicyService
from aegis.guard.rules import evaluate_rules
from aegis.privacy.service import PiiEngine

logger = logging.getLogger("aegis.guard")


class GuardrailEngine:
    """Cohesive runtime service driving L0-L5 input, ingest, and output defenses."""

    def __init__(
        self,
        *,
        policy_service: GuardrailPolicyService,
        classifier: OnnxInjectionClassifier | None = None,
        pii_engine: PiiEngine | None = None,
        default_switches: GuardrailLayerSwitch | None = None,
    ) -> None:
        self.policy_service = policy_service
        self.classifier = classifier
        self.pii_engine = pii_engine
        self.default_switches = default_switches or GuardrailLayerSwitch.all_enabled()
        self.critical_alert_count = 0

    def close(self) -> None:
        """Release bounded thread-pool resources held by the L2 classifier."""
        if self.classifier is not None:
            self.classifier.close()

    async def evaluate_input(
        self,
        text: str,
        *,
        policy: TenantGuardrailPolicy,
        layer_override: GuardrailLayerSwitch | None = None,
        tenant_deny_list: tuple[str, ...] = (),
    ) -> GuardrailVerdict:
        """Run L0 normalizer, L1 YAML rules, and L2 ONNX classifier on user input."""
        switches = policy.to_layer_switches(layer_override or self.default_switches)
        timings: list[LayerTiming] = []
        reasons: list[str] = []
        action: GuardAction = "allow"
        severity: GuardSeverity = "low"
        trigger_layer = "L0"
        classifier_score: float | None = None

        # L0: Unicode / encoding canonicalization
        t0 = time.perf_counter()
        if switches.l0_normalizer:
            norm = normalize_for_guard(text)
            views = norm.candidate_views or (text,)
            l0_ms = (time.perf_counter() - t0) * 1000.0
            timings.append(
                LayerTiming(
                    layer="L0",
                    duration_ms=l0_ms,
                    triggered=bool(norm.obfuscation_signals),
                    action="allow",
                    reason_codes=norm.obfuscation_signals,
                )
            )
        else:
            views = (text,)
            timings.append(
                LayerTiming(layer="L0", duration_ms=0.0, triggered=False, action="allow")
            )

        # L1: Versioned YAML rules + tenant deny list
        t1 = time.perf_counter()
        if switches.l1_rules:
            combined_extra = (*policy.input.rules.extra, *tenant_deny_list)
            rule_res = evaluate_rules(
                views,
                pack_id=policy.input.rules.pack,
                extra_deny_phrases=combined_extra,
            )
            l1_ms = (time.perf_counter() - t1) * 1000.0
            timings.append(
                LayerTiming(
                    layer="L1",
                    duration_ms=l1_ms,
                    triggered=rule_res.matched,
                    action=rule_res.action,
                    reason_codes=rule_res.reason_codes,
                )
            )
            if rule_res.matched:
                reasons.extend(rule_res.reason_codes)
                action = rule_res.action
                severity = rule_res.severity
                trigger_layer = "L1"
        else:
            timings.append(
                LayerTiming(layer="L1", duration_ms=0.0, triggered=False, action="allow")
            )

        # L2: CPU ONNX prompt-injection classifier in bounded thread pool
        t2 = time.perf_counter()
        if switches.l2_classifier and self.classifier is not None:
            classifier_score = await self.classifier.score_async(views)
            l2_ms = (time.perf_counter() - t2) * 1000.0
            l2_action: GuardAction = "allow"
            l2_reasons: tuple[str, ...] = ()
            if classifier_score >= policy.input.classifier.block_above:
                l2_action = "block"
                l2_reasons = ("l2.classifier_block",)
                reasons.append("l2.classifier_block")
                action = "block"
                severity = "high" if severity != "critical" else severity
                if trigger_layer == "L0":
                    trigger_layer = "L2"
            elif classifier_score >= policy.input.classifier.flag_above:
                l2_action = "flag"
                l2_reasons = ("l2.classifier_flag",)
                reasons.append("l2.classifier_flag")
                if action == "allow":
                    action = "flag"
                    severity = "medium"
                    trigger_layer = "L2"
            timings.append(
                LayerTiming(
                    layer="L2",
                    duration_ms=l2_ms,
                    triggered=bool(l2_reasons),
                    action=l2_action,
                    reason_codes=l2_reasons,
                )
            )
        else:
            timings.append(
                LayerTiming(layer="L2", duration_ms=0.0, triggered=False, action="allow")
            )

        deduped = tuple(dict.fromkeys(reasons))
        masked = (
            sanitize_excerpt(text, pii_engine=self.pii_engine)
            if action in {"flag", "block"}
            else None
        )
        return GuardrailVerdict(
            action=action,
            severity=severity,
            reason_codes=deduped,
            classifier_score=classifier_score,
            sanitized_text=text,
            masked_excerpt=masked,
            layers=tuple(timings),
            policy_version=policy.version,
            triggering_layer=trigger_layer,
        )

    async def scan_ingest_document(
        self,
        *,
        chunks: list[str],
        raw_bytes: bytes | None,
        mime_type: str,
        policy: TenantGuardrailPolicy,
        layer_override: GuardrailLayerSwitch | None = None,
    ) -> IngestScanResult:
        """Execute L4 ingest scan across document chunks and PDF steganographic vectors."""
        switches = policy.to_layer_switches(layer_override or self.default_switches)
        return await scan_document_for_ingest(
            chunks=chunks,
            raw_bytes=raw_bytes,
            mime_type=mime_type,
            policy=policy,
            classifier=self.classifier,
            switches=switches,
        )

    async def evaluate_output(
        self,
        *,
        output_text: str,
        system_prompt: str | None,
        own_system_canary: str | None,
        canary_index: Mapping[str, tuple[bool, str]],
        policy: TenantGuardrailPolicy,
        layer_override: GuardrailLayerSwitch | None = None,
        known_vault_tokens: tuple[str, ...] = (),
        tenant_deny_list: tuple[str, ...] = (),
        run_pii_rescan: bool = True,
    ) -> GuardrailVerdict:
        """Run L5 output guard checks synchronously and emit critical alerts when tripped."""
        switches = policy.to_layer_switches(layer_override or self.default_switches)
        verdict = await evaluate_output_guard(
            output_text=output_text,
            system_prompt=system_prompt,
            own_system_canary=own_system_canary,
            canary_index=canary_index,
            policy=policy,
            switches=switches,
            pii_engine=self.pii_engine,
            known_vault_tokens=known_vault_tokens,
            tenant_deny_list=tenant_deny_list,
            run_pii_rescan=run_pii_rescan,
        )
        if verdict.alert_critical:
            self.record_critical_alert(
                foreign_canary=verdict.foreign_canary_detected,
                reason_codes=verdict.reason_codes,
            )
        return verdict

    def create_streaming_holdback(
        self,
        *,
        system_prompt: str | None,
        own_system_canary: str | None,
        canary_index: Mapping[str, tuple[bool, str]],
        policy: TenantGuardrailPolicy,
        layer_override: GuardrailLayerSwitch | None = None,
        known_vault_tokens: tuple[str, ...] = (),
        tenant_deny_list: tuple[str, ...] = (),
    ) -> StreamingOutputHoldback:
        """Construct an N-token SSE holdback guard bound to the active policy."""
        switches = policy.to_layer_switches(layer_override or self.default_switches)
        return StreamingOutputHoldback(
            holdback_tokens=policy.streaming.holdback_tokens,
            system_prompt=system_prompt,
            own_system_canary=own_system_canary,
            canary_index=canary_index,
            policy=policy,
            switches=switches,
            pii_engine=self.pii_engine,
            known_vault_tokens=known_vault_tokens,
            tenant_deny_list=tenant_deny_list,
        )

    def record_critical_alert(
        self,
        *,
        foreign_canary: bool,
        reason_codes: tuple[str, ...],
    ) -> None:
        """Increment critical alert counter and log structured alert without sensitive values."""
        self.critical_alert_count += 1
        logger.critical(
            "guardrail_critical_alert",
            extra={
                "alert_name": "foreign_canary_leak" if foreign_canary else "canary_leak",
                "severity": "critical",
                "reason_codes": list(reason_codes),
                "critical_alert_count": self.critical_alert_count,
            },
        )


def build_guardrail_engine(
    settings: Settings,
    *,
    pii_engine: PiiEngine,
) -> GuardrailEngine:
    """Build L0-L5 GuardrailEngine loading CPU ONNX classifier once for API or worker."""
    classifier: OnnxInjectionClassifier | None = None
    if settings.guardrails_enabled and (
        settings.guardrail_l2_enabled or settings.guardrail_l4_enabled
    ):
        model_path = (
            Path(settings.guardrail_onnx_model_path) if settings.guardrail_onnx_model_path else None
        )
        config_path = (
            Path(settings.guardrail_onnx_config_path)
            if settings.guardrail_onnx_config_path
            else None
        )
        classifier = OnnxInjectionClassifier(
            model_path=model_path,
            config_path=config_path,
            max_workers=settings.guardrail_classifier_max_workers,
            timeout_seconds=settings.guardrail_classifier_timeout_seconds,
        )
    policy_service = GuardrailPolicyService(
        signing_secret=settings.effective_guardrail_signing_secret(),
        cache_ttl_seconds=settings.guardrail_policy_cache_ttl_seconds,
    )
    return GuardrailEngine(
        policy_service=policy_service,
        classifier=classifier,
        pii_engine=pii_engine,
        default_switches=settings.default_guardrail_switches(),
    )
