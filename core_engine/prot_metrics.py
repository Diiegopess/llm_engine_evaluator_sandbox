"""Cálculo determinista de compatibilidad, estados por control y métricas globales."""

from typing import List, Optional, Sequence

from core_engine.prot_entity_extractor import _parse_version
from core_engine.prot_models import (
    AuditRule,
    ControlFinding,
    EvaluationSummary,
    FindingStatus,
)
from llm_evaluator.prot_schemas import RuleLLMReading

PARTIAL_COMPLIANCE_THRESHOLD = 35.0


def is_scope_compatible(rule_scope: str, is_global: bool) -> bool:
    scope = (rule_scope or "GLOBAL").upper()
    if scope in ("BOTH", "ALL", "GLOBAL_AND_VDOM"):
        return True
    if is_global:
        return scope in ("GLOBAL", "SYSTEM", "CHASSIS")
    return scope in ("VDOM", "PARTITION", "TRAFFIC")


def check_version_compatibility(rule: AuditRule, fw_version: Optional[str]) -> Optional[str]:
    """Devuelve un motivo de incompatibilidad si la regla no aplica al firmware; None si aplica."""
    if not rule.min_version and not rule.max_version:
        return None
    if not fw_version:
        return "Versión de firmware no determinada."

    actual = _parse_version(str(fw_version))
    if actual is None:
        return f"No se pudo validar la versión de firmware '{fw_version}'."

    if rule.min_version:
        min_v = _parse_version(str(rule.min_version))
        if min_v and actual < min_v:
            return f"Firmware {fw_version} anterior al mínimo requerido ({rule.min_version})."

    if rule.max_version:
        max_v = _parse_version(str(rule.max_version))
        if max_v and actual > max_v:
            return f"Firmware {fw_version} superior al máximo soportado ({rule.max_version})."

    return None


def build_not_applicable_finding(
    rule: AuditRule,
    scope_name: str,
    reason: str,
) -> ControlFinding:
    return ControlFinding(
        rule_id=rule.id,
        title=rule.title,
        scope=scope_name,
        entity=rule.entity,
        status=FindingStatus.NOT_APPLICABLE,
        compliance_score=100.0,
        summary=reason,
        observations=[],
        remediation=rule.remediation,
        elapsed_ms=0.0,
    )


def score_llm_reading(
    rule: AuditRule,
    scope_name: str,
    reading: RuleLLMReading,
    elapsed_ms: float = 0.0,
    partial_threshold: float = PARTIAL_COMPLIANCE_THRESHOLD,
) -> ControlFinding:
    """Convierte las observaciones estructuradas del LLM en un ControlFinding determinista."""
    evaluable = [obs for obs in reading.observations if obs.matches_requirement is not None]
    obs_dicts = [obs.model_dump() for obs in reading.observations]

    if not evaluable:
        return ControlFinding(
            rule_id=rule.id,
            title=rule.title,
            scope=scope_name,
            entity=rule.entity,
            status=FindingStatus.NOT_APPLICABLE,
            compliance_score=100.0,
            summary=reading.summary_explanation,
            observations=obs_dicts,
            remediation=rule.remediation,
            elapsed_ms=elapsed_ms,
        )

    passed_units = sum(1 for obs in evaluable if obs.matches_requirement is True)
    total_units = len(evaluable)
    raw_score = round((passed_units / total_units) * 100, 2)

    if passed_units == total_units:
        status = FindingStatus.PASSED
    elif passed_units == 0 or raw_score < partial_threshold:
        status = FindingStatus.FAILED
    else:
        status = FindingStatus.PARTIAL

    return ControlFinding(
        rule_id=rule.id,
        title=rule.title,
        scope=scope_name,
        entity=rule.entity,
        status=status,
        compliance_score=raw_score,
        summary=reading.summary_explanation,
        observations=obs_dicts,
        remediation=rule.remediation,
        elapsed_ms=elapsed_ms,
    )


def summarize_findings(findings: Sequence[ControlFinding]) -> EvaluationSummary:
    """Agrega los hallazgos individuales en un resumen determinista de cumplimiento."""
    passed = 0
    partial = 0
    failed = 0
    not_applicable = 0
    evaluable_scores: List[float] = []

    for f in findings:
        if f.status == FindingStatus.NOT_APPLICABLE:
            not_applicable += 1
            continue

        evaluable_scores.append(f.compliance_score)
        if f.status == FindingStatus.PASSED:
            passed += 1
        elif f.status == FindingStatus.PARTIAL:
            partial += 1
        else:
            failed += 1

    global_score = round(sum(evaluable_scores) / len(evaluable_scores), 2) if evaluable_scores else 100.0
    return EvaluationSummary(
        score=global_score,
        total_controls=len(findings),
        total_passed=passed,
        total_partial=partial,
        total_failed=failed,
        total_not_applicable=not_applicable,
        findings=[f.to_dict() for f in findings],
    )