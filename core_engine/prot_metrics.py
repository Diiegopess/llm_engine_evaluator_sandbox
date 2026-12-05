"""Cálculo determinista de cumplimiento, compatibilidad y métricas del laboratorio."""

from typing import Any, List, Optional

from core_engine.prot_entity_extractor import matches_version
from core_engine.prot_models import AuditRule, ControlFinding, EvaluationSummary, FindingStatus
from llm_evaluator.prot_schemas import RuleLLMReading


def check_version_compatibility(rule: AuditRule, fw_version: str) -> Optional[str]:
    """Devuelve un motivo si la regla no aplica al firmware del respaldo; None si es compatible."""
    if rule.min_version and not matches_version(fw_version, f">={rule.min_version}"):
        return f"Requiere FortiOS >= {rule.min_version} (equipo en {fw_version})."
    if rule.max_version and not matches_version(fw_version, f"<={rule.max_version}"):
        return f"Aplica hasta FortiOS <= {rule.max_version} (equipo en {fw_version})."
    return None


def is_scope_compatible(rule_scope: str, is_global_scope: bool) -> bool:
    """Verifica si el ámbito de la regla (GLOBAL o VDOM) coincide con el subárbol evaluado."""
    scope_up = (rule_scope or "GLOBAL").strip().upper()
    if scope_up in ("GLOBAL", "SYSTEM"):
        return is_global_scope
    if scope_up in ("VDOM", "ALL"):
        return not is_global_scope
    return True


def build_not_applicable_finding(
    rule: AuditRule,
    scope_name: str,
    reason: str,
    llm_ms: float = 0.0,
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
        llm_ms=round(llm_ms, 2),
    )


def score_llm_reading(
    rule: AuditRule,
    scope_name: str,
    reading: RuleLLMReading,
    elapsed_ms: float = 0.0,
) -> ControlFinding:
    """Convierte las observaciones estructuradas del LLM en un estado y puntaje determinista."""
    obs_dicts = [o.model_dump() for o in reading.observations]
    evaluable = [o for o in obs_dicts if o.get("matches_requirement") is not None]

    if not evaluable:
        status = FindingStatus.NOT_APPLICABLE
        score = 100.0
    else:
        passed_count = sum(1 for o in evaluable if o.get("matches_requirement") is True)
        total = len(evaluable)
        score = round((passed_count / total) * 100.0, 2)
        if passed_count == total:
            status = FindingStatus.PASSED
        elif passed_count == 0:
            status = FindingStatus.FAILED
        else:
            status = FindingStatus.PARTIAL

    return ControlFinding(
        rule_id=rule.id,
        title=rule.title,
        scope=scope_name,
        entity=rule.entity,
        status=status,
        compliance_score=score,
        summary=reading.summary_explanation,
        observations=obs_dicts,
        remediation=rule.remediation,
        llm_ms=round(elapsed_ms, 2),
    )


def summarize_findings(findings: List[ControlFinding]) -> EvaluationSummary:
    """Consolida métricas globales a partir de todos los hallazgos evaluados."""
    total_controls = len(findings)
    total_passed = sum(1 for f in findings if f.status == FindingStatus.PASSED)
    total_partial = sum(1 for f in findings if f.status == FindingStatus.PARTIAL)
    total_failed = sum(1 for f in findings if f.status == FindingStatus.FAILED)
    total_na = sum(1 for f in findings if f.status == FindingStatus.NOT_APPLICABLE)

    applicable = [f for f in findings if f.status != FindingStatus.NOT_APPLICABLE]
    if not applicable:
        global_score = 100.0
    else:
        global_score = round(sum(f.compliance_score for f in applicable) / len(applicable), 2)

    return EvaluationSummary(
        score=global_score,
        total_controls=total_controls,
        total_passed=total_passed,
        total_partial=total_partial,
        total_failed=total_failed,
        total_not_applicable=total_na,
        findings=[f.to_dict() for f in findings],
    )