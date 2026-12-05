"""Modelos de datos limpios y desacoplados para el laboratorio de auditoría."""

from dataclasses import dataclass, field
import enum
from typing import Any, Dict, List, Optional


class FindingStatus(str, enum.Enum):
    PASSED = "PASSED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class BackupMetadata:
    """Metadatos extraídos del encabezado y estructura general del backup FortiOS."""

    model: str = "FortiGate"
    version: str = "7.2.x"
    build: Optional[str] = None
    vdom_enabled: bool = False
    is_global_dump: bool = False
    vd_name: Optional[str] = None
    is_chassis_full: bool = False
    has_header: bool = False


@dataclass
class AuditRule:
    """Representación normalizada de una regla (soporta esquema reducido y catálogo heredado)."""

    id: str
    title: str
    entity: str
    requirement: str
    scope: str = "GLOBAL"
    severity: str = "MEDIUM"
    category: str = "General"
    standard: str = "CIS"
    min_version: Optional[str] = None
    max_version: Optional[str] = None
    fields: List[str] = field(default_factory=list)
    remediation: Optional[str] = None
    raw_checks: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditRule":
        spec = data.get("rule_spec") or data.get("condition") or {}
        compat = data.get("compatibility") or {}

        entity = (
            data.get("entity")
            or data.get("target_entity")
            or data.get("target_endpoint")
            or spec.get("target_entity")
            or spec.get("target_endpoint")
            or ""
        )
        clean_entity = str(entity).strip().lstrip("/")
        for prefix in ("api/v2/cmdb/", "api/v2/", "cmdb/"):
            if clean_entity.startswith(prefix):
                clean_entity = clean_entity[len(prefix) :]
                break
        clean_entity = clean_entity.replace(".", "/")

        raw_checks = spec.get("checks", []) if isinstance(spec, dict) else []
        requirement = str(data.get("requirement") or data.get("audit_criteria") or "").strip()
        if not requirement and raw_checks:
            descriptions = [
                str(c.get("description")).strip()
                for c in raw_checks
                if isinstance(c, dict) and c.get("description")
            ]
            requirement = " ".join(descriptions)
        if not requirement:
            requirement = str(data.get("description") or data.get("name") or data.get("title") or "")

        fields = list(data.get("fields") or [])
        if not fields and raw_checks:
            for chk in raw_checks:
                if isinstance(chk, dict) and chk.get("field"):
                    f_name = str(chk["field"]).strip()
                    if f_name not in fields:
                        fields.append(f_name)

        return cls(
            id=str(data.get("id") or data.get("rule_id") or data.get("code") or "RULE"),
            title=str(data.get("title") or data.get("name") or ""),
            entity=clean_entity,
            requirement=requirement,
            scope=str(data.get("scope") or "GLOBAL").upper(),
            severity=str(data.get("severity") or data.get("default_severity") or "MEDIUM").upper(),
            category=str(data.get("category") or "General"),
            standard=str(data.get("standard") or "CIS"),
            min_version=data.get("min_version") or compat.get("min_version"),
            max_version=data.get("max_version") or compat.get("max_version"),
            fields=fields,
            remediation=data.get("remediation") or spec.get("remediation_cmd"),
            raw_checks=raw_checks,
        )


@dataclass
class ControlFinding:
    """Resultado consolidado de un control en un ámbito específico."""

    rule_id: str
    title: str
    scope: str
    entity: str
    status: FindingStatus
    compliance_score: float
    summary: str
    observations: List[Dict[str, Any]] = field(default_factory=list)
    remediation: Optional[str] = None
    elapsed_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "scope": self.scope,
            "entity": self.entity,
            "status": self.status.value,
            "compliance_score": self.compliance_score,
            "summary": self.summary,
            "observations": self.observations,
            "remediation": self.remediation,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class EvaluationSummary:
    """Resumen numérico determinista de una corrida sobre uno o varios controles."""

    score: float
    total_controls: int
    total_passed: int
    total_partial: int
    total_failed: int
    total_not_applicable: int
    findings: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "total_controls": self.total_controls,
            "total_passed": self.total_passed,
            "total_partial": self.total_partial,
            "total_failed": self.total_failed,
            "total_not_applicable": self.total_not_applicable,
            "findings": self.findings,
        }