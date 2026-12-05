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


def _clean_entity_name(raw: Any) -> str:
    clean = str(raw or "").strip().lstrip("/")
    for prefix in ("api/v2/cmdb/", "api/v2/", "cmdb/"):
        if clean.startswith(prefix):
            clean = clean[len(prefix) :]
            break
    return clean.replace(".", "/")


@dataclass
class AuditRule:
    """Representación normalizada de una regla en esquema plano con pistas semánticas."""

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
    mode: Optional[str] = None
    expected: Any = None
    forbidden: Any = None
    where: Dict[str, Any] = field(default_factory=dict)
    precondition: Dict[str, Any] = field(default_factory=dict)
    entities: List[str] = field(default_factory=list)
    remediation: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditRule":
        primary_entity = _clean_entity_name(data.get("entity") or "")
        entities = [
            _clean_entity_name(e)
            for e in (data.get("entities") or [])
            if _clean_entity_name(e)
        ]
        if primary_entity and primary_entity not in entities:
            entities.insert(0, primary_entity)

        requirement = str(
            data.get("requirement") or data.get("description") or data.get("title") or ""
        ).strip()
        mode = data.get("mode")

        return cls(
            id=str(data.get("id") or data.get("rule_id") or "RULE"),
            title=str(data.get("title") or data.get("name") or ""),
            entity=primary_entity or (entities[0] if entities else ""),
            requirement=requirement,
            scope=str(data.get("scope") or "GLOBAL").upper(),
            severity=str(data.get("severity") or "MEDIUM").upper(),
            category=str(data.get("category") or "General"),
            standard=str(data.get("standard") or "CIS"),
            min_version=data.get("min_version"),
            max_version=data.get("max_version"),
            fields=list(data.get("fields") or []),
            mode=str(mode).strip() if mode else None,
            expected=data.get("expected"),
            forbidden=data.get("forbidden"),
            where=dict(data.get("where") or {}),
            precondition=dict(data.get("precondition") or {}),
            entities=entities,
            remediation=data.get("remediation"),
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
    parse_ms: float = 0.0
    extract_ms: float = 0.0
    llm_ms: float = 0.0
    ast_fragment_sent: Any = None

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
            "timings_ms": {
                "parse_ms": self.parse_ms,
                "extract_ms": self.extract_ms,
                "llm_ms": self.llm_ms,
            },
            "ast_fragment_sent": self.ast_fragment_sent,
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