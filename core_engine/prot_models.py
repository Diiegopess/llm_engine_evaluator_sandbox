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


def _collect_legacy_fields(node: Any, out: List[str]) -> None:
    if isinstance(node, dict):
        f_name = node.get("field")
        if f_name and str(f_name).strip() not in out:
            out.append(str(f_name).strip())
        for key in ("checks", "all_of", "any_of"):
            if isinstance(node.get(key), list):
                _collect_legacy_fields(node[key], out)
    elif isinstance(node, list):
        for item in node:
            _collect_legacy_fields(item, out)


def _collect_legacy_descriptions(node: Any, out: List[str]) -> None:
    if isinstance(node, dict):
        desc = node.get("description")
        if desc and str(desc).strip() not in out:
            out.append(str(desc).strip())
        for key in ("checks", "all_of", "any_of"):
            if isinstance(node.get(key), list):
                _collect_legacy_descriptions(node[key], out)
    elif isinstance(node, list):
        for item in node:
            _collect_legacy_descriptions(item, out)


def _collect_legacy_endpoints(node: Any, out: List[str]) -> None:
    if isinstance(node, dict):
        ep = node.get("target_endpoint") or node.get("target_entity")
        if ep:
            clean = _clean_entity_name(ep)
            if clean and clean not in out:
                out.append(clean)
        for key in ("checks", "all_of", "any_of"):
            if isinstance(node.get(key), list):
                _collect_legacy_endpoints(node[key], out)
    elif isinstance(node, list):
        for item in node:
            _collect_legacy_endpoints(item, out)


def _parse_legacy_filter(filter_node: Any) -> Dict[str, Any]:
    where: Dict[str, Any] = {}
    if not isinstance(filter_node, dict):
        return where

    if "all_of" in filter_node and isinstance(filter_node["all_of"], list):
        for sub in filter_node["all_of"]:
            where.update(_parse_legacy_filter(sub))
        return where

    field_name = filter_node.get("field")
    op = filter_node.get("operator", "equals")
    val = filter_node.get("value", filter_node.get("expected"))
    if field_name and val is not None:
        if op in ("equals", "in_list"):
            where[str(field_name)] = val
        elif op in ("not_equals", "not_in"):
            where[f"{field_name} !="] = val
    return where


def _infer_legacy_semantic_hint(spec: Any) -> Dict[str, Any]:
    """Traduce checks heredados simples a (mode, expected, forbidden) como pista para el LLM."""
    if not isinstance(spec, dict):
        return {}
    checks = spec.get("checks")
    if not isinstance(checks, list) or not checks or not isinstance(checks[0], dict):
        return {}

    first = checks[0]
    op = first.get("operator")
    op_map = {
        "equals": "must_equal",
        "in_list": "must_contain",
        "contains_token": "must_contain",
        "disjoint_tokens": "must_not_contain",
        "not_in": "must_not_contain",
        "range_inclusive": "in_range",
        "not_empty": "must_be_configured",
    }
    hint: Dict[str, Any] = {}
    if op in op_map:
        hint["mode"] = op_map[op]
    if "expected" in first:
        hint["expected"] = first["expected"]
    if "forbidden" in first:
        hint["forbidden"] = first["forbidden"]
    return hint


@dataclass
class AuditRule:
    """Representación normalizada de una regla (esquema plano + pistas semánticas)."""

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
        spec = data.get("rule_spec") or data.get("condition") or {}
        compat = data.get("compatibility") or {}

        primary_entity = _clean_entity_name(
            data.get("entity")
            or data.get("target_entity")
            or data.get("target_endpoint")
            or (spec.get("target_entity") if isinstance(spec, dict) else "")
            or (spec.get("target_endpoint") if isinstance(spec, dict) else "")
        )

        entities = [_clean_entity_name(e) for e in (data.get("entities") or []) if _clean_entity_name(e)]
        if primary_entity and primary_entity not in entities:
            entities.insert(0, primary_entity)
        if isinstance(spec, dict):
            _collect_legacy_endpoints(spec.get("checks"), entities)

        requirement = str(data.get("requirement") or data.get("audit_criteria") or "").strip()
        if not requirement and isinstance(spec, dict):
            descs: List[str] = []
            _collect_legacy_descriptions(spec.get("checks"), descs)
            requirement = " ".join(descs)
        if not requirement:
            requirement = str(data.get("description") or data.get("name") or data.get("title") or "")

        fields = list(data.get("fields") or [])
        if not fields and isinstance(spec, dict):
            _collect_legacy_fields(spec.get("checks"), fields)
            id_field = spec.get("identifier_field")
            if id_field and id_field not in fields:
                fields.insert(0, str(id_field))

        where = dict(data.get("where") or {})
        if not where and isinstance(spec, dict) and spec.get("filter"):
            where = _parse_legacy_filter(spec.get("filter"))

        precondition = dict(data.get("precondition") or {})
        if not precondition and isinstance(spec, dict) and spec.get("precondition"):
            pre_raw = spec["precondition"]
            precondition = _parse_legacy_filter(pre_raw)
            if isinstance(pre_raw, dict) and pre_raw.get("target_endpoint"):
                precondition["__entity__"] = _clean_entity_name(pre_raw["target_endpoint"])

        legacy_hint = _infer_legacy_semantic_hint(spec)
        mode = data.get("mode") or legacy_hint.get("mode")
        expected = data.get("expected") if "expected" in data else legacy_hint.get("expected")
        forbidden = data.get("forbidden") if "forbidden" in data else legacy_hint.get("forbidden")

        return cls(
            id=str(data.get("id") or data.get("rule_id") or data.get("code") or "RULE"),
            title=str(data.get("title") or data.get("name") or ""),
            entity=primary_entity or (entities[0] if entities else ""),
            requirement=requirement,
            scope=str(data.get("scope") or "GLOBAL").upper(),
            severity=str(data.get("severity") or data.get("default_severity") or "MEDIUM").upper(),
            category=str(data.get("category") or "General"),
            standard=str(data.get("standard") or "CIS"),
            min_version=data.get("min_version") or compat.get("min_version"),
            max_version=data.get("max_version") or compat.get("max_version"),
            fields=fields,
            mode=str(mode).strip() if mode else None,
            expected=expected,
            forbidden=forbidden,
            where=where,
            precondition=precondition,
            entities=entities,
            remediation=data.get("remediation") or (spec.get("remediation_cmd") if isinstance(spec, dict) else None),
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