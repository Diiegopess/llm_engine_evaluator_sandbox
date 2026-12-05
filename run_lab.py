"""Orquestador del laboratorio: evalúa controles con contexto reducido + qwen2.5:3b."""

from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from core_engine.prot_conf_parser import FortiOSConfParser
from core_engine.prot_entity_extractor import EntityExtractor
from core_engine.prot_metrics import (
    build_not_applicable_finding,
    check_version_compatibility,
    is_scope_compatible,
    score_llm_reading,
    summarize_findings,
)
from core_engine.prot_models import AuditRule, ControlFinding
from core_engine.prot_topology import TopologyInspector
from llm_evaluator.prot_context_builder import ContextBuilder
from llm_evaluator.prot_ollama_client import OllamaEvaluatorClient

BASE_DIR = Path(__file__).resolve().parent
CONF_PATH = BASE_DIR / "conf_input" / "MASTER_7-4_2933_202611051700.conf"
SECTIONS_PATH = BASE_DIR / "data" / "integrations" / "prot_fortigate_entity_sections.json"
CATALOG_PATH = BASE_DIR / "data" / "benchmarks" / "rule_catalog_input.json"
SINGLE_RULE_PATH = BASE_DIR / "data" / "benchmarks" / "rule_input.json"
OUTPUTS_DIR = BASE_DIR / "outputs"


def load_rules(use_full_catalog: bool = False, limit: Optional[int] = None) -> List[AuditRule]:
    """Carga rule_input.json para pruebas rápidas o rule_catalog_input.json para lote."""
    source_path = CATALOG_PATH if use_full_catalog else SINGLE_RULE_PATH
    if not source_path.exists():
        source_path = CATALOG_PATH if CATALOG_PATH.exists() else SINGLE_RULE_PATH

    raw_items: List[Dict[str, Any]] = []
    if source_path.exists():
        loaded = json.loads(source_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw_items = loaded.get("rules") or loaded.get("controls") or [loaded]
        elif isinstance(loaded, list):
            raw_items = loaded

    if not use_full_catalog:
        raw_items = raw_items[:1]
    elif limit is not None:
        raw_items = raw_items[:limit]

    return [AuditRule.from_dict(item) for item in raw_items if isinstance(item, dict)]


def append_control_responses(new_entries: List[Dict[str, Any]]) -> None:
    """Actualiza outputs/control_responses.json como un arreglo JSON válido acumulado."""
    target = OUTPUTS_DIR / "control_responses.json"
    existing: List[Dict[str, Any]] = []
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = loaded
        except Exception:
            existing = []
    existing.extend(new_entries)
    target.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")


def save_filtered_ast(
    full_tree: Dict[str, Any],
    required_blocks: Any,
    metadata: Any,
    parse_ms: float,
) -> None:
    """Guarda en outputs/last_ast.json el árbol AST filtrado únicamente por las reglas cargadas."""
    target = OUTPUTS_DIR / "last_ast.json"
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "firmware": {"model": metadata.model, "version": metadata.version},
        "parse_ms": parse_ms,
        "target_cli_blocks": sorted(list(required_blocks)) if required_blocks else [],
        "filtered_ast": full_tree,
    }
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def save_topology_report(
    topology: TopologyInspector,
    metadata: Any,
    scopes: Any,
    raw_conf: str,
    full_tree: Dict[str, Any],
) -> None:
    """Guarda en outputs/last_topology.json los metadatos y la topología detectada del respaldo."""
    target = OUTPUTS_DIR / "last_topology.json"
    vdoms = topology.inspect_vdom_names(raw_conf)
    hostname = topology.inspect_hostname(raw_conf, fallback_tree=full_tree)

    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_file": CONF_PATH.name,
        "device_metadata": {
            "hostname": hostname,
            **asdict(metadata),
        },
        "vdoms_detected": vdoms,
        "evaluation_scopes": [
            {"scope_name": s_name, "type": "global" if is_glob else "vdom"}
            for s_name, is_glob in scopes
        ],
    }
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def main(use_full_catalog: bool = False, limit: Optional[int] = None) -> None:
    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    raw_conf = CONF_PATH.read_text(encoding="utf-8")

    topology = TopologyInspector()
    metadata = topology.inspect_metadata(raw_conf)
    scopes = topology.detect_evaluation_scopes(raw_conf)

    rules = load_rules(use_full_catalog=use_full_catalog, limit=limit)
    extractor = EntityExtractor(sections_path=SECTIONS_PATH)
    required_blocks = extractor.collect_required_cli_blocks(rules)

    parser = FortiOSConfParser()
    full_tree, parse_ms = parser.parse_tree(raw_conf, target_blocks=required_blocks)

    save_filtered_ast(full_tree, required_blocks, metadata, parse_ms)
    save_topology_report(topology, metadata, scopes, raw_conf, full_tree)

    client = OllamaEvaluatorClient(model="qwen2.5:3b", num_ctx=2048)
    findings: List[ControlFinding] = []
    control_log_entries: List[Dict[str, Any]] = []
    last_context_sent: Dict[str, Any] = {}
    last_llm_outcome: Dict[str, Any] = {}

    for rule in rules:
        incompat_reason = check_version_compatibility(rule, metadata.version)
        matching_scopes = [
            (s_name, is_glob) for s_name, is_glob in scopes if is_scope_compatible(rule.scope, is_glob)
        ]

        if incompat_reason or not matching_scopes:
            reason = incompat_reason or f"Sin ámbitos compatibles para scope '{rule.scope}'."
            finding = build_not_applicable_finding(rule, scope_name="N/A", reason=reason)
            finding.parse_ms = parse_ms
            findings.append(finding)
            control_log_entries.append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "fw_version": metadata.version,
                    **finding.to_dict(),
                }
            )
            continue

        for scope_name, is_global in matching_scopes:
            scope_ast = topology.get_scope_subtree(
                full_tree, metadata, scope_name=scope_name, is_global=is_global
            )
            extracted = extractor.extract_for_rule(
                rule=rule,
                scope_ast=scope_ast,
                full_tree=full_tree,
                raw_text=raw_conf,
                metadata=metadata,
                scope_name=scope_name,
                is_global=is_global,
                max_items=8,
            )
            extract_ms = extracted.get("extract_ms", 0.0)
            ast_frag = extracted.get("ast_fragment")

            if isinstance(ast_frag, dict) and ast_frag.get("status") in (
                "unavailable",
                "not_present_in_config",
            ):
                reason = ast_frag.get("reason") or f"Sección '{rule.entity}' no configurada en '{scope_name}'."
                finding = build_not_applicable_finding(rule, scope_name=scope_name, reason=reason)
                finding.parse_ms = parse_ms
                finding.extract_ms = extract_ms
                finding.ast_fragment_sent = ast_frag
                findings.append(finding)
                control_log_entries.append(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "fw_version": metadata.version,
                        **finding.to_dict(),
                    }
                )
                print(f"[NOT_APPLICABLE] {rule.id} ({scope_name}) | Omitido LLM (AST vacío)")
                continue

            rule_context = ContextBuilder.build(rule=rule, extracted_entity=extracted)
            outcome = client.evaluate_context(rule_context)

            last_context_sent = rule_context
            last_llm_outcome = {
                "success": outcome.success,
                "model": outcome.model,
                "elapsed_ms": outcome.elapsed_ms,
                "reading": outcome.reading.model_dump() if outcome.reading else None,
                "error": outcome.error,
            }

            if outcome.success and outcome.reading:
                finding = score_llm_reading(
                    rule=rule,
                    scope_name=scope_name,
                    reading=outcome.reading,
                    elapsed_ms=outcome.elapsed_ms,
                )
            else:
                finding = build_not_applicable_finding(
                    rule=rule,
                    scope_name=scope_name,
                    reason=outcome.error or "No se obtuvo respuesta válida del modelo.",
                )

            finding.parse_ms = parse_ms
            finding.extract_ms = extract_ms
            finding.llm_ms = outcome.elapsed_ms
            finding.ast_fragment_sent = ast_frag

            findings.append(finding)
            control_log_entries.append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "fw_version": metadata.version,
                    **finding.to_dict(),
                }
            )
            print(
                f"[{finding.status.value}] {rule.id} ({scope_name}) | "
                f"Score: {finding.compliance_score}% | AST: {parse_ms}ms | LLM: {outcome.elapsed_ms}ms"
            )
            print(f"  Resumen: {finding.summary}")

    summary = summarize_findings(findings)
    now_iso = datetime.now(timezone.utc).isoformat()

    (OUTPUTS_DIR / "last_run.json").write_text(
        json.dumps(
            {
                "timestamp": now_iso,
                "firmware": {"model": metadata.model, "version": metadata.version},
                "parse_ms": parse_ms,
                "context_sent": last_context_sent,
                "llm_outcome": last_llm_outcome,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    (OUTPUTS_DIR / "last_catalog_report.json").write_text(
        json.dumps(
            {
                "timestamp": now_iso,
                "firmware": {"model": metadata.model, "version": metadata.version},
                "parse_ms": parse_ms,
                **summary.to_dict(),
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    append_control_responses(control_log_entries)

    with (OUTPUTS_DIR / "runs.jsonl").open("a", encoding="utf-8") as f:
        f.write(
            json.dumps(
                {
                    "timestamp": now_iso,
                    "mode": "catalog" if use_full_catalog else "single_rule",
                    "fw_version": metadata.version,
                    "parse_ms": parse_ms,
                    "total_controls": summary.total_controls,
                    "global_score": summary.score,
                    "total_llm_ms": round(sum(x.llm_ms for x in findings), 2),
                },
                ensure_ascii=False,
            )
            + "\n"
        )


if __name__ == "__main__":
    main(use_full_catalog=False, limit=None)