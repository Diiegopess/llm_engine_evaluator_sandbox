"""Ensambla el paquete compacto (AuditRule + datos extraídos) para enviar al LLM."""

from typing import Any, Dict

from core_engine.prot_models import AuditRule


class ContextBuilder:
    """Construye el contexto mínimo y serializable para evaluar un control con Ollama."""

    @staticmethod
    def build(
        rule: AuditRule,
        extracted_entity: Dict[str, Any],
        scope_name: str,
        is_global: bool,
        fw_version: str,
    ) -> Dict[str, Any]:
        return {
            "rule_id": rule.id,
            "title": rule.title,
            "scope": {
                "name": scope_name,
                "is_global": is_global,
                "fw_version": fw_version,
            },
            "requirement": rule.requirement,
            "target_fields": rule.fields,
            "entity_data": extracted_entity,
        }