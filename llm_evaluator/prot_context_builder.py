"""Ensambla el paquete mínimo (sin ruido) para enviar al LLM."""

from typing import Any, Dict

from core_engine.prot_models import AuditRule


class ContextBuilder:
    """Construye el payload mínimo que necesita el LLM para evaluar un control."""

    @staticmethod
    def build(rule: AuditRule, extracted_entity: Dict[str, Any]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "rule_id": rule.id,
            "requirement": rule.requirement,
            "ast_fragment": extracted_entity.get("ast_fragment", {}),
        }
        if rule.mode:
            payload["mode"] = rule.mode
        if rule.expected is not None:
            payload["expected"] = rule.expected
        if rule.forbidden is not None:
            payload["forbidden"] = rule.forbidden

        defaulted = extracted_entity.get("defaulted_fields")
        if defaulted:
            payload["defaulted_fields"] = defaulted
        return payload