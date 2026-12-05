"""Prompts breves y acotados para orientar a qwen2.5:3b con contexto reducido."""

import json
from typing import Any, Dict

SYSTEM_PROMPT = """Eres un asistente técnico de auditoría de configuraciones FortiGate.
Tu única tarea es leer 'entity_data' y evaluar si cumple con 'requirement', respondiendo ÚNICAMENTE con un JSON válido según el esquema.
Reglas estrictas:
- Basa tu lectura únicamente en 'entity_data.ast_fragment' y 'entity_data.applicable_defaults'.
- Si 'ast_fragment' contiene una lista en 'results' (por ejemplo varias interfaces o políticas), crea una observación por cada elemento usando en 'field_name' el formato '<nombre_elemento>.<campo>' (ejemplo: 'wan1.allowaccess').
- Si un campo no aparece en 'ast_fragment' pero existe en 'applicable_defaults', úsalo con source_type='default_value'.
- Si no aparece ni en el AST ni en defaults, usa observed_value=null, source_type='missing' y matches_requirement=null (salvo que el requisito exija explícitamente que esté configurado).
- En 'evidence_quote' cita únicamente claves y valores literales tomados de 'ast_fragment' (ejemplo: 'name: wan1, allowaccess: [ping, https]') o escribe 'No presente en AST'. NUNCA copies el texto de 'requirement' en 'evidence_quote'.
- No calcules porcentajes ni puntajes globales; sé directo en 'summary_explanation'.
"""


def build_user_prompt(rule_context: Dict[str, Any]) -> str:
    """Serializa el contexto reducido en un mensaje compacto para el modelo."""
    compact_json = json.dumps(rule_context, ensure_ascii=False, separators=(",", ":"))
    return (
        "Evalúa el siguiente contexto de FortiGate y responde en JSON:\n"
        f"{compact_json}"
    )