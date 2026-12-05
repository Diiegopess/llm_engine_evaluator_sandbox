"""Esquemas Pydantic para validar la lectura estructurada del LLM sobre fragmentos AST."""

from typing import Any, List, Optional
from pydantic import BaseModel, Field


class FieldObservation(BaseModel):
    """Observación puntual de un campo o elemento evaluado frente al requisito."""

    field_name: str = Field(
        ...,
        description="Nombre del campo o '<elemento>.<campo>' inspeccionado (ej. 'port1.allowaccess').",
    )
    source_type: str = Field(
        default="ast_value",
        description="Origen del dato: 'ast_value', 'default_value' o 'missing'.",
    )
    observed_value: Optional[Any] = Field(
        default=None,
        description="Valor literal observado en 'ast_fragment' o en 'applicable_defaults'.",
    )
    matches_requirement: Optional[bool] = Field(
        default=None,
        description="True si cumple el requisito; False si lo incumple; None si no es determinable.",
    )
    evidence_quote: str = Field(
        default="",
        description="Cita literal tomada de 'ast_fragment' (o 'No presente en AST').",
    )


class RuleLLMReading(BaseModel):
    """Salida estructurada que entrega el modelo para una regla y un ámbito."""

    rule_id: str = Field(..., description="Identificador de la regla evaluada.")
    scope_name: str = Field(..., description="Ámbito evaluado ('global' o nombre de VDOM).")
    observations: List[FieldObservation] = Field(
        default_factory=list,
        description="Lista de observaciones por campo o elemento revisado.",
    )
    summary_explanation: str = Field(
        ...,
        description="Explicación breve (1 a 3 oraciones) en español claro de lo encontrado.",
    )