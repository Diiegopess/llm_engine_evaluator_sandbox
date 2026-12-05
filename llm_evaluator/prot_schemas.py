"""Esquemas Pydantic estrictos para que qwen2.5:3b llene los valores tipados sin caer en null."""

from typing import List, Literal, Union
from pydantic import BaseModel, Field

ObservedPrimitive = Union[str, int, float, bool]
ObservedScalarOrList = Union[ObservedPrimitive, List[ObservedPrimitive], None]


class FieldObservation(BaseModel):
    """Observación puntual de un campo o elemento evaluado frente al requisito."""

    field_name: str = Field(
        ...,
        description="Nombre exacto del campo en ast_fragment (ej. 'primary', 'secondary' o 'wan1.allowaccess').",
    )
    source_type: Literal["ast_value", "default_value", "missing"] = Field(
        ...,
        description="Origen: 'default_value' si está en defaulted_fields, 'missing' si no existe, o 'ast_value'.",
    )
    observed_value: ObservedScalarOrList = Field(
        ...,
        description="Valor exacto extraído de ast_fragment (ej. '96.45.46.45' o ['ping']). Usa null solo si source_type='missing'.",
    )
    matches_requirement: bool = Field(
        ...,
        description="true si el valor observado cumple con requirement; false si lo incumple.",
    )


class RuleLLMReading(BaseModel):
    """Salida estructurada mínima que entrega el modelo para una regla."""

    rule_id: str = Field(..., description="Identificador de la regla evaluada.")
    observations: List[FieldObservation] = Field(
        ...,
        min_length=1,
        description="Lista con una observación por cada campo o elemento evaluado.",
    )
    summary_explanation: str = Field(
        ...,
        min_length=5,
        description="Explicación breve (1 a 2 oraciones) en español claro del resultado.",
    )