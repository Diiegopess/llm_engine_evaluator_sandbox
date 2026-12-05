"""Cliente local para consultar Ollama con salida estructurada validada por Pydantic."""

from dataclasses import dataclass
import json
import time
from typing import Any, Dict, Optional
import urllib.error
import urllib.request

from pydantic import ValidationError

from llm_evaluator.prot_promts import SYSTEM_PROMPT, build_user_prompt
from llm_evaluator.prot_schemas import RuleLLMReading


@dataclass
class LLMCallOutcome:
    success: bool
    elapsed_ms: float
    model: str
    reading: Optional[RuleLLMReading] = None
    raw_response_text: Optional[str] = None
    error: Optional[str] = None


class OllamaEvaluatorClient:
    """Envía el contexto reducido a Ollama en 127.0.0.1:11434 y valida con Pydantic."""

    def __init__(
        self,
        model: str = "qwen2.5:3b",
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: int = 180,
        num_ctx: int = 2048,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.num_ctx = num_ctx

    def evaluate_context(self, rule_context: Dict[str, Any]) -> LLMCallOutcome:
        t_start = time.perf_counter()
        payload = {
            "model": self.model,
            "stream": False,
            "format": RuleLLMReading.model_json_schema(),
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(rule_context)},
            ],
            "options": {
                "temperature": 0,
                "num_ctx": self.num_ctx,
            },
        }

        req = urllib.request.Request(
            url=f"{self.base_url}/api/chat",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
            return LLMCallOutcome(
                success=False,
                elapsed_ms=elapsed_ms,
                model=self.model,
                error=f"Error de conexión con Ollama: {exc}",
            )
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
            return LLMCallOutcome(
                success=False,
                elapsed_ms=elapsed_ms,
                model=self.model,
                error=f"Error inesperado consultando Ollama: {exc}",
            )

        elapsed_ms = round((time.perf_counter() - t_start) * 1000, 2)
        content = ((body.get("message") or {}).get("content") or "").strip()

        if not content:
            return LLMCallOutcome(
                success=False,
                elapsed_ms=elapsed_ms,
                model=self.model,
                raw_response_text="",
                error="Ollama devolvió un contenido vacío.",
            )

        try:
            parsed_reading = RuleLLMReading.model_validate_json(content)
            return LLMCallOutcome(
                success=True,
                elapsed_ms=elapsed_ms,
                model=self.model,
                reading=parsed_reading,
                raw_response_text=content,
            )
        except ValidationError as exc:
            return LLMCallOutcome(
                success=False,
                elapsed_ms=elapsed_ms,
                model=self.model,
                raw_response_text=content,
                error=f"Fallo de validación Pydantic: {exc}",
            )