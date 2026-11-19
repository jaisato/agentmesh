"""Nodo sintetizador: único redactor de la respuesta final.

Digiere los ``artifacts`` del estado (qué tool produjo qué dato), redacta
citando las tools usadas y pasa por el filtro de salida (redacción PII).
Si el LLM no está disponible, degrada a un resumen determinista con los
mismos datos: el sistema nunca se queda mudo (y es testeable sin GPU).
"""

from __future__ import annotations

import logging
from typing import Any

from agentmesh.config import Settings
from agentmesh.guardrails.output_filter import (
    moderate,
    neutralize_markdown_images,
    redact,
    truncate_without_splitting_pii,
)
from agentmesh.llm import acomplete

logger = logging.getLogger(__name__)

SYNTH_SYSTEM_PROMPT = """Eres el sintetizador de AgentMesh. Recibes la petición del usuario y
los resultados de las tools ejecutadas por los agentes.

RESPONDE SIEMPRE EN ESPAÑOL, aunque los datos de las tools vengan en inglés.
SÉ BREVE: ve al grano y da solo lo que responde a la petición. No vuelques listados
enteros de datos (p. ej. las 24 horas de precios): destaca lo relevante.

Redacta una respuesta final clara y completa que:
1. Responda a la petición usando SOLO los datos de los resultados.
2. Cite entre corchetes la tool que produjo cada dato, p. ej. [get_weather_forecast].
   Cita ÚNICAMENTE nombres de tool que aparezcan literalmente en los resultados que
   recibes. Si no hay resultados, no cites ninguna tool: no te inventes nombres.
3. Indique si quedó algo pendiente (p. ej. un email a la espera de aprobación).
4. Si alguna tool falló, dilo con naturalidad y explica qué no se pudo obtener.
No inventes datos ni nombres de tool que no estén en los resultados. Si no se ejecutó
ninguna tool, limítate a responder con lo que sabes y a decir qué haría falta."""


def _format_artifacts(artifacts: dict[str, Any], *, redactar: bool = False) -> str:
    """Resultados de las tools, cada uno acotado a 2000 caracteres.

    ``redactar`` es para el texto que va directo al usuario (el resumen sin
    LLM): cada resultado se redacta ANTES de recortarlo. Recortando primero,
    un IBAN, teléfono o email partido por el corte dejaba de casar con su
    patrón, la redacción final de ``synthesize`` ya no lo veía y salía casi
    entero; y como redactar puede alargar el texto, el tope se aplica a lo ya
    redactado.

    El prompt del LLM se construye sin ``redactar``: el modelo recibe los datos
    reales, pero el recorte no parte ninguno. El trozo de un dato a caballo del
    corte llegaba al modelo, que podía repetirlo en la respuesta, donde la
    redacción ya no lo reconoce.
    """

    def acotado(texto: str) -> str:
        if redactar:
            return redact(texto).text[:2000]
        return truncate_without_splitting_pii(texto, 2000)

    if not artifacts:
        return "(sin resultados de tools en este turno)"
    lines: list[str] = []
    for agent, items in artifacts.items():
        lines.append(f"## Agente {agent}")
        for item in items if isinstance(items, list) else [items]:
            if isinstance(item, dict):
                tool = item.get("tool", "?")
                lines.append(f"- [{tool}] {acotado(str(item.get('content', '')))}")
            else:
                lines.append(f"- {acotado(str(item))}")
    return "\n".join(lines)


def deterministic_summary(question: str, artifacts: dict[str, Any]) -> str:
    """Respuesta de emergencia sin LLM: lista los resultados citando tools."""
    body = _format_artifacts(artifacts, redactar=True)
    return (
        "He recopilado los siguientes resultados de los agentes "
        "(respuesta generada sin LLM):\n\n"
        f"{body}\n\n"
        f"Petición original: {question}"
    )


async def synthesize(
    question: str,
    artifacts: dict[str, Any],
    settings: Settings,
    *,
    use_llm: bool = True,
) -> str:
    """Redacta la respuesta final y aplica el filtro de salida."""
    text = ""
    if use_llm:
        try:
            text = await acomplete(
                [
                    {"role": "system", "content": SYNTH_SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": (
                            f"Petición del usuario:\n{question}\n\n"
                            f"Resultados de tools:\n{_format_artifacts(artifacts)}"
                        ),
                    },
                ],
                settings,
                max_tokens=settings.synth_max_tokens,
            )
        except Exception as exc:  # noqa: BLE001 — degradación controlada
            logger.warning("Sintetizador LLM falló (%s); usando resumen determinista", exc)
    if not text:
        text = deterministic_summary(question, artifacts)

    if not moderate(text):
        return "La respuesta generada no superó la moderación de salida."
    # El email del usuario aprobado ya es conocido por él; aun así la
    # respuesta final redacta PII por defecto (los datos viajan por logs).
    # Las imágenes markdown se desactivan: el cliente las descargaría solo.
    return neutralize_markdown_images(redact(text).text)
