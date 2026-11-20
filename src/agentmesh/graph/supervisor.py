"""Supervisor: enruta cada petición al agente adecuado (ADR-0001).

Primero intenta una decisión con salida estructurada del LLM (LiteLLM).
Si el proveedor falla o el JSON no valida, cae SIEMPRE a un router
determinista por reglas: el sistema sigue operativo sin LLM y los tests
de CI no necesitan GPU.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Literal

from pydantic import BaseModel

from agentmesh.config import Settings
from agentmesh.guardrails.output_filter import truncate_without_splitting_pii
from agentmesh.llm import acomplete

logger = logging.getLogger(__name__)

AgentName = Literal["datos", "documentos", "comunicaciones", "codigo", "clarify", "synthesize"]

#: Agentes que ejecutan trabajo real (frente a "clarify"/"synthesize").
AGENTES_REALES = frozenset({"datos", "documentos", "comunicaciones", "codigo"})


class RouterDecision(BaseModel):
    """Decisión estructurada del supervisor."""

    agent: AgentName
    reason: str = ""


# Reglas deterministas (fallback y tests). Entre agentes PRODUCTORES gana
# el primero que hace match; los SUMIDERO (ver abajo) se dejan siempre
# para el final aunque aparezcan antes en esta lista.
#: Agentes que COMUNICAN el resultado en lugar de producir datos. En una
#: petición compuesta deben ejecutarse los últimos, cuando ya hay algo que
#: contar; si no, redactan un mensaje vacío de contenido.
SINK_AGENTS: frozenset[str] = frozenset({"comunicaciones"})

KEYWORD_RULES: list[tuple[AgentName, re.Pattern[str]]] = [
    (
        "comunicaciones",
        re.compile(
            r"\b(email|e-mail|correo|mail|env[ií]a\w*|redacta\w*\s+un\s+(?:correo|email|mail)|"
            r"borrador(?:es)?\s+de\s+(?:correo|email)|escribe\s+a\s+\S+@|destinatari\w+)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "datos",
        re.compile(
            r"\b(tiempo|meteo\w*|clima|previsi[oó]n|lluvia|llover|temperatura\w*|viento|"
            r"precio\s+de\s+la\s+luz|luz\b|electricidad|el[eé]ctric\w+|pvpc|tarifa|"
            r"aviso\s+meteorol[oó]gico|aemet|coordenadas|geocodifica\w*)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "codigo",
        re.compile(
            r"\b(repo\w*|repositori\w+|github|gitlab|c[oó]digo|an[aá]lisis\s+est[aá]tico|"
            r"clona\w*|ruff|bandit|radon|lint\w*|bugs?|deuda\s+t[eé]cnica|refactor\w*|"
            r"python|script\w*)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "documentos",
        re.compile(
            r"\b(documento\w*|fichero\w*|archivo\w*|convierte\w*|conversi[oó]n|pdf|docx|"
            r"markdown|html|extrae\w*\s+(?:el\s+)?texto|resume\w*\s+(?:el|este|un)\s+"
            r"(?:documento|fichero|archivo|informe)|pandoc)\b",
            re.IGNORECASE,
        ),
    ),
]

ROUTER_SYSTEM_PROMPT = """Eres el supervisor de AgentMesh. Clasifica la petición del usuario
en UNO de estos agentes y responde SOLO con un objeto JSON:

- "datos": meteorología (Open-Meteo/AEMET), precio de la luz (REE), geocodificación.
- "documentos": convertir documentos (pandoc), extraer texto, preparar resúmenes de ficheros.
- "comunicaciones": redactar borradores de email y enviarlos (con aprobación humana).
- "codigo": clonar repositorios permitidos, ejecutar análisis estático y ejecutar
  fragmentos de Python en un sandbox (cálculos, comprobar un algoritmo).
- "clarify": la petición es ambigua; hay que preguntar al usuario.
- "synthesize": no hace falta ningún agente más; redactar la respuesta final.

ORDEN: si la petición pide reunir datos Y COMUNICARLOS (p. ej. «mira el tiempo y con eso
redacta un email»), elige PRIMERO el agente que obtiene los datos y deja
"comunicaciones" para el final. Comunicar antes de tener los datos produce un mensaje
vacío de contenido.

Si en la conversación ya hay resultados de un agente (mensajes de tools) y la petición
tiene partes pendientes de OTRO agente, elige ese otro agente. Si todo está resuelto,
elige "synthesize".

Formato exacto: {"agent": "<uno de la lista>", "reason": "<motivo breve en español>"}"""


def route_by_rules(text: str, visited: list[str] | None = None) -> RouterDecision:
    """Router determinista por palabras clave (sin LLM).

    Con ``visited`` evita repetir agente: si todos los que matchean ya se
    visitaron, sintetiza. Si nada matchea, pide aclaración.
    """
    visited = visited or []
    matches = [agent for agent, pattern in KEYWORD_RULES if pattern.search(text)]
    # Los agentes SUMIDERO comunican resultados: consumen datos en vez de
    # producirlos, así que van al final. «Mira el tiempo y el precio de la
    # luz y con eso redacta un email» casa con los dos dominios; si ganaba
    # comunicaciones, se redactaba un email genérico SIN los datos y solo
    # después se consultaba el tiempo.
    pendientes = [a for a in matches if a not in visited]
    productores = [a for a in pendientes if a not in SINK_AGENTS]
    if productores:
        return RouterDecision(agent=productores[0],
                              reason="regla determinista: primero reunir los datos")
    if pendientes:
        return RouterDecision(agent=pendientes[0],
                              reason="regla determinista por palabras clave")
    if matches:
        return RouterDecision(agent="synthesize", reason="agentes de la petición ya visitados")
    if visited:
        return RouterDecision(agent="synthesize", reason="sin más trabajo detectable por reglas")
    return RouterDecision(agent="clarify", reason="petición ambigua: sin dominio reconocible")


def _parse_decision(raw: str) -> RouterDecision:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-z]*\s*|\s*```$", "", text, flags=re.IGNORECASE | re.DOTALL)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError(f"sin objeto JSON en la respuesta del router: {raw!r}")
    data = json.loads(text[start : end + 1])
    return RouterDecision.model_validate(data)


def _artifacts_summary(artifacts: dict[str, Any] | None, limit: int = 1200) -> str:
    """Resumen compacto de lo que ya produjeron las tools en este turno."""
    if not artifacts:
        return "Ninguna tool ha producido resultados todavía."
    lines: list[str] = []
    for agent, items in artifacts.items():
        for item in items if isinstance(items, list) else [items]:
            tool = item.get("tool", "?") if isinstance(item, dict) else "?"
            content = str(item.get("content", "") if isinstance(item, dict) else item)
            # Los dos recortes, sin partir un dato: el trozo llegaba al router.
            lines.append(f"- [{agent}/{tool}] {truncate_without_splitting_pii(content, 200)}")
    summary = "\n".join(lines)
    return truncate_without_splitting_pii(summary, limit)


async def route(
    text: str,
    settings: Settings,
    *,
    visited: list[str] | None = None,
    artifacts: dict[str, Any] | None = None,
    use_llm: bool = True,
) -> RouterDecision:
    """Decide el siguiente agente. LLM con salida estructurada; fallback a reglas."""
    if use_llm:
        try:
            # El prompt del sistema promete que el router ve los resultados de
            # tools ya obtenidos; hay que dárselos de verdad, o su instrucción
            # de «elige el otro agente si queda trabajo» no puede cumplirse.
            context = (
                f"Agentes ya ejecutados en este turno: {visited or 'ninguno'}.\n"
                f"Resultados obtenidos hasta ahora:\n{_artifacts_summary(artifacts)}"
            )
            raw = await acomplete(
                [
                    {"role": "system", "content": ROUTER_SYSTEM_PROMPT},
                    {"role": "user", "content": f"{context}\n\nPetición: {text}"},
                ],
                settings,
                json_mode=True,
            )
            decision = _parse_decision(raw)
            por_reglas = route_by_rules(text, visited=visited)
            # Clarify es el último recurso. Si el LLM pide aclaración pero las
            # reglas deterministas SÍ reconocen un dominio en la petición, el
            # match de palabras clave es una señal fuerte de que no es ambigua:
            # nos quedamos con ese agente. (La demo compuesta caía aquí: el
            # router LLM la marcaba ambigua y bloqueaba el flujo con un clarify.)
            if decision.agent == "clarify" and por_reglas.agent not in ("clarify", "synthesize"):
                return por_reglas
            # Filtro de cordura: el LLM propone, las reglas vetan. Si elige un
            # agente cuyo dominio NO aparece por ninguna parte en la petición,
            # se descarta. Un modelo pequeño llegó a enrutar a
            # "comunicaciones" un simple "¿qué tiempo hará mañana?" y el turno
            # acabó pidiendo aprobación para un email que nadie había pedido.
            dominios = [a for a, patron in KEYWORD_RULES if patron.search(text)]
            if decision.agent in AGENTES_REALES and dominios and decision.agent not in dominios:
                logger.info(
                    "Router LLM eligió '%s' pero la petición no menciona ese dominio (%s);"
                    " se usa la regla determinista",
                    decision.agent, dominios,
                )
                return por_reglas
            return decision
        except Exception as exc:  # noqa: BLE001 — cualquier fallo del LLM cae a reglas
            logger.warning("Router LLM falló (%s); usando fallback determinista", exc)
    return route_by_rules(text, visited=visited)
