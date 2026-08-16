#!/usr/bin/env python3
"""Evaluación de selección de agente y tool (LLM configurable).

Para cada prompt de ``tool_selection.jsonl``:

1. **Agente**: decide el supervisor real (``graph/supervisor.py``) — con
   LLM (por defecto, vía LiteLLM/Ollama) o con el fallback determinista
   (``--router rules``, útil como smoke sin GPU).
2. **Tool**: con el agente acertado, se pide al LLM que elija la tool
   entre el catálogo de ese agente (mismo structured output que usa la
   plataforma); en modo ``rules`` se usa un mapa determinista.

Gate de CI (self-hosted GPU): ``--min-accuracy 0.9``. El proceso sale
con código 1 si la accuracy conjunta queda por debajo del umbral.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path

from pydantic import ValidationError

from agentmesh.config import Settings, get_settings
from agentmesh.graph.supervisor import route
from agentmesh.llm import acomplete

ROOT = Path(__file__).resolve().parent.parent

# Catálogo de tools por agente (nombre -> descripción corta) usado para
# el prompt de selección. Refleja los server.py de mcp-servers/.
TOOL_CATALOG: dict[str, dict[str, str]] = {
    "datos": {
        "geocode_city": "obtener latitud/longitud de una ciudad",
        "get_weather_forecast": "previsión meteorológica diaria para unas coordenadas",
        "get_electricity_prices": "precio horario de la electricidad (PVPC/REE) de una fecha",
        "get_aemet_warnings": "avisos meteorológicos oficiales de AEMET",
    },
    "documentos": {
        "convert_document": "convertir un documento a otro formato (pdf, docx, html, md)",
        "extract_text": "extraer el texto plano de un fichero txt/md/html",
        "summarize_stub": "preparar un documento para resumirlo (devuelve el texto troceado)",
    },
    "comunicaciones": {
        "draft_email": "crear un borrador de email (to, subject, body)",
        "send_email": "enviar un borrador YA aprobado (draft_id + approval_token)",
        "list_drafts": "listar borradores y su estado",
    },
    "codigo": {
        "clone_repo": "clonar un repositorio git permitido",
        "delete_repo": "borrar un repositorio ya clonado para liberar espacio",
        "run_static_analysis": "ejecutar análisis estático sobre un repo clonado",
        "propose_fixes": "priorizar hallazgos y preparar propuestas de corrección",
    },
}

# Selección determinista de tool (modo --router rules). El orden importa.
TOOL_RULES: dict[str, list[tuple[str, str]]] = {
    "datos": [
        ("get_electricity_prices", r"pvpc|luz|electricidad|precio"),
        ("get_aemet_warnings", r"aemet|aviso|alerta"),
        ("geocode_city", r"coordenadas|geocodifica|latitud|longitud"),
        ("get_weather_forecast", r"."),
    ],
    "documentos": [
        ("summarize_stub", r"\bresume|\bresumen"),
        ("convert_document", r"\bconvierte|\bconvertir|\bpasa\b|conversi[oó]n"),
        ("extract_text", r"."),
    ],
    "comunicaciones": [
        ("list_drafts", r"\blista\b|mu[eé]strame|\benviados\b|pendientes"),
        ("send_email", r"(?:env[ií]a|manda)\w*\s+(?:el\s+)?borrador"),
        ("draft_email", r"."),
    ],
    "codigo": [
        ("delete_repo", r"\bborra\b|\belimina\b|libera\s+espacio"),
        ("clone_repo", r"\bclona\b|\bdesc[aá]rga"),
        ("propose_fixes", r"\bpropon|correcciones|prioriza|deuda\s+t[eé]cnica"),
        ("run_static_analysis", r"."),
    ],
}


def select_tool_rules(agent: str, prompt: str) -> str:
    for tool, pattern in TOOL_RULES.get(agent, []):
        if re.search(pattern, prompt, re.IGNORECASE):
            return tool
    return ""


async def select_tool_llm(agent: str, prompt: str, settings) -> str:
    catalog = TOOL_CATALOG[agent]
    listing = "\n".join(f'- "{name}": {desc}' for name, desc in catalog.items())
    system = (
        f"Eres el agente '{agent}' de AgentMesh. Elige la ÚNICA tool más adecuada "
        f"para la petición.\nTools disponibles:\n{listing}\n\n"
        'Responde SOLO con JSON: {"tool": "<nombre exacto>"}'
    )
    raw = await acomplete(
        [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        settings,
        json_mode=True,
    )
    start, end = raw.find("{"), raw.rfind("}")
    data = json.loads(raw[start : end + 1])
    return str(data.get("tool", ""))


def _settings_para_eval() -> Settings:
    """Configuración del eval, que solo enruta y no envía nada.

    ``Settings`` se niega a arrancar con el secreto de aprobación de
    ejemplo, y con razón: pero exigirle uno a una evaluación offline que
    jamás toca el HITL sería fricción sin contrapartida.
    """
    try:
        return get_settings()
    except ValidationError:
        return Settings(demo_mode=True)


async def run(options: argparse.Namespace) -> int:
    settings = _settings_para_eval()
    if options.model:
        settings = settings.model_copy(update={"llm_model": options.model})
    if options.api_base:
        settings = settings.model_copy(update={"llm_api_base": options.api_base})
    use_llm = options.router == "llm"

    cases = [json.loads(line) for line in Path(options.dataset).read_text(
        encoding="utf-8").splitlines() if line.strip()]

    # Los 30 casos corrían en serie: con un LLM local son varios minutos de
    # espera casi toda ella ociosa. El semáforo evita saturar al proveedor.
    limite = asyncio.Semaphore(options.concurrency)

    async def evaluar(case: dict) -> dict:
        async with limite:
            decision = await route(case["prompt"], settings, use_llm=use_llm)
            agent_ok = decision.agent == case["expected_agent"]
            got_tool = ""
            if agent_ok:
                if use_llm:
                    try:
                        got_tool = await select_tool_llm(decision.agent, case["prompt"], settings)
                    except Exception:  # noqa: BLE001 — fallo LLM cuenta como fallo de tool
                        got_tool = "(error-llm)"
                else:
                    got_tool = select_tool_rules(decision.agent, case["prompt"])
        return {
            "case": case,
            "agent": decision.agent,
            "agent_ok": agent_ok,
            "tool": got_tool,
            "tool_ok": agent_ok and got_tool == case["expected_tool"],
        }

    resultados = await asyncio.gather(*(evaluar(case) for case in cases))

    agent_hits = full_hits = 0
    print(f"{'id':5} {'agente(esp/obt)':32} {'tool(esp/obt)':46} ok")
    print("-" * 95)
    for r in resultados:
        case = r["case"]
        agent_hits += r["agent_ok"]
        # `tool_ok` ya exige `agent_ok`: antes se llevaban dos contadores
        # matemáticamente idénticos y uno de ellos ni se imprimía.
        full_hits += r["tool_ok"]
        print(
            f"{case['id']:5} "
            f"{case['expected_agent'] + '/' + r['agent']:32} "
            f"{case['expected_tool'] + '/' + (r['tool'] or '-'):46} "
            f"{'OK' if r['tool_ok'] else 'X'}"
        )

    total = len(cases)
    agent_acc = agent_hits / total
    full_acc = full_hits / total
    print("-" * 95)
    print(f"Accuracy de agente: {agent_hits}/{total} = {agent_acc:.2%}")
    print(f"Accuracy conjunta (agente+tool): {full_hits}/{total} = {full_acc:.2%}")
    print(f"Umbral exigido: {options.min_accuracy:.0%} (router={options.router})")
    if full_acc < options.min_accuracy:
        print("RESULTADO: FALLO — accuracy por debajo del umbral")
        return 1
    print("RESULTADO: OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default=str(ROOT / "evals" / "tool_selection.jsonl"))
    parser.add_argument("--min-accuracy", type=float, default=0.9)
    parser.add_argument("--router", choices=("llm", "rules"), default="llm",
                        help="'llm' usa el modelo configurado; 'rules' es el smoke determinista")
    parser.add_argument("--concurrency", type=int, default=4,
                        help="evaluaciones en paralelo (1 = secuencial)")
    parser.add_argument("--model", default="", help="override de AM_LLM_MODEL")
    parser.add_argument("--api-base", default="", help="override de AM_LLM_API_BASE")
    return asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
