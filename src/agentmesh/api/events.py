"""Traducción de la ejecución del grafo a eventos SSE.

Eventos emitidos (campo ``event`` del SSE, con ``data`` JSON):
- ``node``: entra en ejecución un nodo (supervisor, agente, sintetizador).
- ``token``: fragmento de texto del LLM en streaming.
- ``tool_call``: el LLM ha decidido invocar una tool (nombre + args).
- ``tool_result``: resultado devuelto por una tool.
- ``interrupt``: el grafo se pausó (aprobación o aclaración) — payload HITL.
- ``done``: turno terminado; incluye la respuesta final si la hay.
- ``cancelled`` / ``error``: terminaciones anómalas.

La capa 3 (redacción de PII) se aplicaba solo a la respuesta final del
sintetizador, así que todo el turno viajaba en claro por el stream. Aquí se
redactan ``token`` y ``tool_result``. El payload de ``interrupt`` NO se
redacta a propósito: el humano necesita ver el destinatario real del email
para poder aprobarlo con conocimiento de causa.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from agentmesh.guardrails.output_filter import redact


def sse_event(event: str, data: dict[str, Any]) -> dict[str, str]:
    """Formatea un evento para sse-starlette."""
    return {"event": event, "data": json.dumps(data, ensure_ascii=False, default=str)}


def _interrupt_payload(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {"value": str(value)}


async def stream_graph_events(
    graph: Any, graph_input: Any, config: dict[str, Any]
) -> AsyncIterator[dict[str, str]]:
    """Ejecuta el grafo y va emitiendo eventos SSE tipados."""
    final_text = ""
    interrupted = False
    async for mode, payload in graph.astream(
        graph_input, config, stream_mode=["updates", "messages"]
    ):
        if mode == "messages":
            chunk, metadata = payload
            content = getattr(chunk, "content", "")
            if isinstance(content, str) and content and type(chunk).__name__.startswith("AI"):
                yield sse_event(
                    "token",
                    {"content": redact(content).text,
                     "node": metadata.get("langgraph_node", "")},
                )
            continue

        # mode == "updates": {nodo: actualización de estado}
        for node, update in payload.items():
            if node == "__interrupt__":
                interrupted = True
                for intr in update:
                    yield sse_event("interrupt", _interrupt_payload(intr.value))
                continue
            yield sse_event("node", {"node": node})
            if not isinstance(update, dict):
                continue
            for message in update.get("messages") or []:
                kind = type(message).__name__
                if kind == "AIMessage":
                    for call in getattr(message, "tool_calls", None) or []:
                        yield sse_event(
                            "tool_call",
                            {"tool": call.get("name"), "args": call.get("args", {})},
                        )
                    if isinstance(message.content, str) and message.content:
                        final_text = message.content
                elif kind == "ToolMessage":
                    yield sse_event(
                        "tool_result",
                        {
                            "tool": getattr(message, "name", None) or "tool",
                            "content": redact(str(message.content)[:2000]).text,
                        },
                    )

    yield sse_event("done", {"final": final_text, "interrupted": interrupted})
