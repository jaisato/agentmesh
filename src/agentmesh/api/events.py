"""Traducción de la ejecución del grafo a eventos SSE.

Eventos emitidos (campo ``event`` del SSE, con ``data`` JSON):
- ``node``: entra en ejecución un nodo (supervisor, agente, sintetizador).
- ``token``: fragmento de texto del LLM en streaming.
- ``tool_call``: el LLM ha decidido invocar una tool (nombre + args).
- ``tool_result``: resultado devuelto por una tool.
- ``interrupt``: el grafo se pausó (aprobación o aclaración) — payload HITL.
- ``done``: turno terminado; incluye la respuesta final si la hay. Si el
  turno quedó pausado (hubo ``interrupt``), ``final`` va vacío: todavía no
  hay respuesta final y la prosa intermedia de los agentes no lo es.
- ``cancelled`` / ``error``: terminaciones anómalas.

La capa 3 (redacción de PII) se aplica a ``token``, ``tool_call``,
``tool_result`` y al ``detail`` de ``error`` (el texto de la excepción, que
emite ``app.py``). Los tokens NO se redactan chunk a chunk: un email o un
IBAN partido entre dos chunks («ana.perez@exam» + «ple.com») llegaba al
cliente en claro porque ninguna mitad casa con el patrón. Se pasan por un
``StreamingRedactor`` que retiene la cola justa para que ningún patrón
pueda quedar partido (ver ``output_filter``: cotas de retención
documentadas y verificadas por tests) y se vacía en cada frontera de
segmento: cambio de nodo o de mensaje, cualquier actualización de estado
(así los tokens salen antes que las tool calls de su nodo) y el final del
turno.

El payload de ``interrupt`` NO se redacta a propósito: el humano necesita
ver el destinatario real del email para poder aprobarlo con conocimiento
de causa.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from agentmesh.guardrails.output_filter import StreamingRedactor, redact


def sse_event(event: str, data: dict[str, Any]) -> dict[str, str]:
    """Formatea un evento para sse-starlette."""
    return {"event": event, "data": json.dumps(data, ensure_ascii=False, default=str)}


def _interrupt_payload(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {"value": str(value)}


def redact_args(value: Any) -> Any:
    """Redacta PII en los argumentos de una tool call (recursivo).

    Los argumentos los propone el LLM a partir de datos externos y de la
    conversación: un ``draft_email(to=..., body=...)`` lleva destinatario y
    cuerpo en claro. Solo se tocan las cadenas; la estructura se conserva
    para que la UI siga pintándola.
    """
    if isinstance(value, str):
        return redact(value).text
    if isinstance(value, dict):
        return {key: redact_args(sub) for key, sub in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_args(sub) for sub in value]
    return value


class _TokenStream:
    """Tokens del LLM redactados en streaming, un segmento cada vez.

    Un segmento es (nodo, id de mensaje): concatenar texto de dos mensajes
    distintos en el mismo buffer podría crear matches ficticios entre
    ambos, y el texto retenido de un nodo no debe salir con la etiqueta
    del siguiente.
    """

    def __init__(self) -> None:
        self._redactor = StreamingRedactor()
        self._segment: tuple[str, Any] | None = None

    def feed(self, content: str, node: str, message_id: Any) -> list[dict[str, str]]:
        events: list[dict[str, str]] = []
        key = (node, message_id)
        if self._segment is not None and key != self._segment:
            events.extend(self.flush())
        self._segment = key
        text = self._redactor.feed(content)
        if text:
            events.append(sse_event("token", {"content": text, "node": node}))
        return events

    def flush(self) -> list[dict[str, str]]:
        if self._segment is None:
            return []
        node, _ = self._segment
        self._segment = None
        tail = self._redactor.flush()
        if not tail:
            return []
        return [sse_event("token", {"content": tail, "node": node})]


async def stream_graph_events(
    graph: Any, graph_input: Any, config: dict[str, Any]
) -> AsyncIterator[dict[str, str]]:
    """Ejecuta el grafo y va emitiendo eventos SSE tipados."""
    final_text = ""
    interrupted = False
    tokens = _TokenStream()
    async for mode, payload in graph.astream(
        graph_input, config, stream_mode=["updates", "messages"]
    ):
        if mode == "messages":
            chunk, metadata = payload
            content = getattr(chunk, "content", "")
            if isinstance(content, str) and content and type(chunk).__name__.startswith("AI"):
                for event in tokens.feed(
                    content, metadata.get("langgraph_node", ""), getattr(chunk, "id", None)
                ):
                    yield event
            continue

        # mode == "updates": {nodo: actualización de estado}. Antes de nada,
        # lo retenido del streaming: los tokens de un nodo deben llegar
        # antes que sus tool calls y que el interrupt.
        for event in tokens.flush():
            yield event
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
                            {"tool": call.get("name"),
                             "args": redact_args(call.get("args", {}))},
                        )
                    if isinstance(message.content, str) and message.content:
                        final_text = message.content
                elif kind == "ToolMessage":
                    yield sse_event(
                        "tool_result",
                        {
                            "tool": getattr(message, "name", None) or "tool",
                            # Redactar ANTES de recortar. Al revés, un IBAN,
                            # teléfono o email partido por el corte dejaba de
                            # casar con su patrón y salía casi entero; y como
                            # redactar puede alargar el texto, el tope se
                            # aplica a lo ya redactado.
                            "content": redact(str(message.content)).text[:2000],
                        },
                    )

    for event in tokens.flush():
        yield event
    # Un turno PAUSADO todavía no tiene respuesta final. `final_text` sería la
    # última prosa intermedia de un agente, que no pasa por el sintetizador:
    # llegaba aquí sin redactar (email y teléfono en claro) aunque los `token`
    # del mismo texto salen redactados, y la UI la pintaba. Va vacío, igual
    # que en el camino sin streaming (`_ejecutar` en app.py).
    yield sse_event(
        "done", {"final": "" if interrupted else final_text, "interrupted": interrupted}
    )
