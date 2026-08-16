"""API FastAPI de AgentMesh.

Endpoints:
- ``POST /chat``: crea/usa un ``thread_id`` y streamea por SSE los
  eventos del grafo (tokens, tool_call, tool_result, interrupt...).
- ``GET /sessions`` y ``GET /sessions/{id}/history``: sesiones persistidas
  en el checkpointer (reanudables incluso tras reiniciar el servidor).
- ``POST /sessions/{id}/approve``: emite el ``approval_token`` HMAC y
  reanuda el grafo con ``Command(resume=...)`` (aprobación humana).
- ``POST /sessions/{id}/cancel``: cancela la task asyncio en curso.
- ``POST /sessions/{id}/resume``: reanuda tras cancelación o aclaración.
- ``GET /health``.

La app se construye con ``create_app(graph_provider=...)`` para inyectar
un grafo falso en tests (sin MCP, sin LLM, sin red).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from sse_starlette.sse import EventSourceResponse

from agentmesh.api.events import sse_event, stream_graph_events
from agentmesh.api.registry import TaskRegistry
from agentmesh.api.schemas import (
    ApproveRequest,
    ChatRequest,
    HistoryMessage,
    ResumeRequest,
    SessionHistory,
    SessionSummary,
)
from agentmesh.api.tokens import MESSAGE_FIELDS, issue_approval_token
from agentmesh.config import Settings, get_settings

logger = logging.getLogger(__name__)

GraphProvider = Callable[[], Awaitable[Any]]


def _config_for(thread_id: str) -> dict[str, Any]:
    return {"configurable": {"thread_id": thread_id}}


async def _pending_interrupt(graph: Any, thread_id: str) -> tuple[Any, dict[str, Any] | None]:
    """Devuelve (snapshot, payload del interrupt pendiente o None)."""
    snapshot = await graph.aget_state(_config_for(thread_id))
    for task in getattr(snapshot, "tasks", ()) or ():
        for intr in getattr(task, "interrupts", ()) or ():
            value = intr.value if isinstance(intr.value, dict) else {"value": intr.value}
            return snapshot, value
    return snapshot, None


def create_app(
    graph_provider: GraphProvider | None = None,
    registry: TaskRegistry | None = None,
    settings: Settings | None = None,
) -> FastAPI:
    """Crea la aplicación. Sin ``graph_provider`` construye el grafo real."""
    settings = settings or get_settings()
    registry = registry or TaskRegistry()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stack = AsyncExitStack()
        graph = None
        if graph_provider is not None:
            graph = await graph_provider()
        else:
            try:
                from agentmesh.graph.graph import (  # lazy
                    build_default_graph,
                    open_checkpointer,
                )

                checkpointer = await stack.enter_async_context(open_checkpointer(settings))
                graph = await build_default_graph(settings, checkpointer)
            except Exception:  # noqa: BLE001 — la API arranca degradada
                logger.exception("No se pudo construir el grafo; /chat devolverá 503")
        app.state.graph = graph
        app.state.registry = registry
        app.state.settings = settings
        try:
            yield
        finally:
            await stack.aclose()

    app = FastAPI(
        title="AgentMesh API",
        version="0.1.0",
        description="Plataforma multiagente LangGraph + MCP con HITL y guardarraíles",
        lifespan=lifespan,
    )

    def _graph(request: Request) -> Any:
        graph = request.app.state.graph
        if graph is None:
            raise HTTPException(503, "El grafo no está disponible (¿servidores MCP caídos?)")
        return graph

    # ------------------------------------------------------------------
    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        return {
            "status": "ok",
            "graph_ready": request.app.state.graph is not None,
            "version": app.version,
        }

    # ------------------------------------------------------------------
    @app.post("/chat")
    async def chat(payload: ChatRequest, request: Request) -> EventSourceResponse:
        graph = _graph(request)
        thread_id = payload.thread_id or uuid4().hex[:12]
        if registry.is_running(thread_id):
            raise HTTPException(409, f"la sesión {thread_id} ya tiene una ejecución en curso")
        queue: asyncio.Queue[dict[str, str] | None] = asyncio.Queue()

        async def pump() -> None:
            graph_input = {"messages": [("user", payload.message)]}
            try:
                async for event in stream_graph_events(graph, graph_input, _config_for(thread_id)):
                    await queue.put(event)
            except asyncio.CancelledError:
                queue.put_nowait(sse_event("cancelled", {"thread_id": thread_id}))
                raise
            except Exception as exc:  # noqa: BLE001
                logger.exception("Error ejecutando el grafo")
                queue.put_nowait(sse_event("error", {"detail": str(exc)}))
            finally:
                queue.put_nowait(None)

        task = asyncio.create_task(pump())
        registry.register(thread_id, task)

        async def generator():
            yield sse_event("session", {"thread_id": thread_id})
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item

        return EventSourceResponse(generator())

    # ------------------------------------------------------------------
    @app.get("/sessions")
    async def sessions(request: Request) -> list[SessionSummary]:
        graph = _graph(request)
        checkpointer = getattr(graph, "checkpointer", None)
        thread_ids: list[str] = []
        if checkpointer is not None:
            try:
                seen: set[str] = set()
                async for checkpoint in checkpointer.alist(None):
                    thread_id = checkpoint.config.get("configurable", {}).get("thread_id")
                    if thread_id and thread_id not in seen:
                        seen.add(thread_id)
                        thread_ids.append(thread_id)
            except Exception:  # noqa: BLE001
                logger.exception("No se pudieron listar sesiones del checkpointer")
        return [
            SessionSummary(thread_id=tid, running=registry.is_running(tid))
            for tid in thread_ids
        ]

    # ------------------------------------------------------------------
    @app.get("/sessions/{thread_id}/history")
    async def history(thread_id: str, request: Request) -> SessionHistory:
        graph = _graph(request)
        snapshot, interrupt_payload = await _pending_interrupt(graph, thread_id)
        values = getattr(snapshot, "values", {}) or {}
        messages: list[HistoryMessage] = []
        role_map = {"HumanMessage": "user", "AIMessage": "assistant", "ToolMessage": "tool"}
        for message in values.get("messages", []):
            kind = type(message).__name__
            role = role_map.get(kind)
            if role is None:
                continue
            content = message.content if isinstance(message.content, str) else str(message.content)
            if role == "assistant" and not content:
                continue
            messages.append(
                HistoryMessage(role=role, content=content,
                               tool=getattr(message, "name", None) if role == "tool" else None)
            )
        return SessionHistory(
            thread_id=thread_id,
            messages=messages,
            pending_interrupt=interrupt_payload,
            next_nodes=list(getattr(snapshot, "next", ()) or ()),
        )

    # ------------------------------------------------------------------
    @app.post("/sessions/{thread_id}/approve")
    async def approve(thread_id: str, payload: ApproveRequest, request: Request) -> dict[str, Any]:
        graph = _graph(request)
        _snapshot, interrupt_payload = await _pending_interrupt(graph, thread_id)
        if not interrupt_payload or interrupt_payload.get("type") != "approval":
            raise HTTPException(409, "no hay ninguna aprobación pendiente en esta sesión")

        resume: dict[str, Any] = {"approved": bool(payload.approved)}
        if payload.approved:
            args = interrupt_payload.get("args") or {}
            draft_id = str(args.get("draft_id", ""))
            edits = payload.edits or {}
            # El token firma EXACTAMENTE el mensaje que el humano aprobó:
            # lo que vio en el interrupt más sus ediciones. mcp-email
            # recalcula el hash sobre lo que va a enviar y rechaza si difiere.
            aprobado = {
                field: edits.get(field, args.get(field))
                for field in MESSAGE_FIELDS
            }
            resume["approval_token"] = issue_approval_token(
                draft_id, settings.approval_secret, message=aprobado
            )
            resume["approved_args"] = aprobado
            if payload.edits:
                resume["edits"] = payload.edits

        from langgraph.types import Command  # lazy

        task = asyncio.create_task(
            graph.ainvoke(Command(resume=resume), _config_for(thread_id))
        )
        registry.register(thread_id, task)
        result = await task
        final = ""
        for message in reversed(result.get("messages", [])):
            if type(message).__name__ == "AIMessage" and isinstance(message.content, str):
                final = message.content
                break
        return {
            "thread_id": thread_id,
            "approved": payload.approved,
            "token_issued": payload.approved,
            "final": final,
        }

    # ------------------------------------------------------------------
    @app.post("/sessions/{thread_id}/cancel")
    async def cancel(thread_id: str, request: Request) -> dict[str, Any]:
        _graph(request)
        cancelled = registry.cancel(thread_id)
        if not cancelled:
            raise HTTPException(404, f"no hay ejecución en curso para la sesión {thread_id}")
        return {"thread_id": thread_id, "cancelled": True}

    # ------------------------------------------------------------------
    @app.post("/sessions/{thread_id}/resume")
    async def resume(thread_id: str, payload: ResumeRequest, request: Request) -> dict[str, Any]:
        graph = _graph(request)
        snapshot, interrupt_payload = await _pending_interrupt(graph, thread_id)
        if interrupt_payload and interrupt_payload.get("type") == "approval":
            raise HTTPException(409, "hay una aprobación pendiente: usa /approve")

        from langgraph.types import Command  # lazy

        if interrupt_payload:  # aclaración
            graph_input: Any = Command(resume={"answer": payload.answer or ""})
        elif getattr(snapshot, "next", None):
            graph_input = None  # continuar tras una cancelación
        else:
            raise HTTPException(409, "no hay nada que reanudar en esta sesión")

        task = asyncio.create_task(graph.ainvoke(graph_input, _config_for(thread_id)))
        registry.register(thread_id, task)
        result = await task
        final = ""
        for message in reversed(result.get("messages", [])):
            if type(message).__name__ == "AIMessage" and isinstance(message.content, str):
                final = message.content
                break
        return {"thread_id": thread_id, "resumed": True, "final": final}

    return app


# Instancia por defecto para `uvicorn agentmesh.api.app:app`
app = create_app()
