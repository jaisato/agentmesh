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
import contextlib
import logging
import secrets
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any, Literal
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from sse_starlette.sse import EventSourceResponse

from agentmesh.api.events import sse_event, stream_graph_events
from agentmesh.api.registry import TaskRegistry
from agentmesh.api.schemas import (
    ApproveRequest,
    AuditEntry,
    AuditVerifyResponse,
    ChatRequest,
    HistoryMessage,
    ResumeRequest,
    SessionHistory,
    SessionSummary,
)
from agentmesh.api.tokens import issue_approval_token
from agentmesh.approvals import approved_message, normalize_edits
from agentmesh.config import Settings, get_settings
from agentmesh.guardrails.audit import AuditLog
from agentmesh.guardrails.output_filter import redact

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
    audit: AuditLog | None = None,
) -> FastAPI:
    """Crea la aplicación. Sin ``graph_provider`` construye el grafo real."""
    settings = settings or get_settings()
    registry = registry or TaskRegistry()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stack = AsyncExitStack()
        graph = None
        tools_by_agent: dict[str, list[str]] = {}
        audit_log = audit
        owned_audit = False
        if graph_provider is not None:
            graph = await graph_provider()
        else:
            try:
                if audit_log is None:
                    audit_log = AuditLog(settings.audit_db, secret=settings.effective_audit_secret)
                    owned_audit = True
                from agentmesh.graph.graph import (  # lazy
                    build_default_graph,
                    open_checkpointer,
                )

                checkpointer = await stack.enter_async_context(open_checkpointer(settings))
                graph, tools_by_agent = await build_default_graph(
                    settings, checkpointer, audit=audit_log
                )
                if vacios := [a for a, t in tools_by_agent.items() if not t]:
                    logger.warning(
                        "Agentes sin ninguna tool (¿servidores MCP caídos?): %s",
                        ", ".join(vacios),
                    )
            except Exception:  # noqa: BLE001 — la API arranca degradada
                logger.exception("No se pudo construir el grafo; /chat devolverá 503")
        app.state.graph = graph
        app.state.tools_by_agent = tools_by_agent
        app.state.registry = registry
        app.state.settings = settings
        app.state.audit = audit_log
        app.state.owned_audit = owned_audit
        try:
            yield
        finally:
            # Cancelar lo que siga corriendo ANTES de cerrar el checkpointer:
            # si no, una task en vuelo escribe sobre una conexión ya cerrada.
            for thread_id in registry.active_threads():
                registry.cancel(thread_id)
            await stack.aclose()
            if getattr(app.state, "owned_audit", False) and app.state.audit is not None:
                app.state.audit.close()

    app = FastAPI(
        title="AgentMesh API",
        version="0.1.0",
        description="Plataforma multiagente LangGraph + MCP con HITL y guardarraíles",
        lifespan=lifespan,
    )

    def _exigir_token(request: Request) -> None:
        """Bearer opcional. Vacío = sin auth (demo local); definido = obligatorio.

        La API no tenía autenticación de ningún tipo: quien alcanzara el
        puerto podía leer el historial de cualquier sesión y **aprobar sus
        envíos de email**. Ver SECURITY.md.
        """
        esperado = settings.api_token
        if not esperado:
            return
        cabecera = request.headers.get("authorization", "")
        prefijo = "bearer "
        recibido = cabecera[len(prefijo):] if cabecera.lower().startswith(prefijo) else ""
        # En bytes: con `str`, compare_digest lanza TypeError ante cualquier
        # carácter no ASCII de la cabecera y la petición acababa en un 500.
        if not secrets.compare_digest(recibido.encode(), esperado.encode()):
            raise HTTPException(401, "falta o no es válido el token de la API")

    def _graph(request: Request) -> Any:
        _exigir_token(request)
        graph = request.app.state.graph
        if graph is None:
            raise HTTPException(503, "El grafo no está disponible (¿servidores MCP caídos?)")
        return graph

    def _exigir_libre(thread_id: str) -> None:
        """Impide dos ejecuciones simultáneas sobre el mismo ``thread_id``.

        ``/chat`` ya lo comprobaba, pero ``/approve`` y ``/resume`` no: dos
        ``ainvoke`` a la vez entrelazan las escrituras del checkpointer.
        """
        if registry.is_running(thread_id):
            raise HTTPException(409, f"la sesión {thread_id} ya tiene una ejecución en curso")

    async def _ejecutar(thread_id: str, graph_input: Any) -> dict[str, Any]:
        """Lanza el grafo registrando la task y devuelve texto final e interrupt.

        ``POST /sessions/{id}/cancel`` cancela esta task: ``await task`` lanza
        entonces ``CancelledError`` en el handler de ``/approve`` o ``/resume``,
        que no es un ``Exception``, así que la petición acababa en un 500 vacío
        (y una traza de «Exception in ASGI application»). Una cancelación
        pedida por la API es una terminación normal, como el evento SSE
        ``cancelled`` de ``/chat``: el estado queda en el último checkpoint y
        ``/resume`` continúa desde ahí. Si a quien cancelan es al propio
        handler (apagado del servidor), la cancelación se propaga.
        """
        task = asyncio.create_task(graph_input[0].ainvoke(graph_input[1], _config_for(thread_id)))
        registry.register(thread_id, task)
        try:
            result = await task
        except asyncio.CancelledError:
            actual = asyncio.current_task()
            if actual is not None and actual.cancelling():
                raise
            return {"final": "", "pending_interrupt": None, "cancelled": True}
        interrupts = result.get("__interrupt__") or ()
        final = ""
        # Si el turno quedó PAUSADO, no hay respuesta final: rebuscar el
        # último AIMessage devolvía un mensaje intermedio del agente (a
        # veces el texto crudo de un error de tool) y la UI lo pintaba como
        # si fuera la respuesta. Con una pausa, manda el formulario.
        if not interrupts:
            for message in reversed(result.get("messages", [])):
                if type(message).__name__ == "AIMessage" and isinstance(message.content, str):
                    final = message.content
                    break
        # Un turno puede encadenar interrupts (aclaración -> aprobación).
        # Devolverlo permite a la UI saber que sigue pausado en vez de
        # pintar el turno como terminado.
        pendiente = None
        for intr in interrupts:
            valor = getattr(intr, "value", None)
            pendiente = valor if isinstance(valor, dict) else {"value": str(valor)}
            break
        return {"final": final, "pending_interrupt": pendiente, "cancelled": False}

    # ------------------------------------------------------------------
    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        graph = request.app.state.graph
        # Un grafo construido no significa un grafo útil: si los servidores
        # MCP no respondieron al arrancar, los agentes se quedan sin tools
        # para siempre y `graph_ready: true` era engañoso.
        tools = getattr(request.app.state, "tools_by_agent", None) or {}
        sin_tools = [agent for agent, names in tools.items() if not names]
        return {
            "status": "ok" if graph is not None and not sin_tools else "degraded",
            "graph_ready": graph is not None,
            "tools_por_agente": {agent: len(names) for agent, names in tools.items()},
            "agentes_sin_tools": sin_tools,
            "version": app.version,
        }

    # ------------------------------------------------------------------
    @app.post("/chat")
    async def chat(payload: ChatRequest, request: Request) -> EventSourceResponse:
        graph = _graph(request)
        thread_id = payload.thread_id or uuid4().hex[:12]
        if registry.is_running(thread_id):
            raise HTTPException(409, f"la sesión {thread_id} ya tiene una ejecución en curso")
        # Cola acotada: si el cliente deja de consumir, `pump` se frena en el
        # `put` en vez de acumular el turno entero en memoria.
        queue: asyncio.Queue[dict[str, str] | None] = asyncio.Queue(maxsize=256)

        async def pump() -> None:
            graph_input = {"messages": [("user", payload.message)]}
            try:
                async for event in stream_graph_events(graph, graph_input, _config_for(thread_id)):
                    await queue.put(event)
            except asyncio.CancelledError:
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait(sse_event("cancelled", {"thread_id": thread_id}))
                raise
            except Exception as exc:  # noqa: BLE001
                logger.exception("Error ejecutando el grafo")
                # El texto de la excepción puede llevar datos del turno (un
                # email, un teléfono) y salía tal cual: pasa por el mismo
                # redactor que el resto del SSE. El motivo se conserva para
                # quien depura; la traza completa queda en el log.
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait(sse_event("error", {"detail": redact(str(exc)).text}))
            finally:
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait(None)

        task = asyncio.create_task(pump())
        registry.register(thread_id, task)

        async def generator():
            try:
                yield sse_event("session", {"thread_id": thread_id})
                while True:
                    item = await queue.get()
                    if item is None:
                        break
                    yield item
            finally:
                # El cliente se fue (o cerramos): cancelar la ejecución en
                # curso. Antes seguía corriendo el grafo entero contra una
                # cola que ya nadie drenaba.
                if not task.done():
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

        return EventSourceResponse(generator())

    # ------------------------------------------------------------------
    @app.get("/sessions")
    async def sessions(request: Request, limit: int = 50) -> list[SessionSummary]:
        graph = _graph(request)
        checkpointer = getattr(graph, "checkpointer", None)
        thread_ids: list[str] = []
        if checkpointer is not None:
            try:
                seen: set[str] = set()
                # `alist(None)` recorre TODOS los checkpoints de TODOS los
                # super-pasos de TODOS los hilos, y la UI lo llama en cada
                # rerun. Se corta en cuanto hay sesiones distintas de sobra.
                async for checkpoint in checkpointer.alist(None):
                    thread_id = checkpoint.config.get("configurable", {}).get("thread_id")
                    if thread_id and thread_id not in seen:
                        seen.add(thread_id)
                        thread_ids.append(thread_id)
                        if len(thread_ids) >= max(1, min(limit, 500)):
                            break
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
            # La prosa intermedia de los agentes no es la respuesta al
            # usuario: la redacta el sintetizador. Mostrarla duplicaba cada
            # respuesta en el chat.
            if (getattr(message, "additional_kwargs", None) or {}).get("am_internal"):
                continue
            # Un resultado de tool es dato externo (destinatarios de un borrador,
            # emails o teléfonos de un documento): el evento SSE `tool_result` ya
            # lo entrega redactado, y el historial lo devolvía en claro a quien
            # lo pidiera después. La respuesta del sintetizador ya llega redactada.
            if role == "tool":
                content = redact(content).text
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
            # El token firma EXACTAMENTE el mensaje que el humano aprobó:
            # lo que vio en el interrupt más sus ediciones, normalizadas con
            # la MISMA función que usa el policy engine para ejecutar
            # (`agentmesh.approvals`). mcp-email recalcula el hash sobre lo
            # que va a enviar y rechaza si difiere.
            edits = normalize_edits(payload.edits)
            aprobado = approved_message(args, edits)
            resume["approval_token"] = issue_approval_token(
                draft_id, settings.approval_secret, message=aprobado
            )
            resume["approved_args"] = aprobado
            if edits:
                resume["edits"] = edits

        from langgraph.types import Command  # lazy

        _exigir_libre(thread_id)
        salida = await _ejecutar(thread_id, (graph, Command(resume=resume)))
        return {
            "thread_id": thread_id,
            "approved": payload.approved,
            "token_issued": payload.approved,
            **salida,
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

        _exigir_libre(thread_id)
        salida = await _ejecutar(thread_id, (graph, graph_input))
        return {"thread_id": thread_id, "resumed": True, **salida}

    # ------------------------------------------------------------------
    def _audit(request: Request) -> AuditLog:
        # Sin AM_API_TOKEN el resto de la API queda abierta a propósito (demo
        # local), pero el registro de auditoría contiene actores, destinatarios
        # y argumentos de cada tool: no se sirve sin autenticación.
        if not settings.api_token:
            raise HTTPException(
                503,
                "la auditoría requiere AM_API_TOKEN: define el token de la API "
                "(y el mismo valor en la UI) para consultar /audit",
            )
        _exigir_token(request)
        audit_log = getattr(request.app.state, "audit", None)
        if audit_log is None:
            if graph_provider is None:
                raise HTTPException(503, "El registro de auditoría no está disponible")
            try:
                audit_log = AuditLog(settings.audit_db, secret=settings.effective_audit_secret)
            except Exception as exc:
                raise HTTPException(503, "El registro de auditoría no está disponible") from exc
            request.app.state.audit = audit_log
            request.app.state.owned_audit = True
        return audit_log

    @app.get("/audit", response_model=list[AuditEntry])
    async def list_audit(
        request: Request,
        limit: int = 100,
        after_id: int = 0,
        before_id: int | None = None,
        order: Literal["asc", "desc"] = "asc",
        agent: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
    ) -> list[AuditEntry]:
        """Consulta paginada y filtrable de eventos de auditoría.

        ``order=desc`` devuelve los más recientes primero (los últimos N sin
        recorrer el registro); ``after_id``/``before_id`` acotan la ventana de
        ids, exclusivos, en cualquiera de los dos sentidos.
        """
        audit_log = _audit(request)
        bounded_limit = max(1, min(limit, 500))
        bounded_after = max(0, after_id)
        bounded_before = None if before_id is None else max(0, before_id)
        rows = await asyncio.to_thread(
            lambda: audit_log.entries(
                limit=bounded_limit,
                after_id=bounded_after,
                before_id=bounded_before,
                order=order,
                agent=agent,
                tool=tool,
                decision=decision,
            )
        )
        return [AuditEntry(**row) for row in rows]

    @app.get("/audit/verify", response_model=AuditVerifyResponse)
    async def verify_audit(request: Request) -> AuditVerifyResponse:
        """Verifica la integridad de la cadena HMAC de auditoría."""
        audit_log = _audit(request)
        status = await asyncio.to_thread(audit_log.verify_status)
        return AuditVerifyResponse(**status)

    return app


# Instancia por defecto para `uvicorn agentmesh.api.app:app`
app = create_app()
