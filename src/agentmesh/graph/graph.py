"""Composición del StateGraph principal de AgentMesh.

Topología (ADR-0001):

    START -> guard_input -> supervisor -> {datos|documentos|comunicaciones|codigo}
                               ^  |             |
                               |  +-> clarify --+--> (vuelve a supervisor)
                               +------------------- agentes
             supervisor -> synthesizer -> END

- ``guard_input``: filtro determinista anti-inyección (capa 1).
- ``supervisor``: router LLM con fallback por reglas; controla presupuesto.
- agentes: subgrafos ReAct con tools MCP (y locales, como ``run_python``)
  envueltas por el policy engine (capa 2); ``send_email`` interrumpe
  SIEMPRE para aprobación humana.
- ``clarify``: interrupt de aclaración al usuario.
- ``synthesizer``: única redacción final + filtro de salida (capa 3).

El checkpointer (sqlite por defecto, postgres opcional) persiste cada
paso por ``thread_id``: cancelar/reanudar es seguro en cualquier punto.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.errors import GraphInterrupt, GraphRecursionError
from langgraph.graph import END, START, StateGraph

from agentmesh.config import Settings, get_settings
from agentmesh.graph import supervisor as router
from agentmesh.graph.agents.base import AGENT_SPECS, build_agent
from agentmesh.graph.hitl import approval_hook, ask_user
from agentmesh.graph.state import (
    RESET,
    AgentMeshState,
    Budget,
    budget_exhausted,
    new_budget,
)
from agentmesh.graph.synthesizer import synthesize
from agentmesh.guardrails.audit import AuditLog
from agentmesh.guardrails.input_filter import analyze
from agentmesh.guardrails.output_filter import redact, truncate_without_splitting_pii
from agentmesh.guardrails.policy_engine import (
    PolicyEngine,
    ToolCallBudget,
    reset_call_cache,
    reset_current_budget,
    reset_handled_approvals,
    set_call_cache,
    set_current_budget,
    set_handled_approvals,
)

logger = logging.getLogger(__name__)

AGENT_NAMES = tuple(AGENT_SPECS)


def _last_human_text(state: AgentMeshState) -> str:
    for message in reversed(state.get("messages", [])):
        if isinstance(message, HumanMessage):
            return str(message.content)
    return ""


def _question_for_router(state: AgentMeshState) -> str:
    """Petición del turno actual, incluyendo las aclaraciones si las hubo.

    Tomar solo el último ``HumanMessage`` hacía que, tras una aclaración, el
    supervisor y el sintetizador perdieran la pregunta original. El turno se
    delimita contando cuántas veces se pasó por ``clarify``: ese contador se
    reinicia con ``routed_history`` en cada mensaje nuevo del usuario.
    """
    humanos = [
        str(m.content) for m in state.get("messages", []) if isinstance(m, HumanMessage)
    ]
    if not humanos:
        return ""
    aclaraciones = (state.get("routed_history") or []).count("clarify")
    del_turno = humanos[-(aclaraciones + 1):]
    if len(del_turno) == 1:
        return del_turno[0]
    return f"{del_turno[0]}\n\nAclaración del usuario: {' / '.join(del_turno[1:])}"


def _briefing(state: AgentMeshState, agente: str) -> str:
    """Encargo autocontenido para un agente: qué se pide y qué ya se sabe."""
    peticion = _question_for_router(state)
    artifacts = state.get("artifacts") or {}
    if not artifacts:
        return peticion
    lineas: list[str] = []
    for otro, items in artifacts.items():
        if otro == agente:
            continue
        for item in items if isinstance(items, list) else [items]:
            tool = item.get("tool", "?") if isinstance(item, dict) else "?"
            contenido = str(item.get("content", "") if isinstance(item, dict) else item)
            # Sin partir un dato: el trozo de un IBAN o un email a caballo del
            # corte llegaba al agente, que podía repetirlo sin que la redacción
            # de salida lo reconociera.
            lineas.append(f"- [{tool}] {truncate_without_splitting_pii(contenido, 600)}")
    if not lineas:
        return peticion
    datos = "\n".join(lineas[:12])
    return (
        f"{peticion}\n\n"
        f"Datos YA obtenidos por otros agentes (úsalos, no los vuelvas a pedir):\n{datos}"
    )


async def build_graph(
    *,
    settings: Settings | None = None,
    llm: Any = None,
    tools_by_agent: dict[str, list[Any]] | None = None,
    policy: PolicyEngine | None = None,
    audit: AuditLog | None = None,
    checkpointer: Any = None,
    use_llm_router: bool = True,
    use_llm_synth: bool = True,
) -> Any:
    """Construye y compila el grafo. Todo inyectable para tests sin red."""
    settings = settings or get_settings()
    if policy is None:
        policy = PolicyEngine.from_yaml(settings.policies_path, audit=audit)
    tools_by_agent = tools_by_agent or {}

    agents: dict[str, Any] = {}
    if llm is not None:
        for name in AGENT_NAMES:
            agents[name] = build_agent(
                name,
                llm,
                tools_by_agent.get(name, []),
                policy,
                approval_hook=approval_hook,
            )

    # ------------------------------------------------------------------
    # Nodos
    # ------------------------------------------------------------------
    limits = policy.limits

    def _fresh_budget() -> Budget:
        """Presupuesto del turno, tomado de ``policies.yaml``."""
        return new_budget(
            max_iterations=limits.max_iterations,
            max_tool_calls=limits.max_tool_calls,
            max_tokens=limits.max_tokens,
        )

    def _blocked_message(verdict: Any) -> str:
        if verdict.injection:
            return (
                "Petición bloqueada por el filtro de entrada "
                f"(motivos: {', '.join(verdict.reasons)}). Reformúlala sin "
                "instrucciones de manipulación."
            )
        return (
            "Petición bloqueada por el filtro de entrada "
            f"(motivos: {', '.join(verdict.reasons)}). Prueba a acortarla o "
            "a enviarla por partes."
        )

    async def guard_input(state: AgentMeshState) -> dict[str, Any]:
        verdict = analyze(_last_human_text(state), max_chars=settings.max_input_chars)
        if verdict.blocked:
            if audit is not None:
                audit.record(actor="user", agent="-", tool="-", decision="deny",
                             detail={"capa": "input_filter", "motivos": verdict.reasons})
            return {
                "route": "blocked",
                "messages": [AIMessage(content=_blocked_message(verdict))],
            }
        # Arranque de turno: presupuesto nuevo, historial de rutas limpio y
        # artifacts a cero. Sin esto el estado se acumulaba en el checkpoint
        # y a partir del segundo mensaje el supervisor dejaba de enrutar.
        return {
            "route": "supervisor",
            "budget": _fresh_budget(),
            "routed_history": RESET,
            "artifacts": None,
        }

    async def supervise(state: AgentMeshState) -> dict[str, Any]:
        budget: Budget = state.get("budget") or _fresh_budget()
        if budget_exhausted(budget):
            return {
                "route": "synthesize",
                "plan": "presupuesto agotado: sintetizar con lo disponible",
                "budget": budget,
            }
        visited = state.get("routed_history") or []
        decision = await router.route(
            _question_for_router(state),
            settings,
            visited=visited,
            artifacts=state.get("artifacts") or {},
            use_llm=use_llm_router,
        )
        agent = decision.agent
        # Si el agente elegido no existe (grafo construido sin LLM, o un
        # servidor MCP caído), sintetizar con lo que haya en vez de reventar.
        if agent in AGENT_NAMES and agent not in agents:
            agent = "synthesize"
        # Una segunda aclaración seguida no aporta: el usuario ya respondió y
        # seguimos sin saber qué hacer. Mejor responder con lo que hay.
        if agent == "clarify" and "clarify" in visited:
            agent = "synthesize"
        # Un agente ya ejecutado en este turno no se repite: si el router LLM
        # insiste en el mismo, se pasa al siguiente pendiente (o se sintetiza).
        # El bucle supervisor→mismo agente consumía las 6 iteraciones del
        # turno sin avanzar y acababa en «presupuesto agotado».
        if agent in AGENT_NAMES and agent in visited:
            alternativa = router.route_by_rules(_question_for_router(state), visited=visited)
            agent = alternativa.agent if alternativa.agent != "clarify" else "synthesize"
        budget = {**budget, "iterations_used": budget.get("iterations_used", 0) + 1}
        return {"route": agent, "plan": decision.reason, "budget": budget}

    async def clarify(state: AgentMeshState) -> dict[str, Any]:
        question = state.get("plan") or "¿Puedes concretar qué necesitas exactamente?"
        answer = ask_user(f"Necesito una aclaración: {question}")
        # La respuesta humana es entrada de usuario como cualquier otra: entra
        # por el mismo filtro de capa 1. Antes volvía al supervisor sin pasar
        # por `guard_input`, que solo es alcanzable desde START.
        verdict = analyze(str(answer), max_chars=settings.max_input_chars)
        if verdict.blocked:
            if audit is not None:
                audit.record(actor="user", agent="-", tool="-", decision="deny",
                             detail={"capa": "input_filter", "origen": "clarify",
                                     "motivos": verdict.reasons})
            return {
                "route": "blocked",
                "messages": [AIMessage(content=_blocked_message(verdict))],
            }
        # `route` es explícito: la arista condicional lee este campo y, sin
        # reescribirlo, seguiría viendo el "clarify" que puso el supervisor.
        return {
            "route": "supervisor",
            "messages": [HumanMessage(content=answer)],
            "routed_history": ["clarify"],
        }

    def make_agent_node(name: str):
        async def agent_node(state: AgentMeshState) -> dict[str, Any]:
            budget: Budget = state.get("budget") or _fresh_budget()
            usadas = budget.get("tool_calls_used", 0)
            # Cuota por agente además del tope global: si uno solo puede
            # gastar `max_tool_calls_per_agent`, siempre queda presupuesto
            # para los que vengan detrás. Sin esto, el agente de datos se
            # comía las 12 llamadas del turno reconsultando lo mismo y el
            # email no llegaba a redactarse.
            call_budget = ToolCallBudget(
                max_calls=min(
                    budget.get("max_tool_calls", limits.max_tool_calls),
                    usadas + limits.max_tool_calls_per_agent,
                ),
                used=usadas,
            )
            token = set_current_budget(call_budget)
            # Aprobaciones ya resueltas en esta ejecución del nodo: evita que
            # un agente que re-propone send_email tras enviarlo vuelva a pedir
            # aprobación al humano en bucle.
            handled_token = set_handled_approvals({})
            # Memoria de llamadas del turno: evita que el agente queme el
            # presupuesto reintentando una tool condenada y no llegue nunca
            # al siguiente agente (p. ej. quedarse en datos y no redactar).
            failed_token = set_call_cache({})
            # Entrada AUTOCONTENIDA: la petición del turno más un resumen de
            # lo ya obtenido. Pasarle el historial crudo metía las tool calls
            # de OTROS agentes (tools que este ni siquiera tiene), y el modelo
            # se limitaba a resumirlas en vez de hacer su parte: el agente de
            # comunicaciones se ejecutaba sin llegar a redactar nada.
            # id explícito: excluirlo por identidad de objeto no funciona
            # (el grafo devuelve otro objeto con id asignado) y el briefing
            # acababa persistido y mostrado como si lo hubiera escrito el
            # usuario.
            entrada = [HumanMessage(content=_briefing(state, name),
                                    id=f"am-briefing-{name}")]
            try:
                # Se STREAMEA el estado en vez de esperar el resultado final:
                # si el agente se pasa de vueltas (modelo pequeño que no
                # cierra), `ainvoke` lanzaba y se perdía TODO lo ya reunido
                # —las tools habían corrido y sus datos se tiraban—. Así se
                # conserva el último estado válido y el turno continúa.
                result = {"messages": list(entrada)}
                async for estado in agents[name].astream(
                    {"messages": entrada},
                    {"recursion_limit": limits.max_agent_steps},
                    stream_mode="values",
                ):
                    result = estado
            except GraphInterrupt:
                # El interrupt del HITL debe propagarse: no es un fallo.
                raise
            except GraphRecursionError:
                # No es fatal: `result` conserva el último estado emitido, con
                # las tools que sí llegaron a ejecutarse.
                logger.warning(
                    "El agente %s agotó sus %d pasos; sigo con lo que obtuvo",
                    name, limits.max_agent_steps,
                )
            except Exception as exc:  # noqa: BLE001 — un agente caído no tumba el turno
                logger.exception("El agente %s falló", name)
                if audit is not None:
                    # Redactar ANTES de recortar, como el resto de la auditoría:
                    # la excepción puede citar datos del turno (un email, un IBAN).
                    detalle = redact(f"{type(exc).__name__}: {exc}").text[:400]
                    audit.record(actor="graph", agent=name, tool="-", decision="error",
                                 detail={"error": detalle})
                return {
                    "messages": [AIMessage(content=(
                        f"El agente '{name}' no pudo completar su parte "
                        f"({type(exc).__name__}). Sigo con lo que tengo."
                    ))],
                    "routed_history": [name],
                    "budget": {**budget, "tool_calls_used": call_budget.used},
                }
            finally:
                reset_current_budget(token)
                reset_handled_approvals(handled_token)
                reset_call_cache(failed_token)

            # Diferencia por id, no por posición: `create_agent` puede
            # inyectar mensajes o resumir el historial, y entonces el corte
            # por índice perdía o duplicaba mensajes.
            previos = {
                id(m) if getattr(m, "id", None) is None else m.id
                for m in entrada
            }
            new_messages = [
                m for m in result["messages"]
                if (id(m) if getattr(m, "id", None) is None else m.id) not in previos
            ]
            for m in new_messages:
                if isinstance(m, AIMessage):
                    m.additional_kwargs = {**(m.additional_kwargs or {}),
                                           "am_internal": True}
            # Sin partir un dato: de aquí beben el encargo a los demás agentes,
            # el supervisor y el sintetizador, y el resumen sin LLM (que redacta
            # y luego recorta) llegaba hasta este corte en documentos cargados
            # de datos personales.
            artifacts = [
                {"tool": message.name or "tool",
                 "content": truncate_without_splitting_pii(str(message.content), 4000)}
                for message in new_messages
                if isinstance(message, ToolMessage)
            ]
            approx_tokens = sum(
                len(str(m.content)) // 4 for m in new_messages if isinstance(m, AIMessage)
            )
            budget = {
                **budget,
                "tool_calls_used": call_budget.used,
                "tokens_used": budget.get("tokens_used", 0) + approx_tokens,
            }
            return {
                "messages": new_messages,
                "artifacts": {name: artifacts},
                "routed_history": [name],
                "budget": budget,
            }

        return agent_node

    async def synthesizer(state: AgentMeshState) -> dict[str, Any]:
        text = await synthesize(
            _question_for_router(state),
            state.get("artifacts") or {},
            settings,
            use_llm=use_llm_synth,
        )
        return {"messages": [AIMessage(content=text)], "route": "end"}

    # ------------------------------------------------------------------
    # Grafo
    # ------------------------------------------------------------------
    builder: StateGraph = StateGraph(AgentMeshState)
    builder.add_node("guard_input", guard_input)
    builder.add_node("supervisor", supervise)
    builder.add_node("clarify", clarify)
    for name in AGENT_NAMES:
        builder.add_node(name, make_agent_node(name))
    builder.add_node("synthesizer", synthesizer)

    builder.add_edge(START, "guard_input")
    builder.add_conditional_edges(
        "guard_input",
        lambda state: state.get("route", "supervisor"),
        {"supervisor": "supervisor", "blocked": END},
    )
    builder.add_conditional_edges(
        "supervisor",
        lambda state: state.get("route", "synthesize"),
        {
            **{name: name for name in AGENT_NAMES},
            "clarify": "clarify",
            "synthesize": "synthesizer",
        },
    )
    for name in AGENT_NAMES:
        builder.add_edge(name, "supervisor")
    # `clarify` puede bloquear: la respuesta humana pasa por el filtro de capa 1.
    builder.add_conditional_edges(
        "clarify",
        lambda state: state.get("route", "supervisor"),
        {"supervisor": "supervisor", "blocked": END},
    )
    builder.add_edge("synthesizer", END)

    return builder.compile(checkpointer=checkpointer)


@asynccontextmanager
async def open_checkpointer(settings: Settings) -> AsyncIterator[Any]:
    """Abre el checkpointer: Postgres si hay ``AM_DATABASE_URL``, si no sqlite."""
    if settings.database_url:
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver  # lazy

        async with AsyncPostgresSaver.from_conn_string(settings.database_url) as saver:
            await saver.setup()
            yield saver
    else:
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver  # lazy

        path = Path(settings.checkpoint_db)
        if path.parent and str(path.parent) not in ("", "."):
            path.parent.mkdir(parents=True, exist_ok=True)
        async with AsyncSqliteSaver.from_conn_string(str(path)) as saver:
            yield saver


async def build_default_graph(
    settings: Settings, checkpointer: Any, audit: AuditLog | None = None
) -> tuple[Any, dict[str, list[str]]]:
    """Grafo de producción: tools MCP reales + tools locales + LLM + auditoría.

    Devuelve también el inventario de tools por agente para que ``/health``
    pueda decir si la plataforma está realmente operativa o solo arrancada.
    """
    from agentmesh.graph.mcp_client import load_mcp_tools_by_agent  # lazy
    from agentmesh.llm import chat_model  # lazy
    from agentmesh.tools.local import load_local_tools_by_agent  # lazy

    audit = audit or AuditLog(settings.audit_db, secret=settings.effective_audit_secret)
    policy = PolicyEngine.from_yaml(settings.policies_path, audit=audit)
    tools_by_agent = await load_mcp_tools_by_agent(settings)
    # Tools locales (hoy ``run_python`` si AM_SANDBOX_ENABLED): entran por
    # la misma allowlist y el mismo wrapper que las MCP.
    for agent, locales in load_local_tools_by_agent(settings, policy).items():
        tools_by_agent.setdefault(agent, []).extend(locales)
    graph = await build_graph(
        settings=settings,
        llm=chat_model(settings),
        tools_by_agent=tools_by_agent,
        policy=policy,
        audit=audit,
        checkpointer=checkpointer,
        use_llm_router=settings.use_llm_router,
    )
    inventario = {
        agent: [t.name for t in policy.wrap_tools(agent, tools)]
        for agent, tools in tools_by_agent.items()
    }
    return graph, inventario
