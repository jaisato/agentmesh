"""Estado compartido tipado del grafo (memoria de corto plazo).

- ``messages``: historial con reducer ``add_messages`` (LangGraph).
- ``artifacts``: resultados estructurados de tools por agente (se fusionan).
- ``plan``: anotación libre del supervisor.
- ``route``: agente elegido en la última decisión de enrutado.
- ``routed_history``: agentes ya visitados en este turno (corta bucles).
- ``budget``: presupuesto de iteraciones/llamadas/tokens consumidos.

El checkpointer (sqlite/postgres) persiste este estado por ``thread_id``:
eso da la reanudación exacta de sesiones incluso tras reiniciar.
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages


class Budget(TypedDict, total=False):
    """Presupuesto consumible de una conversación.

    Dict plano (no pydantic) a propósito: el checkpointer serializa el
    estado con msgpack y los tipos propios exigirían registro explícito.
    """

    max_iterations: int
    max_tool_calls: int
    iterations_used: int
    tool_calls_used: int
    tokens_used: int


def new_budget(*, max_iterations: int = 6, max_tool_calls: int = 12) -> Budget:
    """Presupuesto inicial de un turno/conversación."""
    return Budget(
        max_iterations=max_iterations,
        max_tool_calls=max_tool_calls,
        iterations_used=0,
        tool_calls_used=0,
        tokens_used=0,
    )


def budget_exhausted(budget: Budget) -> bool:
    """True si se agotaron iteraciones o llamadas a tools."""
    return (
        budget.get("iterations_used", 0) >= budget.get("max_iterations", 6)
        or budget.get("tool_calls_used", 0) >= budget.get("max_tool_calls", 12)
    )


def merge_artifacts(left: dict[str, Any] | None, right: dict[str, Any] | None) -> dict[str, Any]:
    """Fusiona artifacts por agente acumulando listas de resultados."""
    merged: dict[str, Any] = dict(left or {})
    for key, value in (right or {}).items():
        if key in merged and isinstance(merged[key], list) and isinstance(value, list):
            merged[key] = merged[key] + value
        else:
            merged[key] = value
    return merged


class AgentMeshState(TypedDict, total=False):
    """Estado del ``StateGraph`` principal."""

    messages: Annotated[list[AnyMessage], add_messages]
    artifacts: Annotated[dict[str, Any], merge_artifacts]
    plan: str
    route: str
    routed_history: Annotated[list[str], operator.add]
    budget: Budget
