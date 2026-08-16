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

from typing import Annotated, Any, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

# Centinela de reinicio para los campos «por turno». Un reducer acumulativo
# (``operator.add``) no puede expresar un borrado: devolver ``[]`` es un
# no-op, así que el estado de un turno se filtraba al siguiente y el hilo
# acababa muriendo con «presupuesto agotado».
RESET = ["__reset__"]


class Budget(TypedDict, total=False):
    """Presupuesto consumible de una conversación.

    Dict plano (no pydantic) a propósito: el checkpointer serializa el
    estado con msgpack y los tipos propios exigirían registro explícito.
    """

    max_iterations: int
    max_tool_calls: int
    max_tokens: int
    iterations_used: int
    tool_calls_used: int
    tokens_used: int


def new_budget(
    *, max_iterations: int = 6, max_tool_calls: int = 12, max_tokens: int = 120_000
) -> Budget:
    """Presupuesto inicial de un turno.

    Los valores por defecto son los mismos que declara ``policies.yaml``;
    quien construye el grafo pasa los del fichero para que editarlo tenga
    efecto real (antes estaban solo aquí, hardcodeados).
    """
    return Budget(
        max_iterations=max_iterations,
        max_tool_calls=max_tool_calls,
        max_tokens=max_tokens,
        iterations_used=0,
        tool_calls_used=0,
        tokens_used=0,
    )


def budget_exhausted(budget: Budget) -> bool:
    """True si se agotaron iteraciones, llamadas a tools o tokens."""
    return (
        budget.get("iterations_used", 0) >= budget.get("max_iterations", 6)
        or budget.get("tool_calls_used", 0) >= budget.get("max_tool_calls", 12)
        or budget.get("tokens_used", 0) >= budget.get("max_tokens", 120_000)
    )


def merge_artifacts(left: dict[str, Any] | None, right: dict[str, Any] | None) -> dict[str, Any]:
    """Fusiona artifacts por agente acumulando listas de resultados.

    ``right is None`` reinicia: es el arranque de un turno nuevo.
    """
    if right is None:
        return {}
    merged: dict[str, Any] = dict(left or {})
    for key, value in right.items():
        if key in merged and isinstance(merged[key], list) and isinstance(value, list):
            merged[key] = merged[key] + value
        else:
            merged[key] = value
    return merged


def merge_routed(left: list[str] | None, right: list[str] | None) -> list[str]:
    """Acumula los agentes visitados, con reinicio explícito por turno."""
    if right == RESET:
        return []
    return list(left or []) + list(right or [])


class AgentMeshState(TypedDict, total=False):
    """Estado del ``StateGraph`` principal."""

    messages: Annotated[list[AnyMessage], add_messages]
    artifacts: Annotated[dict[str, Any], merge_artifacts]
    plan: str
    route: str
    routed_history: Annotated[list[str], merge_routed]
    budget: Budget
