"""Reducers del estado compartido: donde se decide si un turno arranca limpio."""

from agentmesh.graph.state import (
    RESET,
    budget_exhausted,
    merge_artifacts,
    merge_routed,
    new_budget,
)


def test_merge_artifacts_acumula_listas_del_mismo_agente():
    izquierda = {"datos": [{"tool": "geocode_city"}]}
    derecha = {"datos": [{"tool": "get_weather_forecast"}], "codigo": [{"tool": "clone_repo"}]}
    fusionado = merge_artifacts(izquierda, derecha)
    assert [i["tool"] for i in fusionado["datos"]] == ["geocode_city", "get_weather_forecast"]
    assert "codigo" in fusionado


def test_merge_artifacts_se_reinicia_con_none():
    """`None` marca turno nuevo: si no, los artifacts crecían sin fin."""
    assert merge_artifacts({"datos": [1, 2, 3]}, None) == {}


def test_merge_routed_acumula_y_se_reinicia():
    assert merge_routed(["datos"], ["comunicaciones"]) == ["datos", "comunicaciones"]
    # `operator.add` no podía expresar un borrado: devolver [] era un no-op.
    assert merge_routed(["datos", "comunicaciones"], RESET) == []
    assert merge_routed(None, None) == []


def test_budget_exhausted_por_cada_dimension():
    presupuesto = new_budget(max_iterations=3, max_tool_calls=5, max_tokens=100)
    assert not budget_exhausted(presupuesto)
    assert budget_exhausted({**presupuesto, "iterations_used": 3})
    assert budget_exhausted({**presupuesto, "tool_calls_used": 5})
    # El presupuesto de tokens se contabilizaba pero no se aplicaba.
    assert budget_exhausted({**presupuesto, "tokens_used": 100})
    assert not budget_exhausted({**presupuesto, "tokens_used": 99})


def test_new_budget_respeta_los_limites_recibidos():
    presupuesto = new_budget(max_iterations=9, max_tool_calls=21, max_tokens=7)
    assert presupuesto["max_iterations"] == 9
    assert presupuesto["max_tool_calls"] == 21
    assert presupuesto["max_tokens"] == 7
    assert presupuesto["iterations_used"] == 0
