"""Router del supervisor: reglas deterministas y fallback cuando el LLM falla."""

import pytest

from agentmesh.config import Settings
from agentmesh.graph import supervisor


@pytest.mark.parametrize(
    ("texto", "esperado"),
    [
        ("¿Qué tiempo hará mañana en Valencia?", "datos"),
        ("Dime el precio de la luz de hoy", "datos"),
        ("Convierte el informe.md a PDF", "documentos"),
        ("Redacta un email a equipo@example.com", "comunicaciones"),
        ("Analiza el repositorio https://github.com/pallets/flask", "codigo"),
    ],
)
def test_reglas_por_dominio(texto, esperado):
    assert supervisor.route_by_rules(texto).agent == esperado


def test_ambiguo_pide_aclaracion():
    assert supervisor.route_by_rules("hola, ayúdame").agent == "clarify"


def test_agente_ya_visitado_sintetiza():
    decision = supervisor.route_by_rules(
        "¿Qué tiempo hará mañana en Valencia?", visited=["datos"]
    )
    assert decision.agent == "synthesize"


async def test_fallback_cuando_llm_falla(monkeypatch):
    async def boom(*args, **kwargs):
        raise RuntimeError("proveedor caído")

    monkeypatch.setattr(supervisor, "acomplete", boom)
    decision = await supervisor.route(
        "Dime el precio de la luz", Settings(), use_llm=True
    )
    assert decision.agent == "datos"
    assert "determinista" in decision.reason


async def test_llm_json_valido_se_usa(monkeypatch):
    async def fake(*args, **kwargs):
        return '```json\n{"agent": "codigo", "reason": "análisis de repo"}\n```'

    monkeypatch.setattr(supervisor, "acomplete", fake)
    decision = await supervisor.route("lo que sea", Settings(), use_llm=True)
    assert decision.agent == "codigo"


async def test_llm_json_invalido_cae_a_reglas(monkeypatch):
    async def fake(*args, **kwargs):
        return "esto no es json"

    monkeypatch.setattr(supervisor, "acomplete", fake)
    decision = await supervisor.route("convierte el documento a pdf", Settings(), use_llm=True)
    assert decision.agent == "documentos"
