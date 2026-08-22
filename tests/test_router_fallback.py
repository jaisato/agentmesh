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


async def test_clarify_del_llm_no_gana_a_una_regla_concreta(monkeypatch):
    """Si el LLM pide aclaración pero las reglas reconocen el dominio, se
    enruta al agente. La demo compuesta caía aquí: el router LLM la marcaba
    ambigua y bloqueaba el flujo con un clarify innecesario.
    """
    async def pide_clarify(*args, **kwargs):
        return '{"agent": "clarify", "reason": "me parece ambigua"}'

    monkeypatch.setattr(supervisor, "acomplete", pide_clarify)
    demo = ("Mira el tiempo en Valencia y el precio de la luz; con eso redacta "
            "un email a equipo@example.com y envíalo cuando lo apruebe.")
    decision = await supervisor.route(demo, Settings(), use_llm=True)
    assert decision.agent == "comunicaciones"


async def test_clarify_del_llm_se_respeta_si_es_de_verdad_ambigua(monkeypatch):
    async def pide_clarify(*args, **kwargs):
        return '{"agent": "clarify", "reason": "no sé qué quiere"}'

    monkeypatch.setattr(supervisor, "acomplete", pide_clarify)
    decision = await supervisor.route("hola, ayúdame con algo", Settings(), use_llm=True)
    assert decision.agent == "clarify"
