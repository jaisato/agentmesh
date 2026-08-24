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
    # `datos` y no `comunicaciones`: comunicar es el paso final (ver
    # test_los_datos_van_antes_que_el_email).
    assert decision.agent == "datos"


async def test_clarify_del_llm_se_respeta_si_es_de_verdad_ambigua(monkeypatch):
    async def pide_clarify(*args, **kwargs):
        return '{"agent": "clarify", "reason": "no sé qué quiere"}'

    monkeypatch.setattr(supervisor, "acomplete", pide_clarify)
    decision = await supervisor.route("hola, ayúdame con algo", Settings(), use_llm=True)
    assert decision.agent == "clarify"


def test_los_datos_van_antes_que_el_email():
    """Comunicar es el paso FINAL: consume resultados, no los produce.

    Con comunicaciones ganando la carrera, la demo compuesta redactaba un
    email genérico sin cifras y solo después consultaba el tiempo.
    """
    demo = ("Mira el tiempo que hará mañana en Valencia y el precio de la luz por la "
            "mañana; con eso, redacta un email a equipo@example.com y envíalo cuando "
            "yo lo apruebe")
    assert supervisor.route_by_rules(demo).agent == "datos"
    # Con los datos ya reunidos, ahora sí toca comunicar.
    assert supervisor.route_by_rules(demo, visited=["datos"]).agent == "comunicaciones"
    # Y cuando ya se ha hecho todo, se sintetiza.
    assert supervisor.route_by_rules(
        demo, visited=["datos", "comunicaciones"]
    ).agent == "synthesize"


def test_una_peticion_solo_de_email_va_directa_a_comunicaciones():
    """La regla de orden no debe estorbar cuando no hay datos que reunir."""
    assert supervisor.route_by_rules(
        "Redacta un email a equipo@example.com con el resumen"
    ).agent == "comunicaciones"


def test_documentos_tambien_van_antes_que_el_email():
    assert supervisor.route_by_rules(
        "Resume el informe.md y mándalo por email al equipo"
    ).agent == "documentos"


async def test_el_llm_no_puede_inventarse_un_dominio_ajeno(monkeypatch):
    """El LLM propone, las reglas vetan.

    Un modelo pequeño enrutó "¿qué tiempo hará mañana?" a comunicaciones y
    el turno acabó pidiendo aprobación para un email que nadie pidió.
    """
    async def elige_email(*args, **kwargs):
        return '{"agent": "comunicaciones", "reason": "voy a mandar un email"}'

    monkeypatch.setattr(supervisor, "acomplete", elige_email)
    decision = await supervisor.route(
        "¿Qué tiempo hará mañana en Valencia?", Settings(), use_llm=True
    )
    assert decision.agent == "datos", "el router inventó un dominio ajeno a la petición"


async def test_el_llm_manda_cuando_el_dominio_si_encaja(monkeypatch):
    """El veto solo actúa si el dominio NO aparece en la petición."""
    async def elige_email(*args, **kwargs):
        return '{"agent": "comunicaciones", "reason": "hay que redactar el correo"}'

    monkeypatch.setattr(supervisor, "acomplete", elige_email)
    decision = await supervisor.route(
        "Redacta un email a equipo@example.com", Settings(), use_llm=True
    )
    assert decision.agent == "comunicaciones"
