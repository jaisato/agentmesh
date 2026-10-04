"""Los contratos duplicados no pueden divergir en silencio.

El catálogo de tools vive en tres sitios a la vez: ``policies.yaml`` (la
autoridad), el ``TOOL_CATALOG`` del eval y los ``@mcp.tool()`` reales de
cada servidor. La duplicación es deliberada —cada servidor MCP es un
mini-proyecto autocontenido— pero sin una prueba que las cruce, añadir una
tool y olvidar la política la deja denegada sin que nadie se entere.
"""

import sys

import pytest
import yaml

from agentmesh.graph.mcp_client import SERVER_TO_AGENT

from .conftest import ROOT, load_mcp_server


@pytest.fixture(scope="module")
def politica() -> dict:
    return yaml.safe_load((ROOT / "policies" / "policies.yaml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("servidor,agente", sorted(SERVER_TO_AGENT.items()))
def test_las_tools_del_servidor_estan_en_la_politica(servidor, agente, politica, monkeypatch):
    modulo = load_mcp_server(servidor, monkeypatch, {"AM_APPROVAL_SECRET": "x" * 40})
    reales = {t.name for t in _tools_del_modulo(modulo)}
    permitidas = set(politica["agents"][agente]["tools"])

    sin_politica = reales - permitidas
    assert not sin_politica, (
        f"el servidor '{servidor}' expone tools que '{agente}' no puede usar "
        f"(quedan denegadas en silencio): {sorted(sin_politica)}"
    )
    fantasma = permitidas - reales
    assert not fantasma, (
        f"policies.yaml concede a '{agente}' tools que '{servidor}' ya no expone: "
        f"{sorted(fantasma)}"
    )


def _tools_del_modulo(modulo):
    """Tools registradas en el ``FastMCP`` del servidor."""
    gestor = modulo.mcp._tool_manager
    listar = getattr(gestor, "list_tools", None)
    return listar() if callable(listar) else list(gestor._tools.values())


def test_la_politica_declara_el_servidor_de_cada_agente(politica):
    """Sin esto la allowlist casa solo por nombre (tool shadowing)."""
    for servidor, agente in SERVER_TO_AGENT.items():
        declarado = politica["agents"][agente].get("server")
        assert declarado == servidor, (
            f"'{agente}' debería atarse al servidor '{servidor}', no a {declarado!r}"
        )


def test_el_catalogo_del_eval_coincide_con_la_politica(politica):
    sys.path.insert(0, str(ROOT / "evals"))
    try:
        from run_tool_eval import TOOL_CATALOG
    finally:
        sys.path.pop(0)

    for agente, catalogo in TOOL_CATALOG.items():
        assert set(catalogo) == set(politica["agents"][agente]["tools"]), (
            f"el catálogo del eval y policies.yaml han divergido para '{agente}'"
        )


def test_toda_tool_con_politica_propia_existe(politica):
    """Una regla sobre una tool inexistente es una falsa sensación de control."""
    concedidas = {
        t for a in politica["agents"].values() for t in a["tools"] + a.get("local_tools", [])
    }
    huerfanas = set(politica.get("tools", {})) - concedidas
    assert not huerfanas, f"reglas para tools que nadie puede invocar: {sorted(huerfanas)}"


def test_las_tools_locales_concedidas_existen_en_el_registro(politica):
    """``local_tools`` se casa con ``agentmesh.tools``, no con ningún servidor MCP.

    Conceder una tool local que no existe la dejaría denegada en silencio,
    igual que una MCP sin política; y una tool local que se anunciase también
    como MCP abriría la puerta a la suplantación que separa ambas listas.
    """
    from agentmesh.tools.local import LOCAL_TOOL_FACTORIES

    locales = {t for a in politica["agents"].values() for t in a.get("local_tools", [])}
    assert locales, "la política debería conceder al menos una tool local (run_python)"
    assert locales <= set(LOCAL_TOOL_FACTORIES), (
        f"local_tools concede tools que no existen: {sorted(locales - set(LOCAL_TOOL_FACTORIES))}"
    )
    mcp = {t for a in politica["agents"].values() for t in a["tools"]}
    assert not locales & mcp, f"una tool no puede ser local y MCP a la vez: {sorted(locales & mcp)}"
