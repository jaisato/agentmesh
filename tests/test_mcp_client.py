"""Cliente MCP: mapeo de servidores, reintentos y tolerancia a caídas.

Era el módulo con más riesgo operativo y cero cobertura: su comportamiento
cuando un servidor no responde decide si la plataforma arranca útil o
arranca vacía.
"""

from types import SimpleNamespace

from agentmesh.config import Settings
from agentmesh.graph.mcp_client import (
    SERVER_TO_AGENT,
    load_mcp_tools_by_agent,
    server_urls,
)


class _ClienteFalso:
    """Duck-type de ``MultiServerMCPClient``."""

    def __init__(self, por_servidor):
        self.por_servidor = por_servidor
        self.intentos: list[str] = []

    async def get_tools(self, server_name):
        self.intentos.append(server_name)
        valor = self.por_servidor[server_name]
        if isinstance(valor, Exception):
            raise valor
        if callable(valor):
            return valor(self.intentos.count(server_name))
        return valor


def _parchear(monkeypatch, cliente):
    import agentmesh.graph.mcp_client as modulo

    falso = SimpleNamespace(MultiServerMCPClient=lambda *a, **k: cliente)
    monkeypatch.setitem(
        __import__("sys").modules, "langchain_mcp_adapters.client", falso
    )
    return modulo


def _tool(nombre):
    return SimpleNamespace(name=nombre, metadata=None)


def test_mapeo_de_urls_por_servidor():
    settings = Settings(mcp_publicdata_url="http://pd:1/mcp", mcp_code_url="http://code:4/mcp")
    urls = server_urls(settings)
    assert urls["publicdata"] == "http://pd:1/mcp"
    assert urls["code"] == "http://code:4/mcp"
    assert set(urls) == set(SERVER_TO_AGENT)


async def test_cada_servidor_alimenta_a_su_agente(monkeypatch):
    cliente = _ClienteFalso({
        "publicdata": [_tool("geocode_city")],
        "docs": [_tool("extract_text")],
        "email": [_tool("draft_email")],
        "code": [_tool("clone_repo")],
    })
    _parchear(monkeypatch, cliente)

    tools = await load_mcp_tools_by_agent(Settings(), retries=1)
    assert [t.name for t in tools["datos"]] == ["geocode_city"]
    assert [t.name for t in tools["comunicaciones"]] == ["draft_email"]
    # Cada tool queda marcada con su origen para que la política pueda
    # casar la allowlist contra (servidor, tool).
    assert tools["datos"][0].metadata["mcp_server"] == "publicdata"


async def test_un_servidor_caido_no_tumba_a_los_demas(monkeypatch):
    cliente = _ClienteFalso({
        "publicdata": [_tool("geocode_city")],
        "docs": ConnectionError("mcp-docs no responde"),
        "email": [_tool("draft_email")],
        "code": [_tool("clone_repo")],
    })
    _parchear(monkeypatch, cliente)

    tools = await load_mcp_tools_by_agent(Settings(), retries=1)
    assert tools["documentos"] == []
    assert [t.name for t in tools["datos"]] == ["geocode_city"]


async def test_se_reintenta_hasta_que_el_servidor_esta_listo(monkeypatch):
    """`depends_on` garantiza que el contenedor arrancó, no que sirva.

    Sin reintentos, perder esa carrera dejaba al agente sin tools para
    siempre, con un único WARNING y un /health que decía que todo iba bien.
    """
    def tarda_en_arrancar(intento):
        if intento < 3:
            raise ConnectionError("aún no escucha")
        return [_tool("geocode_city")]

    cliente = _ClienteFalso({
        "publicdata": tarda_en_arrancar,
        "docs": [], "email": [], "code": [],
    })
    _parchear(monkeypatch, cliente)

    tools = await load_mcp_tools_by_agent(Settings(), retries=5, backoff_s=0)
    assert [t.name for t in tools["datos"]] == ["geocode_city"]
    assert cliente.intentos.count("publicdata") == 3
