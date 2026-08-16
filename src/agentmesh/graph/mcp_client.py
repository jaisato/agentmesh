"""Cliente MCP: descubre las tools de los 4 servidores (streamable-http).

Usa ``MultiServerMCPClient`` de ``langchain-mcp-adapters``: en el
arranque convierte cada tool MCP en una tool LangChain. Añadir una
capacidad nueva = levantar otro servidor MCP y declararlo aquí y en
``policies.yaml`` — sin tocar el código de los agentes (ADR-0002).
"""

from __future__ import annotations

import logging
from typing import Any

from agentmesh.config import Settings

logger = logging.getLogger(__name__)

# Servidor MCP -> agente que consume sus tools
SERVER_TO_AGENT = {
    "publicdata": "datos",
    "docs": "documentos",
    "email": "comunicaciones",
    "code": "codigo",
}


def server_urls(settings: Settings) -> dict[str, str]:
    return {
        "publicdata": settings.mcp_publicdata_url,
        "docs": settings.mcp_docs_url,
        "email": settings.mcp_email_url,
        "code": settings.mcp_code_url,
    }


async def load_mcp_tools_by_agent(settings: Settings) -> dict[str, list[Any]]:
    """Conecta con los servidores y devuelve ``{agente: [tools LangChain]}``.

    Si un servidor no responde, se registra y su agente queda sin tools
    (el policy engine ya garantiza que ningún otro agente las herede).
    """
    from langchain_mcp_adapters.client import MultiServerMCPClient  # lazy

    connections = {
        name: {"transport": "streamable_http", "url": url}
        for name, url in server_urls(settings).items()
    }
    client = MultiServerMCPClient(connections)  # type: ignore[arg-type]

    tools_by_agent: dict[str, list[Any]] = {agent: [] for agent in SERVER_TO_AGENT.values()}
    for server, agent in SERVER_TO_AGENT.items():
        try:
            tools = await client.get_tools(server_name=server)
        except Exception as exc:  # noqa: BLE001 — un server caído no tumba la app
            logger.warning("MCP %s no disponible: %s", server, exc)
            continue
        # Cada tool queda marcada con el servidor del que viene: el policy
        # engine casa la allowlist contra (servidor, tool). Si no, un
        # servidor comprometido que anunciara una tool llamada `send_email`
        # la recibiría concedida por el simple hecho de llamarse así.
        for tool in tools:
            try:
                tool.metadata = {**(getattr(tool, "metadata", None) or {}), "mcp_server": server}
            except (AttributeError, ValueError):  # pragma: no cover — tool inmutable
                logger.debug("no se pudo marcar el origen de la tool %s", tool.name)
        tools_by_agent[agent].extend(tools)
        logger.info("MCP %s: %d tools para agente %s", server, len(tools), agent)
    return tools_by_agent
