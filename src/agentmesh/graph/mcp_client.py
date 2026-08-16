"""Cliente MCP: descubre las tools de los 4 servidores (streamable-http).

Usa ``MultiServerMCPClient`` de ``langchain-mcp-adapters``: en el
arranque convierte cada tool MCP en una tool LangChain. Añadir una
capacidad nueva = levantar otro servidor MCP y declararlo aquí y en
``policies.yaml`` — sin tocar el código de los agentes (ADR-0002).
"""

from __future__ import annotations

import asyncio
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


async def load_mcp_tools_by_agent(
    settings: Settings, *, retries: int = 5, backoff_s: float = 2.0
) -> dict[str, list[Any]]:
    """Conecta con los servidores y devuelve ``{agente: [tools LangChain]}``.

    Se reintenta con backoff: el ``depends_on`` del compose garantiza que
    los contenedores MCP han arrancado, no que estén sirviendo. Sin
    reintentos, perder la carrera dejaba a ese agente sin tools **para
    siempre**, con un único WARNING y un ``/health`` que seguía diciendo
    que todo estaba listo.

    Si aun así un servidor no responde, su agente queda sin tools (el
    policy engine ya garantiza que ningún otro las herede).
    """
    from langchain_mcp_adapters.client import MultiServerMCPClient  # lazy

    connections = {
        name: {"transport": "streamable_http", "url": url}
        for name, url in server_urls(settings).items()
    }
    client = MultiServerMCPClient(connections)  # type: ignore[arg-type]

    tools_by_agent: dict[str, list[Any]] = {agent: [] for agent in SERVER_TO_AGENT.values()}
    for server, agent in SERVER_TO_AGENT.items():
        tools = None
        for intento in range(1, retries + 1):
            try:
                tools = await client.get_tools(server_name=server)
                break
            except Exception as exc:  # noqa: BLE001 — un server caído no tumba la app
                if intento == retries:
                    logger.warning(
                        "MCP %s no disponible tras %d intentos: %s", server, retries, exc
                    )
                else:
                    logger.info(
                        "MCP %s aún no responde (intento %d/%d): %s",
                        server, intento, retries, exc,
                    )
                    await asyncio.sleep(backoff_s * intento)
        if tools is None:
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
