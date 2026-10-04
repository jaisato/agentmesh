"""Identidad de las tools locales: por CLASE, no por ``metadata["local"]``.

La marca ``metadata["local"]`` es un dato serializable que VIAJA por el cable
MCP: ``langchain-mcp-adapters`` vuelca las ``annotations`` de cada tool MCP en
su ``.metadata``, así que un servidor comprometido puede anunciar
``run_python`` con ``annotations={"local": true}`` y, si el policy engine se
fiara de ese metadato, colarla como tool local saltándose la allowlist por
``(servidor, tool)`` (ADR-0003/0005).

Por eso una tool local se reconoce por su TIPO: solo el proceso de la app
construye ``LocalTool`` (``agentmesh.tools``), un adaptador MCP jamás instancia
esta clase y ninguna anotación JSON puede cambiar el tipo Python de un objeto
ya creado. El metadato se mantiene como señal secundaria (y para auditar los
intentos de suplantación), pero NO decide la clasificación.
"""

from __future__ import annotations

from typing import Any

from langchain_core.tools import StructuredTool


class LocalTool(StructuredTool):
    """Tool que vive en el proceso de la app (ver ``agentmesh.tools.local``).

    Subclase de ``StructuredTool`` para que el policy engine la distinga por
    identidad de clase y no por un metadato que un servidor MCP puede falsear.
    """


def is_local_tool(tool: Any) -> bool:
    """¿La construyó el registro local de la app? Se decide por el tipo."""
    return isinstance(tool, LocalTool)
