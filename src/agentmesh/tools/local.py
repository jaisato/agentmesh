"""Registro de tools locales: qué hay y a qué agente se le da.

Espejo de ``graph/mcp_client.load_mcp_tools_by_agent`` para las tools que
viven en el proceso: el reparto por agente no se decide aquí sino en
``policies.yaml`` (``local_tools``), y cada tool tiene además su propio
interruptor en ``Settings`` (la fábrica devuelve ``None`` si está apagado).
Añadir una tool local = una fábrica en ``LOCAL_TOOL_FACTORIES`` y su
entrada en la política.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from agentmesh.config import Settings
from agentmesh.guardrails.policy_engine import PolicyEngine
from agentmesh.tools.run_python import TOOL_NAME as RUN_PYTHON
from agentmesh.tools.run_python import make_run_python_tool

logger = logging.getLogger(__name__)

#: Fábrica de cada tool local. Devuelve la tool LangChain (con
#: ``metadata["local"] = True``) o ``None`` si su interruptor está apagado.
LOCAL_TOOL_FACTORIES: dict[str, Callable[[Settings], Any]] = {
    RUN_PYTHON: make_run_python_tool,
}


def load_local_tools_by_agent(settings: Settings, policy: PolicyEngine) -> dict[str, list[Any]]:
    """Construye las tools locales que ``policies.yaml`` concede a cada agente.

    Una tool concedida pero apagada no se registra (se avisa); una concedida
    que no existe en el registro es un error de la política y también se
    avisa en vez de fallar: el resto de la plataforma sigue siendo útil.
    """
    construidas: dict[str, Any] = {}
    tools_by_agent: dict[str, list[Any]] = {}
    for agent, agent_policy in policy.config.agents.items():
        for name in agent_policy.local_tools:
            factory = LOCAL_TOOL_FACTORIES.get(name)
            if factory is None:
                logger.warning(
                    "policies.yaml concede a '%s' la tool local '%s', que no existe "
                    "(disponibles: %s)", agent, name, sorted(LOCAL_TOOL_FACTORIES),
                )
                continue
            if name not in construidas:
                # Una instancia por proceso aunque la tengan varios agentes:
                # el runner sondea Docker una sola vez.
                construidas[name] = factory(settings)
            tool = construidas[name]
            if tool is None:
                logger.warning(
                    "La tool local '%s' está concedida a '%s' en policies.yaml pero su "
                    "interruptor está apagado: no se registra.", name, agent,
                )
                continue
            tools_by_agent.setdefault(agent, []).append(tool)
            logger.info("Tool local %s registrada para el agente %s", name, agent)
    return tools_by_agent
