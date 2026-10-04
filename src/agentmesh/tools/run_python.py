"""Tool local ``run_python``: ejecuta un fragmento de Python en el sandbox.

Es una tool LangChain como las que llegan por MCP, así que el policy
engine la envuelve igual (allowlist, presupuesto, auditoría, timeout y,
si se configura ``requires_approval``, aprobación humana del fragmento).
Lo que la distingue es dónde corre el código: en ``SandboxRunner``
(``agentmesh.tools.sandbox``), nunca en el proceso de la app.

La tool no lanza: cualquier fallo —del código, de la validación previa o
del propio sandbox— vuelve como JSON con ``error`` para que el agente lo
lea como una observación más y pueda corregir el fragmento o desistir.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from pydantic import BaseModel, Field

from agentmesh.config import Settings
from agentmesh.tools.sandbox import SandboxPolicy, SandboxRunner

logger = logging.getLogger(__name__)

TOOL_NAME = "run_python"


class RunPythonInput(BaseModel):
    """Argumentos de ``run_python``."""

    code: str = Field(
        description=(
            "Código Python 3 completo y autocontenido. Escribe los resultados con "
            "print(): solo lo impreso vuelve como respuesta."
        ),
    )


def describe_tool(policy: SandboxPolicy) -> str:
    """Descripción para el LLM: qué puede hacer y, sobre todo, qué no."""
    if policy.allowed_imports is None:
        modulos = "la biblioteca estándar (salvo red, procesos, ficheros y FFI)"
    else:
        modulos = ", ".join(sorted(policy.allowed_imports))
    return (
        "Ejecuta un fragmento de Python 3 en un sandbox aislado y devuelve JSON con "
        "stdout, stderr, exit_code y ok. Úsala para cálculos, transformaciones de datos "
        "o comprobar un algoritmo. Limitaciones: SIN red, SIN acceso a ficheros ni al "
        "sistema, sin paquetes de terceros (ni pandas ni requests); solo estos módulos: "
        f"{modulos}. Límite de {policy.timeout_s:g} s y {policy.memory_mb} MB. Imprime "
        "los resultados con print(). Si el resultado trae 'error', lee el motivo y "
        "corrige el código en vez de repetir la misma llamada."
    )


def make_run_python_tool(settings: Settings, *, runner: SandboxRunner | None = None) -> Any:
    """Construye la tool o devuelve ``None`` si ``AM_SANDBOX_ENABLED`` está apagado.

    Una política ``AM_SANDBOX_*`` inválida lanza ``SandboxConfigError`` y la
    app no arranca: mejor que arrancar con un sandbox distinto del que se
    cree tener.
    """
    if not settings.sandbox_enabled:
        return None
    from agentmesh.tools.base import LocalTool  # lazy

    runner = runner or SandboxRunner(SandboxPolicy.from_settings(settings))
    # Se resuelve el backend al arrancar, no en la primera llamada: así el
    # log de arranque dice con qué aislamiento se va a ejecutar código.
    runner.resolve_backend()

    async def run_python(code: str) -> str:
        result = await runner.arun(code)
        if result.error:
            logger.info("run_python sin éxito: %s", result.error)
        return json.dumps(result.to_dict(), ensure_ascii=False)

    # ``LocalTool`` (no ``StructuredTool``) es lo que el policy engine reconoce
    # como tool local, POR SU TIPO: un servidor MCP no puede instanciar esta
    # clase ni, por tanto, suplantar a ``run_python`` (ver ``tools/base.py``).
    tool = LocalTool.from_function(
        coroutine=run_python,
        name=TOOL_NAME,
        description=describe_tool(runner.policy),
        args_schema=RunPythonInput,
    )
    # El metadato se mantiene como señal secundaria (y para auditar intentos de
    # suplantación), pero NO es lo que decide la clasificación.
    tool.metadata = {"local": True}
    return tool
