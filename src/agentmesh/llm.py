"""Acceso al LLM vía LiteLLM (imports pesados SIEMPRE lazy).

Dos usos:
- ``acomplete``: llamada directa (router y sintetizador), con JSON opcional.
- ``chat_model``: modelo de chat LangChain (``ChatLiteLLM``) para los
  agentes ReAct, que necesitan ``bind_tools``.
"""

from __future__ import annotations

import logging
from typing import Any

from agentmesh.config import Settings

logger = logging.getLogger(__name__)


async def acomplete(
    messages: list[dict[str, str]],
    settings: Settings,
    *,
    json_mode: bool = False,
    **kwargs: Any,
) -> str:
    """Completa una conversación con LiteLLM y devuelve el texto.

    Lanza la excepción original si el proveedor falla: quien llama decide
    el fallback (p. ej. el router determinista del supervisor).
    """
    import litellm  # lazy: ~1 s de import

    params: dict[str, Any] = {
        "model": settings.llm_model,
        "messages": messages,
        "timeout": settings.llm_timeout,
        **kwargs,
    }
    # Mantener el modelo en memoria entre llamadas: sin esto Ollama lo
    # descarga a los 5 min y la siguiente petición paga la carga entera.
    if settings.llm_model.startswith("ollama/") and settings.llm_keep_alive:
        params.setdefault("keep_alive", settings.llm_keep_alive)
    if settings.effective_api_base:
        params["api_base"] = settings.effective_api_base
    if settings.llm_api_key:
        params["api_key"] = settings.llm_api_key
    if json_mode:
        params["response_format"] = {"type": "json_object"}

    response = await litellm.acompletion(**params)
    content = response.choices[0].message.content or ""
    return content


def chat_model(settings: Settings) -> Any:
    """Devuelve un ``ChatLiteLLM`` configurado (import lazy).

    El timeout se propaga igual que en ``acomplete``: sin él, un proveedor
    colgado dejaba al agente esperando indefinidamente (``acomplete`` sí lo
    aplicaba, así que el router caía a reglas y el agente no).
    """
    from langchain_litellm import ChatLiteLLM  # lazy

    extra: dict[str, Any] = {}
    if settings.llm_model.startswith("ollama/") and settings.llm_keep_alive:
        # Por `model_kwargs`: ChatLiteLLM no declara `keep_alive` y pydantic
        # descarta en silencio los kwargs desconocidos, así que los agentes
        # (el grueso de las llamadas) nunca lo enviaban a Ollama.
        extra["model_kwargs"] = {"keep_alive": settings.llm_keep_alive}
    if settings.agent_max_tokens:
        extra["max_tokens"] = settings.agent_max_tokens
    return ChatLiteLLM(
        model=settings.llm_model,
        api_base=settings.effective_api_base or None,
        api_key=settings.llm_api_key or None,
        temperature=settings.llm_temperature,
        request_timeout=settings.llm_timeout,
        **extra,
    )
