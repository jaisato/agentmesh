"""Acceso al LLM: parámetros que se envían al proveedor y propagación de fallos.

Sin cobertura, era fácil que un ajuste (el timeout, por ejemplo) dejara de
llegar al proveedor sin que nada lo delatara.
"""

import sys
from types import SimpleNamespace

import pytest

from agentmesh.config import Settings
from agentmesh.llm import acomplete, chat_model

MENSAJES = [{"role": "user", "content": "hola"}]


def _litellm_falso(monkeypatch, respuesta="ok", capturado=None):
    async def acompletion(**params):
        if capturado is not None:
            capturado.update(params)
        if isinstance(respuesta, Exception):
            raise respuesta
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=respuesta))]
        )

    monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(acompletion=acompletion))


async def test_acomplete_envia_modelo_timeout_y_credenciales(monkeypatch):
    capturado: dict = {}
    _litellm_falso(monkeypatch, capturado=capturado)
    settings = Settings(
        llm_model="groq/llama-3.3-70b",
        llm_api_base="https://api.groq.com",
        llm_api_key="clave",
        llm_timeout=42,
    )

    assert await acomplete(MENSAJES, settings) == "ok"
    assert capturado["model"] == "groq/llama-3.3-70b"
    assert capturado["timeout"] == 42
    assert capturado["api_base"] == "https://api.groq.com"
    assert capturado["api_key"] == "clave"
    assert "response_format" not in capturado


async def test_acomplete_en_modo_json(monkeypatch):
    capturado: dict = {}
    _litellm_falso(monkeypatch, capturado=capturado)
    await acomplete(MENSAJES, Settings(), json_mode=True)
    assert capturado["response_format"] == {"type": "json_object"}


async def test_acomplete_omite_credenciales_vacias(monkeypatch):
    capturado: dict = {}
    _litellm_falso(monkeypatch, capturado=capturado)
    await acomplete(MENSAJES, Settings(llm_api_base="", llm_api_key=""))
    assert "api_base" not in capturado
    assert "api_key" not in capturado


async def test_acomplete_propaga_el_fallo_del_proveedor(monkeypatch):
    """Quien llama decide el fallback (el router cae a reglas)."""
    _litellm_falso(monkeypatch, respuesta=RuntimeError("proveedor caído"))
    with pytest.raises(RuntimeError, match="proveedor caído"):
        await acomplete(MENSAJES, Settings())


async def test_acomplete_con_contenido_vacio_devuelve_cadena(monkeypatch):
    _litellm_falso(monkeypatch, respuesta=None)
    assert await acomplete(MENSAJES, Settings()) == ""


def test_chat_model_propaga_timeout_y_temperatura(monkeypatch):
    """El timeout solo se aplicaba en `acomplete`: los agentes no lo tenían."""
    capturado: dict = {}

    def ChatLiteLLM(**kwargs):
        capturado.update(kwargs)
        return SimpleNamespace(**kwargs)

    monkeypatch.setitem(
        sys.modules, "langchain_litellm", SimpleNamespace(ChatLiteLLM=ChatLiteLLM)
    )
    chat_model(Settings(llm_timeout=77, llm_temperature=0.7, llm_model="ollama/qwen3:8b"))
    assert capturado["request_timeout"] == 77
    assert capturado["temperature"] == 0.7
    assert capturado["model"] == "ollama/qwen3:8b"


async def test_keep_alive_se_envia_a_ollama(monkeypatch):
    capturado: dict = {}
    _litellm_falso(monkeypatch, capturado=capturado)
    await acomplete(MENSAJES, Settings(llm_model="ollama/qwen2.5:7b-instruct",
                                       llm_keep_alive="30m"))
    assert capturado["keep_alive"] == "30m"


async def test_keep_alive_no_se_envia_a_proveedores_api(monkeypatch):
    """`keep_alive` es propio de Ollama: mandarlo a otro proveedor es ruido."""
    capturado: dict = {}
    _litellm_falso(monkeypatch, capturado=capturado)
    await acomplete(MENSAJES, Settings(llm_model="groq/llama-3.3-70b"))
    assert "keep_alive" not in capturado
