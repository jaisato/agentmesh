"""Configuración central de AgentMesh.

Todas las variables de entorno usan el prefijo ``AM_`` (pydantic-settings).
Las claves de terceros (p. ej. ``AEMET_API_KEY``) las leen los servidores MCP
directamente, porque son mini-proyectos autocontenidos.
"""

from __future__ import annotations

import logging
from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

#: Valor de relleno de `.env.example`. Es público (está en el repo), así que
#: quien lo deje puesto permite a cualquiera forjar tokens de aprobación.
PLACEHOLDER_SECRET = "cambia-este-secreto-en-produccion"

#: Endpoint por defecto de Ollama. Se reconoce para no enviárselo a un
#: proveedor que no es Ollama: dejar este `api_base` al cambiar de modelo
#: mandaba las peticiones de Gemini/Groq al puerto local de Ollama.
OLLAMA_DEFAULT_BASE = "http://host.docker.internal:11434"


class Settings(BaseSettings):
    """Ajustes de la aplicación (API, grafo y guardarraíles)."""

    model_config = SettingsConfigDict(env_prefix="AM_", env_file=".env", extra="ignore")

    # --- LLM (LiteLLM) ---
    # qwen2.5:7b-instruct es un tool-caller fiable para el bucle
    # multi-paso del grafo; qwen3:8b, con su modo "thinking", falla
    # a menudo al encadenar draft_email -> send_email.
    llm_model: str = "ollama/qwen2.5:7b-instruct"
    llm_api_base: str = OLLAMA_DEFAULT_BASE
    llm_api_key: str = ""
    llm_timeout: int = 120
    llm_temperature: float = 0.1
    #: Cuánto mantiene Ollama el modelo en VRAM tras una llamada. Por
    #: defecto son 5 min: pasado ese rato, la siguiente petición paga otra
    #: vez la carga completa del modelo (~6 s con un 7B Q4).
    llm_keep_alive: str = "30m"
    #: Router del supervisor. Con LLM es más flexible; con reglas es
    #: instantáneo y determinista (30/30 en el eval de selección) y ahorra
    #: una llamada al modelo por cada visita del supervisor.
    use_llm_router: bool = True
    #: Tope de la respuesta final. Sin él el sintetizador se va a listados
    #: kilométricos que multiplican el tiempo de generación.
    synth_max_tokens: int = 700
    #: Tope por respuesta de un agente. Su prosa NO es la respuesta final
    #: (la redacta el sintetizador), así que generar informes largos es
    #: tiempo tirado: era el 74 % de la latencia del turno.
    agent_max_tokens: int = 350

    # --- Aprobaciones HITL ---
    approval_secret: str = PLACEHOLDER_SECRET
    approval_ttl: int = 900
    #: Clave HMAC de la cadena de auditoría. Vacía = la de aprobación (lo que
    #: ya hacía compose). Va en Settings, y no en un ``os.getenv`` suelto, para
    #: que la lea también del ``.env`` fuera de compose (``uvicorn`` directo).
    audit_secret: str = ""

    @property
    def effective_audit_secret(self) -> str:
        """Clave con la que se firma la cadena de auditoría."""
        return self.audit_secret or self.approval_secret

    # --- Persistencia ---
    checkpoint_db: str = "data/checkpoints.sqlite3"
    audit_db: str = "data/audit.sqlite3"
    database_url: str = ""  # Postgres opcional (activa AsyncPostgresSaver)

    # --- Servidores MCP (streamable-http) ---
    mcp_publicdata_url: str = "http://localhost:8101/mcp"
    mcp_docs_url: str = "http://localhost:8102/mcp"
    mcp_email_url: str = "http://localhost:8103/mcp"
    mcp_code_url: str = "http://localhost:8104/mcp"

    # --- Políticas y filtros ---
    policies_path: str = "policies/policies.yaml"
    max_input_chars: int = 8000

    # --- Sandbox de ejecución de código (tool local ``run_python``) ---
    #: Apagado por defecto: ejecutar código escrito por el LLM cambia el
    #: modelo de amenazas (SECURITY.md) y quien lo active debe saberlo.
    #: Además de esta llave, la tool tiene que estar en ``local_tools`` del
    #: agente en ``policies.yaml``.
    sandbox_enabled: bool = False
    #: ``auto`` usa Docker si el CLI responde y, si no, FALLA CERRADO: la tool
    #: devuelve error (NO degrada a subprocess, que no aísla del host). El
    #: backend ``subprocess`` solo se usa pidiéndolo a mano
    #: (``AM_SANDBOX_BACKEND=subprocess``) y avisando; ``docker`` lo fuerza y
    #: tampoco degrada si el daemon no responde.
    sandbox_backend: str = "auto"
    #: Imagen del contenedor efímero (solo stdlib: no hay red para instalar).
    sandbox_image: str = "python:3.12-slim"
    sandbox_timeout_s: float = 30.0
    sandbox_memory_mb: int = 512
    sandbox_cpus: float = 1.0
    sandbox_pids: int = 64
    #: Tope de stdout/stderr que vuelve al LLM (cada uno).
    sandbox_max_output_chars: int = 8000
    #: Módulos importables, separados por comas. Vacío = la lista por
    #: defecto de stdlib (``DEFAULT_ALLOWED_IMPORTS``); ``*`` = cualquiera
    #: salvo los bloqueados (red, procesos, ficheros, FFI), que no se
    #: pueden habilitar.
    sandbox_allowed_imports: str = ""
    # Sin red y con el sistema de ficheros de solo lectura SIEMPRE: no son
    # variables, son la política (``SandboxPolicy.validate`` lo exige).

    # --- API / UI ---
    api_host: str = "0.0.0.0"
    api_port: int = 8030
    api_url: str = "http://localhost:8030"
    demo_mode: bool = False
    #: Bearer opcional de la API. Vacío = sin autenticación (demo local);
    #: definido = obligatorio en todos los endpoints salvo /health.
    api_token: str = ""

    @property
    def effective_api_base(self) -> str:
        """``api_base`` aplicable al modelo actual.

        El endpoint de Ollama no vale para Gemini, Groq ni OpenRouter: si se
        cambia el modelo y se olvida esta variable, las peticiones acababan
        en el puerto local de Ollama con un error incomprensible.
        """
        if not self.llm_model.startswith("ollama/") and self.llm_api_base in (
            OLLAMA_DEFAULT_BASE,
            "http://localhost:11434",
        ):
            return ""
        return self.llm_api_base

    @model_validator(mode="after")
    def _validar_secretos(self) -> Settings:
        """Impide arrancar en producción con el secreto de ejemplo.

        ``mcp-email`` ya rechaza un secreto VACÍO, pero no podía saber que
        el configurado era el literal público del repo.
        """
        if self.demo_mode:
            return self
        if self.approval_secret == PLACEHOLDER_SECRET:
            raise ValueError(
                "AM_APPROVAL_SECRET sigue siendo el valor de ejemplo del repositorio: "
                "cualquiera podría forjar aprobaciones de envío. Genera uno con "
                "`python -c \"import secrets; print(secrets.token_hex(32))\"` "
                "(o define AM_DEMO_MODE=1 para la demo pública sin envíos reales)."
            )
        if len(self.approval_secret) < 32:
            # Aviso, no error: un secreto corto pero propio sigue siendo
            # infinitamente mejor que el literal público, y romper aquí
            # dejaría fuera despliegues existentes por una cuestión de grado.
            logger.warning(
                "AM_APPROVAL_SECRET tiene solo %d caracteres; se recomiendan al menos 32 "
                "(python -c \"import secrets; print(secrets.token_hex(32))\").",
                len(self.approval_secret),
            )
        return self


@lru_cache
def get_settings() -> Settings:
    """Devuelve la configuración cacheada (una instancia por proceso)."""
    return Settings()
