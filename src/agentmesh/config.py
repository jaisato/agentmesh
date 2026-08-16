"""Configuración central de AgentMesh.

Todas las variables de entorno usan el prefijo ``AM_`` (pydantic-settings).
Las claves de terceros (p. ej. ``AEMET_API_KEY``) las leen los servidores MCP
directamente, porque son mini-proyectos autocontenidos.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Ajustes de la aplicación (API, grafo y guardarraíles)."""

    model_config = SettingsConfigDict(env_prefix="AM_", env_file=".env", extra="ignore")

    # --- LLM (LiteLLM) ---
    llm_model: str = "ollama/qwen3:8b"
    llm_api_base: str = "http://host.docker.internal:11434"
    llm_api_key: str = ""
    llm_timeout: int = 120

    # --- Aprobaciones HITL ---
    approval_secret: str = "cambia-este-secreto-en-produccion"
    approval_ttl: int = 900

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

    # --- API / UI ---
    api_host: str = "0.0.0.0"
    api_port: int = 8030
    api_url: str = "http://localhost:8030"
    demo_mode: bool = False


@lru_cache
def get_settings() -> Settings:
    """Devuelve la configuración cacheada (una instancia por proceso)."""
    return Settings()
