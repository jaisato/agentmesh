"""Fixtures compartidas de la suite raíz (sin red, sin GPU, sin binarios)."""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

#: Secreto de pruebas. Se fija ANTES de que se importe cualquier módulo de
#: la app porque ``Settings`` rechaza arrancar con el literal de ejemplo del
#: repositorio, y ``agentmesh.api.app`` construye una instancia al importarse.
SECRETO_DE_PRUEBAS = "secreto-de-pruebas-suficientemente-largo-para-validar"
os.environ.setdefault("AM_APPROVAL_SECRET", SECRETO_DE_PRUEBAS)


@pytest.fixture(autouse=True)
def entorno_aislado(monkeypatch):
    """Aísla la suite del entorno real de la máquina.

    ``Settings`` declara ``env_file=".env"`` (config.py), así que cualquier
    ``Settings()` construido en un test absorbería el ``.env`` del
    desarrollador: la suite sería verde en CI y potencialmente roja en local
    (o al revés). Aquí se limpian todas las ``AM_*`` y se apunta el
    ``env_file`` a una ruta inexistente, de modo que los tests siempre ven
    los valores por defecto salvo que ellos mismos los fijen.
    """
    from agentmesh.config import Settings, get_settings

    for key in [k for k in os.environ if k.startswith(("AM_", "AEMET_"))]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AM_APPROVAL_SECRET", SECRETO_DE_PRUEBAS)
    monkeypatch.setitem(Settings.model_config, "env_file", None)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def load_mcp_server(name: str, monkeypatch=None, env: dict[str, str] | None = None):
    """Importa el server.py de un mcp-server como módulo aislado.

    Los tests importan las funciones directamente: NUNCA levantan el
    servidor ni abren sockets.
    """
    if monkeypatch is not None:
        for key, value in (env or {}).items():
            monkeypatch.setenv(key, value)
    path = ROOT / "mcp-servers" / name / "server.py"
    spec = importlib.util.spec_from_file_location(f"{name}_server_under_test", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def policies_path() -> Path:
    return ROOT / "policies" / "policies.yaml"


@pytest.fixture
def engine(policies_path):
    from agentmesh.guardrails.policy_engine import PolicyEngine

    return PolicyEngine.from_yaml(policies_path)


@pytest.fixture
def audit(tmp_path):
    from agentmesh.guardrails.audit import AuditLog

    log = AuditLog(tmp_path / "audit.sqlite3")
    yield log
    log.close()
