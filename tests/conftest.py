"""Fixtures compartidas de la suite raíz (sin red, sin GPU, sin binarios)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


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
