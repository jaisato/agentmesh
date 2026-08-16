"""Smoke tests del servidor email: el envío sin token válido se rechaza."""

import importlib.util
import sys
from pathlib import Path


def _load_server(tmp_path, monkeypatch):
    monkeypatch.setenv("AM_EMAIL_DB", str(tmp_path / "drafts.sqlite3"))
    monkeypatch.setenv("AM_APPROVAL_SECRET", "secreto-de-test")
    path = Path(__file__).parent.parent / "server.py"
    spec = importlib.util.spec_from_file_location("email_server_smoke", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_draft_y_listado(tmp_path, monkeypatch):
    server = _load_server(tmp_path, monkeypatch)
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    assert draft["status"] == "draft"
    assert server.list_drafts()["total"] == 1


def test_send_sin_token_rechazado(tmp_path, monkeypatch):
    server = _load_server(tmp_path, monkeypatch)
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    result = server.send_email(draft["draft_id"], approval_token="v1.0.malo")
    assert "RECHAZADO" in result["error"]
