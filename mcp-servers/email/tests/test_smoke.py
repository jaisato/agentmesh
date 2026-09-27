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


def _token(server, draft_id):
    """Token válido con el secreto de test (espejo mínimo de tokens.py)."""
    import hashlib
    import hmac
    import time

    ts = int(time.time())
    firma = hmac.new(
        b"secreto-de-test",
        f"{draft_id}.{ts}.{server._message_digest(None)}".encode(),
        hashlib.sha256,
    ).hexdigest()
    return f"v2.{ts}.{firma}"


def test_smtp_con_starttls_y_login_desde_el_entorno(tmp_path, monkeypatch):
    import smtplib

    monkeypatch.setenv("AM_SMTP_TLS", "starttls")
    monkeypatch.setenv("AM_SMTP_USER", "bot@example.com")
    monkeypatch.setenv("AM_SMTP_PASSWORD", "clave")
    server = _load_server(tmp_path, monkeypatch)
    llamadas = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            llamadas.append("connect")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            llamadas.append("starttls")

        def login(self, user, password):
            llamadas.append(f"login:{user}")

        def send_message(self, message):
            llamadas.append("send")

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    result = server.send_email(draft["draft_id"], approval_token=_token(server, draft["draft_id"]))
    assert result["status"] == "sent", result
    assert llamadas == ["connect", "starttls", "login:bot@example.com", "send"]


def test_smtp_por_defecto_sin_tls_ni_login(tmp_path, monkeypatch):
    import smtplib

    server = _load_server(tmp_path, monkeypatch)
    llamadas = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            llamadas.append("connect")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, message):
            llamadas.append("send")

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    result = server.send_email(draft["draft_id"], approval_token=_token(server, draft["draft_id"]))
    assert result["status"] == "sent", result
    assert llamadas == ["connect", "send"]
