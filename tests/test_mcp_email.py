"""Servidor email: el SMTP NUNCA se toca sin token HMAC válido (test crítico)."""

import smtplib

import pytest

from agentmesh.api.tokens import issue_approval_token

from .conftest import load_mcp_server

SECRET = "secreto-compartido-test"


@pytest.fixture
def server(tmp_path, monkeypatch):
    module = load_mcp_server(
        "email", monkeypatch,
        {
            "AM_EMAIL_DB": str(tmp_path / "drafts.sqlite3"),
            "AM_APPROVAL_SECRET": SECRET,
            "AM_SMTP_HOST": "smtp.invalido.test",
            "AM_DEMO_MODE": "0",
        },
    )
    return module


@pytest.fixture
def smtp_guard(monkeypatch):
    """Hace explotar cualquier intento de tocar SMTP."""
    def boom(*args, **kwargs):
        raise AssertionError("¡send_email tocó SMTP sin aprobación válida!")

    monkeypatch.setattr(smtplib, "SMTP", boom)


def test_draft_persistido_y_listado(server):
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    assert draft["status"] == "draft"
    drafts = server.list_drafts()
    assert drafts["total"] == 1
    assert drafts["drafts"][0]["draft_id"] == draft["draft_id"]


def test_send_sin_token_rechazado_sin_tocar_smtp(server, smtp_guard):
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    for bad_token in ("", "v1.0.deadbeef", "cualquiercosa", "v1.9999999999.aa"):
        result = server.send_email(draft["draft_id"], approval_token=bad_token)
        assert "RECHAZADO" in result["error"], f"token '{bad_token}' no fue rechazado"


def test_send_token_caducado_rechazado(server, smtp_guard):
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    old_token = issue_approval_token(draft["draft_id"], SECRET, now=1000)
    result = server.send_email(draft["draft_id"], approval_token=old_token)
    assert "RECHAZADO" in result["error"]


def test_send_con_token_valido_envia(server, monkeypatch):
    sent_messages = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            self.host = host

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_message(self, message):
            sent_messages.append(message)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    draft = server.draft_email("equipo@example.com", "Asunto", "Cuerpo")
    token = issue_approval_token(draft["draft_id"], SECRET)
    result = server.send_email(draft["draft_id"], approval_token=token,
                               subject="Asunto editado")
    assert result["status"] == "sent"
    assert len(sent_messages) == 1
    assert sent_messages[0]["Subject"] == "Asunto editado"
    assert server.list_drafts(status="sent")["total"] == 1


def test_demo_mode_simula_sin_smtp(server, smtp_guard, monkeypatch):
    monkeypatch.setenv("AM_DEMO_MODE", "1")
    draft = server.draft_email("equipo@example.com", "A", "B")
    token = issue_approval_token(draft["draft_id"], SECRET)
    result = server.send_email(draft["draft_id"], approval_token=token)
    assert result["status"] == "simulado"
