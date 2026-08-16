"""Tokens de aprobación HMAC: emisión, verificación y espejo del servidor email."""

from agentmesh.api.tokens import issue_approval_token, verify_approval_token

from .conftest import load_mcp_server

SECRET = "secreto-de-pruebas"


def test_roundtrip_valido():
    token = issue_approval_token("draft-1", SECRET)
    assert verify_approval_token(token, "draft-1", SECRET)


def test_token_de_otro_borrador_invalido():
    token = issue_approval_token("draft-1", SECRET)
    assert not verify_approval_token(token, "draft-2", SECRET)


def test_token_manipulado_invalido():
    token = issue_approval_token("draft-1", SECRET)
    prefix, ts, sig = token.split(".")
    tampered = f"{prefix}.{ts}.{'0' * len(sig)}"
    assert not verify_approval_token(tampered, "draft-1", SECRET)


def test_token_caducado_invalido():
    token = issue_approval_token("draft-1", SECRET, now=1000)
    assert not verify_approval_token(token, "draft-1", SECRET, ttl=900, now=2000)
    assert verify_approval_token(token, "draft-1", SECRET, ttl=900, now=1500)


def test_formatos_rotos_invalidos():
    for bad in ("", "x", "v1.abc.def", "v2.1.aa", None):
        assert not verify_approval_token(bad, "draft-1", SECRET)


def test_el_token_ata_el_mensaje_no_solo_el_borrador():
    """El token debe autorizar QUÉ se envía, no solo a qué borrador.

    Firmando únicamente ``draft_id``, ``send_email`` acepta overrides de
    ``to``/``subject``/``body`` DESPUÉS de verificar y sin validar
    destinatario: un token legítimo autoriza durante 900 s el envío de
    cualquier contenido a cualquier dirección.
    """
    aprobado = {"to": "equipo@example.com", "subject": "Franja", "body": "A las 04:00"}
    token = issue_approval_token("draft-1", SECRET, message=aprobado)

    assert verify_approval_token(token, "draft-1", SECRET, message=aprobado)

    for campo, valor in (("to", "atacante@evil.tld"), ("subject", "Otro"), ("body", "Otro cuerpo")):
        alterado = {**aprobado, campo: valor}
        assert not verify_approval_token(token, "draft-1", SECRET, message=alterado), (
            f"el token siguió siendo válido tras cambiar {campo!r}"
        )


def test_espejo_servidor_email_rechaza_mensaje_alterado(tmp_path, monkeypatch):
    """El servidor mcp-email replica la verificación ligada al mensaje."""
    server = load_mcp_server(
        "email", monkeypatch,
        {"AM_EMAIL_DB": str(tmp_path / "d.sqlite3"), "AM_APPROVAL_SECRET": SECRET},
    )
    aprobado = {"to": "equipo@example.com", "subject": "S", "body": "B"}
    token = issue_approval_token("draft-9", SECRET, message=aprobado)

    valid, reason = server._verify_token(token, "draft-9", aprobado)
    assert valid, reason

    valid, _ = server._verify_token(token, "draft-9", {**aprobado, "to": "atacante@evil.tld"})
    assert not valid, "el token autorizó un destinatario que el humano nunca aprobó"


def test_espejo_servidor_email_acepta_token_de_la_app(tmp_path, monkeypatch):
    """CRÍTICO: el token emitido por la app valida en el servidor mcp-email."""
    server = load_mcp_server(
        "email", monkeypatch,
        {"AM_EMAIL_DB": str(tmp_path / "d.sqlite3"), "AM_APPROVAL_SECRET": SECRET},
    )
    token = issue_approval_token("draft-9", SECRET)
    valid, reason = server._verify_token(token, "draft-9")
    assert valid, reason
    valid, _ = server._verify_token(token, "draft-otro")
    assert not valid
