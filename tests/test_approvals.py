"""Ediciones de aprobación: lo que se firma es lo que se ejecuta (ida y vuelta).

Regresión: la API firmaba un ``{"to": null}`` como «sin override» y el
policy engine, que descarta los ``None``, ejecutaba con el destinatario
mostrado. El digest no cuadraba y mcp-email rechazaba el envío.
"""

import pytest

from agentmesh.api.tokens import issue_approval_token, message_digest, verify_approval_token
from agentmesh.approvals import apply_edits, approved_message, normalize_edits

from .conftest import load_mcp_server

SECRET = "secreto-compartido-test"
MOSTRADO = {"draft_id": "d-1", "to": "equipo@example.com", "subject": "S", "body": "B"}


def test_normalize_descarta_null_y_claves_no_firmadas():
    assert normalize_edits(None) == {}
    assert normalize_edits({}) == {}
    assert normalize_edits({"to": None, "subject": "Nuevo", "body": None}) == {"subject": "Nuevo"}
    # Una cadena vacía es un override explícito.
    assert normalize_edits({"subject": ""}) == {"subject": ""}
    # `draft_id` u otros argumentos no los protege el token: no son editables.
    assert normalize_edits({"draft_id": "otro", "approval_token": "x", "to": "a@example.com"}) == {
        "to": "a@example.com"
    }


def test_apply_y_approved_message_son_coherentes():
    edits = {"to": None, "subject": "Nuevo", "body": None, "draft_id": "otro"}
    ejecutado = apply_edits(MOSTRADO, edits)
    assert ejecutado == {"draft_id": "d-1", "to": "equipo@example.com", "subject": "Nuevo",
                         "body": "B"}
    firmado = approved_message(MOSTRADO, edits)
    assert firmado == {"to": "equipo@example.com", "subject": "Nuevo", "body": "B"}
    # Lo que firma la app es exactamente lo que mcp-email recalculará a
    # partir de los argumentos ejecutados.
    assert message_digest(firmado) == message_digest(
        {campo: ejecutado.get(campo) for campo in ("to", "subject", "body")}
    )


def test_campo_no_mostrado_se_firma_como_null():
    """Sin enriquecimiento (solo draft_id) el servidor usa el borrador: null."""
    firmado = approved_message({"draft_id": "d-1"}, None)
    assert firmado == {"to": None, "subject": None, "body": None}
    assert apply_edits({"draft_id": "d-1"}, {"to": None}) == {"draft_id": "d-1"}


@pytest.mark.parametrize(
    "edits",
    [
        None,
        {},
        {"to": None, "subject": None, "body": None},
        {"to": None, "subject": "Nuevo", "body": None},
        {"subject": ""},
        {"to": "equipo@example.com", "subject": "S", "body": "B"},
        {"body": "Cuerpo editado", "draft_id": "otro"},
    ],
)
def test_ida_y_vuelta_con_mcp_email(tmp_path, monkeypatch, edits):
    """La app firma, el policy engine ejecuta y mcp-email verifica: OK siempre."""
    server = load_mcp_server(
        "email", monkeypatch,
        {"AM_EMAIL_DB": str(tmp_path / "drafts.sqlite3"), "AM_APPROVAL_SECRET": SECRET,
         "AM_DEMO_MODE": "1"},
    )
    draft = server.draft_email(MOSTRADO["to"], MOSTRADO["subject"], MOSTRADO["body"])
    mostrado = {**MOSTRADO, "draft_id": draft["draft_id"]}

    # Lado app (POST /approve): firma el mensaje aprobado.
    token = issue_approval_token(
        draft["draft_id"], SECRET, message=approved_message(mostrado, edits)
    )
    # Lado policy engine: ejecuta send_email con lo mostrado + ediciones.
    ejecutado = apply_edits(mostrado, edits)
    result = server.send_email(
        ejecutado["draft_id"], approval_token=token,
        to=ejecutado.get("to"), subject=ejecutado.get("subject"), body=ejecutado.get("body"),
    )
    assert result.get("status") == "simulado", result


def test_la_normalizacion_antigua_no_cuadraba(tmp_path, monkeypatch):
    """Documenta el fallo: firmar `to=None` y ejecutar con el `to` mostrado."""
    edits = {"to": None, "subject": "Nuevo", "body": None}
    firmado_antes = {campo: edits.get(campo, MOSTRADO.get(campo)) for campo in
                     ("to", "subject", "body")}
    assert firmado_antes["to"] is None  # así lo firmaba la API
    token = issue_approval_token("d-1", SECRET, message=firmado_antes)
    ejecutado = apply_edits(MOSTRADO, edits)  # así lo ejecutaba el engine
    assert not verify_approval_token(
        token, "d-1", SECRET,
        message={campo: ejecutado[campo] for campo in ("to", "subject", "body")},
    )
    # Con la normalización compartida sí cuadra.
    token = issue_approval_token("d-1", SECRET, message=approved_message(MOSTRADO, edits))
    assert verify_approval_token(
        token, "d-1", SECRET,
        message={campo: ejecutado[campo] for campo in ("to", "subject", "body")},
    )


def test_el_motivo_del_rechazo_explica_que_no_cuadra_el_mensaje(tmp_path, monkeypatch):
    server = load_mcp_server(
        "email", monkeypatch,
        {"AM_EMAIL_DB": str(tmp_path / "drafts.sqlite3"), "AM_APPROVAL_SECRET": SECRET,
         "AM_DEMO_MODE": "1"},
    )
    draft = server.draft_email("equipo@example.com", "S", "B")
    token = issue_approval_token(draft["draft_id"], SECRET, message={"subject": "S"})
    result = server.send_email(draft["draft_id"], approval_token=token, subject="Otro")
    assert "destinatario/asunto/cuerpo" in result["error"]
