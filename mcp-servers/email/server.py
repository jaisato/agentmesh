"""Servidor MCP «email»: borradores persistidos y envío con aprobación.

Mini-proyecto autocontenido (FastMCP, streamable-http, puerto 8103).
Tools:

- ``draft_email``: crea un borrador con ``draft_id`` persistido en sqlite.
- ``send_email``: envía por SMTP (MailHog en dev) SOLO si el
  ``approval_token`` HMAC es válido. Los tokens los emite la app tras la
  aprobación humana; aquí se verifica firma+vigencia con el secreto
  compartido ``AM_APPROVAL_SECRET``. Es la defensa en el recurso: sin
  token válido el SMTP no se toca, aunque el agente esté comprometido.
- ``list_drafts``: lista los borradores y su estado.

La verificación de token replica ``agentmesh/api/tokens.py`` (formato
``v1.<ts>.<hmac_hex>`` sobre ``draft_id.ts``). Si cambias el formato,
cambia ambos lados.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import time
import uuid
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

mcp = FastMCP(
    "email",
    instructions="Borradores de email y envío SMTP con aprobación humana obligatoria.",
    host=os.getenv("MCP_HOST", "0.0.0.0"),
    port=int(os.getenv("MCP_PORT", "8103")),
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS drafts (
    draft_id TEXT PRIMARY KEY,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',
    created_at TEXT NOT NULL,
    sent_at TEXT
);
"""


def _db() -> sqlite3.Connection:
    path = Path(os.getenv("AM_EMAIL_DB", "data/drafts.sqlite3"))
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


# ----------------------------------------------------------------------
# Verificación del token de aprobación (espejo de agentmesh/api/tokens.py)
# ----------------------------------------------------------------------
def _verify_token(token: str, draft_id: str) -> tuple[bool, str]:
    secret = os.getenv("AM_APPROVAL_SECRET", "")
    ttl = int(os.getenv("AM_APPROVAL_TTL", "900"))
    if not secret:
        return False, "AM_APPROVAL_SECRET no configurado en el servidor"
    try:
        prefix, raw_ts, signature = (token or "").split(".")
        timestamp = int(raw_ts)
    except ValueError:
        return False, "formato de token inválido"
    if prefix != "v1":
        return False, "versión de token desconocida"
    now = int(time.time())
    if now - timestamp > ttl or timestamp - now > 60:
        return False, "token caducado"
    expected = hmac.new(
        secret.encode(), f"{draft_id}.{timestamp}".encode(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return False, "firma HMAC inválida"
    return True, "ok"


def draft_email(to: str, subject: str, body: str) -> dict[str, Any]:
    """Crea un borrador persistido y devuelve su ``draft_id``.

    No envía nada: el envío requiere ``send_email`` con token aprobado.
    """
    if "@" not in to:
        return {"error": f"destinatario inválido: '{to}'"}
    draft_id = uuid.uuid4().hex[:12]
    with _db() as conn:
        conn.execute(
            "INSERT INTO drafts (draft_id, to_addr, subject, body, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (draft_id, to, subject, body, datetime.now(UTC).isoformat()),
        )
    return {
        "draft_id": draft_id,
        "to": to,
        "subject": subject,
        "body": body,
        "status": "draft",
        "nota": "Borrador creado. Enviar exige aprobación humana (approval_token).",
    }


def send_email(
    draft_id: str,
    approval_token: str,
    to: str | None = None,
    subject: str | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    """Envía un borrador por SMTP SOLO con ``approval_token`` válido.

    ``to``/``subject``/``body`` opcionales aplican las ediciones que el
    humano hizo durante la aprobación. En ``AM_DEMO_MODE=1`` no hay SMTP:
    se simula el envío (modo borrador de la demo pública).
    """
    valid, reason = _verify_token(approval_token, draft_id)
    if not valid:
        return {
            "error": f"envío RECHAZADO: {reason}",
            "draft_id": draft_id,
            "detalle": "send_email exige un approval_token HMAC emitido tras aprobación humana.",
        }

    with _db() as conn:
        row = conn.execute(
            "SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)
        ).fetchone()
        if row is None:
            return {"error": f"no existe el borrador '{draft_id}'"}
        if row["status"] == "sent":
            return {"error": f"el borrador '{draft_id}' ya fue enviado", "draft_id": draft_id}

        final_to = to or row["to_addr"]
        final_subject = subject or row["subject"]
        final_body = body or row["body"]

        if os.getenv("AM_DEMO_MODE", "0") == "1":
            return {
                "status": "simulado",
                "draft_id": draft_id,
                "to": final_to,
                "nota": "AM_DEMO_MODE=1: envío simulado (sin SMTP real).",
            }

        import smtplib  # lazy: facilita el monkeypatch en tests

        message = EmailMessage()
        message["From"] = os.getenv("AM_EMAIL_FROM", "agentmesh@example.com")
        message["To"] = final_to
        message["Subject"] = final_subject
        message.set_content(final_body)
        host = os.getenv("AM_SMTP_HOST", "localhost")
        port = int(os.getenv("AM_SMTP_PORT", "1025"))
        try:
            with smtplib.SMTP(host, port, timeout=15) as smtp:
                smtp.send_message(message)
        except OSError as exc:
            return {"error": f"SMTP {host}:{port} no disponible: {exc}", "draft_id": draft_id}

        sent_at = datetime.now(UTC).isoformat()
        conn.execute(
            "UPDATE drafts SET status = 'sent', sent_at = ?, to_addr = ?,"
            " subject = ?, body = ? WHERE draft_id = ?",
            (sent_at, final_to, final_subject, final_body, draft_id),
        )
    return {"status": "sent", "draft_id": draft_id, "to": final_to, "sent_at": sent_at}


def list_drafts(status: str = "") -> dict[str, Any]:
    """Lista borradores (opcionalmente filtrados por estado draft/sent)."""
    query = "SELECT draft_id, to_addr, subject, status, created_at, sent_at FROM drafts"
    params: tuple[Any, ...] = ()
    if status:
        query += " WHERE status = ?"
        params = (status,)
    query += " ORDER BY created_at DESC LIMIT 50"
    with _db() as conn:
        rows = [dict(row) for row in conn.execute(query, params).fetchall()]
    return {"drafts": rows, "total": len(rows)}


mcp.tool()(draft_email)
mcp.tool()(send_email)
mcp.tool()(list_drafts)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
