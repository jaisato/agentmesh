"""Servidor MCP «email»: borradores persistidos y envío con aprobación.

Mini-proyecto autocontenido (FastMCP, streamable-http, puerto 8103).
Tools:

- ``draft_email``: crea un borrador con ``draft_id`` persistido en sqlite.
- ``send_email``: envía por SMTP (MailHog en dev; con STARTTLS/SSL y
  autenticación opcionales para un SMTP real, ver ``_smtp_config``) SOLO
  si el ``approval_token`` HMAC es válido. Los tokens los emite la app tras la
  aprobación humana; aquí se verifica firma+vigencia con el secreto
  compartido ``AM_APPROVAL_SECRET``. Es la defensa en el recurso: sin
  token válido el SMTP no se toca, aunque el agente esté comprometido.
- ``list_drafts``: lista los borradores y su estado.

La verificación de token replica ``agentmesh/api/tokens.py`` (formato
``v2.<ts>.<hmac_hex>`` sobre ``draft_id.ts.msg_hash``, donde ``msg_hash``
es el SHA-256 del JSON canónico de los overrides ``{to, subject, body}``).
Si cambias el formato, cambia ambos lados.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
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
MESSAGE_FIELDS = ("to", "subject", "body")


def _message_digest(message: dict[str, Any] | None) -> str:
    """Hash canónico de los overrides que el token protege (espejo de tokens.py)."""
    source = message or {}
    canonical = {
        field: None if source.get(field) is None else str(source[field])
        for field in MESSAGE_FIELDS
    }
    payload = json.dumps(canonical, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _verify_token(
    token: str, draft_id: str, message: dict[str, Any] | None = None
) -> tuple[bool, str]:
    secret = os.getenv("AM_APPROVAL_SECRET", "")
    try:
        ttl = int(os.getenv("AM_APPROVAL_TTL", "900"))
    except ValueError:
        return False, "AM_APPROVAL_TTL mal configurado en el servidor"
    if not secret:
        return False, "AM_APPROVAL_SECRET no configurado en el servidor"
    try:
        prefix, raw_ts, signature = (token or "").split(".")
        timestamp = int(raw_ts)
    except (ValueError, AttributeError):
        return False, "formato de token inválido"
    if prefix != "v2":
        return False, "versión de token desconocida"
    now = int(time.time())
    if now - timestamp > ttl or timestamp - now > 60:
        return False, "token caducado"
    expected = hmac.new(
        secret.encode(),
        f"{draft_id}.{timestamp}.{_message_digest(message)}".encode(),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return False, (
            "firma HMAC inválida: el token no autoriza este borrador con estos "
            "overrides de destinatario/asunto/cuerpo (o el secreto no coincide)"
        )
    return True, "ok"


# ----------------------------------------------------------------------
# SMTP: MailHog en dev (sin TLS ni credenciales) o un servidor real
# ----------------------------------------------------------------------
_TLS_MODES = {
    "0": "none", "": "none", "false": "none", "no": "none", "off": "none", "none": "none",
    "1": "starttls", "true": "starttls", "yes": "starttls", "on": "starttls",
    "starttls": "starttls",
    "ssl": "ssl", "smtps": "ssl", "implicit": "ssl",
}


def _smtp_config() -> dict[str, Any]:
    """Configuración SMTP desde el entorno.

    Por defecto es MailHog (``localhost:1025``, sin TLS ni login), que es
    lo que levanta el compose. Para el SMTP real que promete el README:

    - ``AM_SMTP_TLS``: ``0`` (por defecto), ``1``/``starttls`` (STARTTLS
      sobre el puerto 587) o ``ssl`` (TLS implícito, puerto 465).
    - ``AM_SMTP_USER`` / ``AM_SMTP_PASSWORD``: si hay usuario se hace
      ``login`` tras negociar TLS. Nunca se envían credenciales en claro:
      con usuario y sin TLS se rechaza el envío antes de conectar.
    """
    host = os.getenv("AM_SMTP_HOST", "localhost")
    try:
        port = int(os.getenv("AM_SMTP_PORT", "1025"))
    except ValueError:
        port = 1025
    raw_tls = os.getenv("AM_SMTP_TLS", "0").strip().lower()
    return {
        "host": host,
        "port": port,
        "tls": _TLS_MODES.get(raw_tls),  # None = valor no reconocido
        "user": os.getenv("AM_SMTP_USER", ""),
        "password": os.getenv("AM_SMTP_PASSWORD", ""),
    }


def _smtp_deliver(message: EmailMessage) -> str | None:
    """Entrega ``message`` según ``_smtp_config``. Devuelve el error o ``None``.

    ``smtplib.SMTPException`` hereda de ``OSError``: un fallo de
    autenticación o de negociación TLS se trata igual que un servidor
    caído (el borrador vuelve a ``draft`` y se puede reintentar).
    """
    import smtplib  # lazy: facilita el monkeypatch en tests
    import ssl

    cfg = _smtp_config()
    destino = f"{cfg['host']}:{cfg['port']}"
    if cfg["tls"] is None:
        return f"AM_SMTP_TLS='{os.getenv('AM_SMTP_TLS')}' no reconocido (0, starttls o ssl)"
    if cfg["user"] and cfg["tls"] == "none":
        return "AM_SMTP_USER definido sin AM_SMTP_TLS: no se envían credenciales en claro"
    try:
        if cfg["tls"] == "ssl":
            cliente = smtplib.SMTP_SSL(
                cfg["host"], cfg["port"], timeout=15, context=ssl.create_default_context()
            )
        else:
            cliente = smtplib.SMTP(cfg["host"], cfg["port"], timeout=15)
        with cliente as smtp:
            if cfg["tls"] == "starttls":
                smtp.starttls(context=ssl.create_default_context())
            if cfg["user"]:
                smtp.login(cfg["user"], cfg["password"])
            smtp.send_message(message)
    except OSError as exc:
        return f"SMTP {destino} no disponible: {exc}"
    return None


# Una dirección simple, sin comas ni caracteres de control: los saltos de
# línea permitirían inyectar cabeceras y las comas convertirían un
# destinatario en varios.
_ADDRESS = re.compile(r"^[^\s,;:<>@]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _valid_address(raw: str) -> bool:
    return bool(_ADDRESS.fullmatch((raw or "").strip()))


def draft_email(to: str, subject: str, body: str) -> dict[str, Any]:
    """Crea un borrador persistido y devuelve su ``draft_id``.

    No envía nada: el envío requiere ``send_email`` con token aprobado.
    """
    if not _valid_address(to):
        return {"error": f"destinatario inválido: '{to}'"}
    # Idempotente: el mismo (to, subject, body) devuelve SIEMPRE el mismo
    # draft_id. Sin esto, un modelo que redacta en bucle acumulaba un
    # borrador nuevo por intento y nunca recibía la señal «ya está, ahora
    # envíalo». `INSERT OR IGNORE` no pisa un borrador ya enviado.
    firma = f"{to}\x00{subject}\x00{body}".encode()
    with contextlib.closing(_db()) as conn, conn:
        # Idempotente solo mientras el borrador siga SIN enviar. Reutilizar
        # uno ya enviado hacía imposible reenviar el mismo contenido: el
        # agente pedía send_email, mcp-email respondía "ya fue enviado" y
        # el modelo reintentaba hasta agotar el presupuesto del turno.
        intento = 0
        while True:
            draft_id = hashlib.sha256(
                firma if intento == 0 else firma + str(intento).encode()
            ).hexdigest()[:12]
            fila = conn.execute(
                "SELECT status FROM drafts WHERE draft_id = ?", (draft_id,)
            ).fetchone()
            if fila is None or fila["status"] != "sent":
                break
            intento += 1
        cur = conn.execute(
            "INSERT OR IGNORE INTO drafts (draft_id, to_addr, subject, body, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (draft_id, to, subject, body, datetime.now(UTC).isoformat()),
        )
        ya_existia = cur.rowcount == 0
    return {
        "draft_id": draft_id,
        "to": to,
        "subject": subject,
        "body": body,
        "status": "draft",
        "nota": (
            "Este borrador ya existía; NO lo vuelvas a redactar. "
            "Llama a send_email(draft_id) para pedir la aprobación."
            if ya_existia
            else "Borrador creado. Ahora llama a send_email(draft_id) para pedir la aprobación."
        ),
    }


def send_email(
    draft_id: str,
    approval_token: str = "",
    to: str | None = None,
    subject: str | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    """Envía un borrador por SMTP SOLO con ``approval_token`` válido.

    ``approval_token`` NO lo aporta el modelo: es opcional en la firma a
    propósito. El agente llama a ``send_email(draft_id=...)`` y el wrapper
    del policy engine lo inyecta tras la aprobación humana. Si fuera
    obligatorio en el esquema, el modelo no podría invocar la tool —no tiene
    forma de rellenar un campo que solo existe después de aprobar— y acababa
    redactando borradores sin fin en vez de pedir el envío.

    ``to``/``subject``/``body`` opcionales aplican las ediciones que el
    humano hizo durante la aprobación. En ``AM_DEMO_MODE=1`` no hay SMTP:
    se simula el envío (modo borrador de la demo pública).

    Cada borrador sale como mucho una vez: solo uno en ``draft`` se reserva
    (pasa a ``sending``), así que una segunda llamada concurrente con el
    mismo token no envía; si el SMTP falla, vuelve a ``draft`` y se puede
    reintentar.
    """
    # El token autoriza ESTE mensaje concreto: firma los overrides que
    # acompañan a la llamada, así que colar un destinatario, asunto o cuerpo
    # distinto del aprobado rompe la firma. Se verifica ANTES de tocar la base.
    valid, reason = _verify_token(
        approval_token, draft_id, {"to": to, "subject": subject, "body": body}
    )
    if not valid:
        return {
            "error": f"envío RECHAZADO: {reason}",
            "draft_id": draft_id,
            "detalle": (
                "send_email exige un approval_token HMAC emitido tras "
                "aprobación humana y ligado al mensaje aprobado."
            ),
        }

    with contextlib.closing(_db()) as conn:
        with conn:
            row = conn.execute(
                "SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)
            ).fetchone()
            if row is None:
                return {"error": f"no existe el borrador '{draft_id}'"}

            final_to = to or row["to_addr"]
            final_subject = subject if subject is not None else row["subject"]
            final_body = body if body is not None else row["body"]

            if not _valid_address(final_to):
                return {"error": f"destinatario inválido: '{final_to}'", "draft_id": draft_id}

            # Se construye ANTES de reservar: un mensaje inválido (p. ej. un
            # asunto con saltos de línea) no debe dejar el borrador en
            # 'sending', de donde ya no se podría volver a enviar.
            try:
                message = EmailMessage()
                message["From"] = os.getenv("AM_EMAIL_FROM", "agentmesh@example.com")
                message["To"] = final_to
                message["Subject"] = final_subject
                message.set_content(final_body)
            except ValueError as exc:
                return {"error": f"mensaje inválido: {exc}", "draft_id": draft_id}

            # Reserva atómica del envío: solo un borrador en 'draft' pasa a
            # 'sending'. Con `status != 'sent'`, una segunda llamada con el
            # mismo token válido volvía a reservar mientras la primera seguía
            # en el SMTP, y el email salía dos veces.
            reserved = conn.execute(
                "UPDATE drafts SET status = 'sending', to_addr = ?, subject = ?, body = ?"
                " WHERE draft_id = ? AND status = 'draft'",
                (final_to, final_subject, final_body, draft_id),
            ).rowcount
            if not reserved:
                actual = conn.execute(
                    "SELECT status FROM drafts WHERE draft_id = ?", (draft_id,)
                ).fetchone()["status"]
                estado = "se está enviando" if actual == "sending" else "fue enviado"
                return {"error": f"el borrador '{draft_id}' ya {estado}", "draft_id": draft_id}

        if os.getenv("AM_DEMO_MODE", "0") == "1":
            sent_at = datetime.now(UTC).isoformat()
            with conn:
                conn.execute(
                    "UPDATE drafts SET status = 'sent', sent_at = ? WHERE draft_id = ?",
                    (sent_at, draft_id),
                )
            return {
                "status": "simulado",
                "draft_id": draft_id,
                "to": final_to,
                "nota": "AM_DEMO_MODE=1: envío simulado (sin SMTP real).",
            }

        fallo = _smtp_deliver(message)
        if fallo is not None:
            # Libera la reserva para que se pueda reintentar.
            with conn:
                conn.execute(
                    "UPDATE drafts SET status = 'draft' WHERE draft_id = ? AND status = 'sending'",
                    (draft_id,),
                )
            return {"error": fallo, "draft_id": draft_id}

        sent_at = datetime.now(UTC).isoformat()
        with conn:
            conn.execute(
                "UPDATE drafts SET status = 'sent', sent_at = ? WHERE draft_id = ?",
                (sent_at, draft_id),
            )
    return {"status": "sent", "draft_id": draft_id, "to": final_to, "sent_at": sent_at}


def list_drafts(status: str = "") -> dict[str, Any]:
    """Lista borradores (opcionalmente filtrados por estado draft/sent)."""
    # `body` incluido: el formulario de aprobación humana necesita mostrar
    # lo que realmente se va a enviar, no solo el asunto.
    query = ("SELECT draft_id, to_addr, subject, body, status, created_at, sent_at"
             " FROM drafts")
    params: tuple[Any, ...] = ()
    if status:
        query += " WHERE status = ?"
        params = (status,)
    query += " ORDER BY created_at DESC LIMIT 50"
    with contextlib.closing(_db()) as conn:
        rows = [dict(row) for row in conn.execute(query, params).fetchall()]
    return {"drafts": rows, "total": len(rows)}


mcp.tool()(draft_email)
mcp.tool()(send_email)
mcp.tool()(list_drafts)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
