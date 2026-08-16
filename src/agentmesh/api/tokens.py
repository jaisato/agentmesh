"""Tokens de aprobación HMAC (compartidos con el servidor mcp-email).

La app SOLO emite un token cuando un humano aprueba explícitamente el
envío. El servidor mcp-email verifica firma y caducidad con el mismo
secreto (``AM_APPROVAL_SECRET``): aunque un agente quede comprometido,
sin token válido el SMTP nunca se toca (defensa en el recurso).

El token ata el MENSAJE, no solo el borrador. Firmando únicamente el
``draft_id`` se podía cambiar destinatario, asunto o cuerpo después de
la verificación —``send_email`` los acepta como argumentos opcionales—,
así que un token legítimo autorizaba durante todo su TTL el envío de
cualquier contenido a cualquier dirección.

Lo que se firma son los **overrides** que acompañarán a la llamada, no el
mensaje ya resuelto: ``None`` significa «usa lo que hay en el borrador».
Así un ``send_email(draft_id=D)`` sin overrides sigue validando (el
borrador es inmutable en la base y su destinatario ya pasó la allowlist
al crearlo), mientras que colar un ``to`` distinto rompe la firma.

Formato: ``v2.<timestamp>.<hmac_sha256_hex(secret, "draft_id.timestamp.msg_hash")>``
donde ``msg_hash`` es el SHA-256 del JSON canónico de los overrides
``{to, subject, body}``. El servidor mcp-email replica esta verificación
(mini-proyecto autocontenido); si cambias el formato, cambia ambos lados.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

PREFIX = "v2"

# Campos del mensaje que el token protege. Deben coincidir con los que
# ``send_email`` acepta como override tras la aprobación humana.
MESSAGE_FIELDS = ("to", "subject", "body")


def message_digest(message: dict[str, Any] | None) -> str:
    """Hash canónico de los overrides del mensaje que el token protege.

    Un campo ausente o ``None`` se codifica como ``null`` (usa el
    borrador); una cadena vacía es un override explícito y distinto.
    """
    source = message or {}
    canonical = {
        field: None if source.get(field) is None else str(source[field])
        for field in MESSAGE_FIELDS
    }
    payload = json.dumps(canonical, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _signature(secret: str, draft_id: str, timestamp: int, msg_hash: str) -> str:
    message = f"{draft_id}.{timestamp}.{msg_hash}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def issue_approval_token(
    draft_id: str,
    secret: str,
    *,
    now: int | None = None,
    message: dict[str, Any] | None = None,
) -> str:
    """Emite un token ligado a un ``draft_id`` y al mensaje aprobado."""
    timestamp = int(now if now is not None else time.time())
    signature = _signature(secret, draft_id, timestamp, message_digest(message))
    return f"{PREFIX}.{timestamp}.{signature}"


def verify_approval_token(
    token: str,
    draft_id: str,
    secret: str,
    *,
    ttl: int = 900,
    now: int | None = None,
    message: dict[str, Any] | None = None,
) -> bool:
    """Verifica firma, vínculo con el borrador y el mensaje, y caducidad."""
    try:
        prefix, raw_ts, signature = token.split(".")
        timestamp = int(raw_ts)
    except (ValueError, AttributeError):
        return False
    if prefix != PREFIX:
        return False
    current = int(now if now is not None else time.time())
    if current - timestamp > ttl or timestamp - current > 60:
        return False
    expected = _signature(secret, draft_id, timestamp, message_digest(message))
    return hmac.compare_digest(expected, signature)
