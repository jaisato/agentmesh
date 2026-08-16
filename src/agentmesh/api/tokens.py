"""Tokens de aprobación HMAC (compartidos con el servidor mcp-email).

La app SOLO emite un token cuando un humano aprueba explícitamente el
envío. El servidor mcp-email verifica firma y caducidad con el mismo
secreto (``AM_APPROVAL_SECRET``): aunque un agente quede comprometido,
sin token válido el SMTP nunca se toca (defensa en el recurso).

Formato: ``v1.<timestamp>.<hmac_sha256_hex(secret, "draft_id.timestamp")>``
El servidor mcp-email replica esta verificación (mini-proyecto
autocontenido); si cambias el formato, cambia ambos lados.
"""

from __future__ import annotations

import hashlib
import hmac
import time

PREFIX = "v1"


def _signature(secret: str, draft_id: str, timestamp: int) -> str:
    message = f"{draft_id}.{timestamp}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def issue_approval_token(draft_id: str, secret: str, *, now: int | None = None) -> str:
    """Emite un token ligado a un ``draft_id`` concreto."""
    timestamp = int(now if now is not None else time.time())
    return f"{PREFIX}.{timestamp}.{_signature(secret, draft_id, timestamp)}"


def verify_approval_token(
    token: str,
    draft_id: str,
    secret: str,
    *,
    ttl: int = 900,
    now: int | None = None,
) -> bool:
    """Verifica firma, vínculo con el borrador y caducidad."""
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
    expected = _signature(secret, draft_id, timestamp)
    return hmac.compare_digest(expected, signature)
