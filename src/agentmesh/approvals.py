"""Ediciones de una aprobación humana: UNA normalización para firmar y ejecutar.

El humano aprueba un ``send_email`` viendo ``to``, ``subject`` y ``body``
y puede editarlos. La app firma en el ``approval_token`` el mensaje
aprobado (lo mostrado más las ediciones) y el policy engine ejecuta la
tool con ese mismo mensaje; mcp-email recalcula el hash sobre lo que
recibe y rechaza si difiere.

Cada lado normalizaba las ediciones por su cuenta y no coincidían: la
API firmaba un ``{"to": null}`` como «sin override» (``None``) mientras
el policy engine descartaba los ``None`` y ejecutaba con el destinatario
mostrado. El hash no cuadraba y mcp-email rechazaba el envío con «firma
HMAC inválida», sin pista de por qué. Aquí vive la única definición de
«edición efectiva» y los dos lados la usan.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agentmesh.api.tokens import MESSAGE_FIELDS


def normalize_edits(edits: Mapping[str, Any] | None) -> dict[str, Any]:
    """Ediciones efectivas de una aprobación.

    - ``None`` (``null`` en JSON) significa «conserva lo mostrado» y se
      descarta: así lo entiende la UI y así debe firmarse.
    - Solo se admiten los campos que el token protege (``MESSAGE_FIELDS``):
      una edición de ``draft_id`` u otro argumento no firmado ejecutaría
      algo distinto de lo aprobado y mcp-email lo rechazaría igualmente.
    - Una cadena vacía es un override explícito y se conserva.
    """
    if not edits:
        return {}
    return {
        field: value
        for field, value in edits.items()
        if field in MESSAGE_FIELDS and value is not None
    }


def apply_edits(shown: Mapping[str, Any], edits: Mapping[str, Any] | None) -> dict[str, Any]:
    """Argumentos que se EJECUTAN: lo mostrado al humano con sus ediciones encima."""
    result = dict(shown)
    result.update(normalize_edits(edits))
    return result


def approved_message(
    shown: Mapping[str, Any], edits: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Mensaje que se FIRMA: los campos protegidos de ``apply_edits``.

    Es, por construcción, lo que ``send_email`` recibirá como overrides
    ``to``/``subject``/``body``, de modo que el digest del token y el que
    recalcula mcp-email coinciden. Un campo que no se mostró queda a
    ``None`` («usa el borrador»), igual que lo verá el servidor.
    """
    final = apply_edits(shown, edits)
    return {field: final.get(field) for field in MESSAGE_FIELDS}
