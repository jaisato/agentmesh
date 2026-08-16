"""Filtro de salida: redacción de PII por regex y hook de moderación.

Última capa antes de entregar texto al usuario (OWASP LLM02/LLM05).
La redacción es determinista; la moderación ML es un hook opcional lazy.

TODO(jairo): moderación real con Llama-Guard-3-1B (extra ``guard-ml``,
CPU viable) y redacción avanzada con Presidio.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Patrones de PII habituales en España. El orden importa: IBAN antes que
# teléfono para no partir los dígitos.
PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "iban",
        re.compile(r"\b[A-Z]{2}\d{2}(?:\s?\d{4}){5}\b|\b[A-Z]{2}\d{22}\b"),
        "[IBAN-REDACTADO]",
    ),
    (
        # Cuantificadores acotados a propósito: con `[\w.+-]+` el patrón era
        # O(n²) por backtracking y 80 KB de texto adversarial («a.a.a…@»)
        # costaban ~11 s de CPU. Los límites cubren de sobra el RFC 5321
        # (64 caracteres de parte local, 255 de dominio).
        "email",
        re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,63}\b"),
        "[EMAIL-REDACTADO]",
    ),
    (
        "dni_nif",
        re.compile(r"\b\d{8}\s?-?\s?[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[DNI-REDACTADO]",
    ),
    (
        "nie",
        re.compile(r"\b[XYZ]\s?-?\s?\d{7}\s?-?\s?[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[NIE-REDACTADO]",
    ),
    (
        # Los móviles españoles empiezan por 6 o 7 desde 2019; los fijos, por 8 o 9.
        "telefono",
        re.compile(r"(?<!\d)(?:\+34[\s.-]?)?(?:[6789]\d{2})[\s.-]?\d{3}[\s.-]?\d{3}(?!\d)"),
        "[TELEFONO-REDACTADO]",
    ),
]


@dataclass
class RedactionResult:
    """Texto redactado y recuento de PII encontrada por categoría."""

    text: str
    found: dict[str, int] = field(default_factory=dict)


def redact(text: str, *, skip: set[str] | None = None) -> RedactionResult:
    """Redacta PII del texto. ``skip`` permite excluir categorías.

    Nota: el borrador de email que se muestra en la aprobación humana NO
    pasa por aquí (el humano debe ver el destinatario real); sí pasa la
    respuesta final del sintetizador y los logs.
    """
    skip = skip or set()
    found: dict[str, int] = {}
    for name, pattern, replacement in PII_PATTERNS:
        if name in skip:
            continue
        text, count = pattern.subn(replacement, text)
        if count:
            found[name] = count
    return RedactionResult(text=text, found=found)


def moderate(text: str) -> bool:
    """Hook de moderación de salida. Devuelve True si el texto es aceptable.

    TODO(jairo): implementar con Llama-Guard-3-1B (import lazy desde el
    extra ``guard-ml``); mientras tanto es permisivo y solo existe para
    que la tubería de salida ya tenga el punto de corte.
    """
    return True
