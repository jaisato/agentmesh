"""Servidor MCP «docs»: conversión y extracción de documentos.

Mini-proyecto autocontenido (FastMCP, streamable-http, puerto 8102).
Tools:

- ``convert_document``: convierte entre formatos con pypandoc o el
  binario ``pandoc`` (la imagen Docker lo instala; en tests se mockea).
- ``extract_text``: texto plano de txt/md/html (parser propio, stdlib).
- ``summarize_stub``: NO resume — devuelve el texto troceado y una
  estructura sugerida para que el LLM del agente redacte el resumen.

Seguridad: todas las rutas deben vivir bajo ``AM_DOCS_WORKDIR`` (anti
path-traversal) y hay límite de tamaño. El contenido extraído se trata
aguas arriba como datos externos no confiables. Pandoc corre SIEMPRE con
``--sandbox`` (ver ``PANDOC_ARGS``): el documento a convertir también es
contenido no confiable y, sin sandbox, puede hacer que pandoc lea
ficheros locales o descargue URLs.
"""

from __future__ import annotations

import html.parser
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

SUPPORTED_TARGETS = {"pdf", "docx", "html", "md", "txt", "odt"}

#: Argumentos con los que se invoca pandoc SIEMPRE, por pypandoc o por el
#: binario. ``--sandbox`` limita la E/S de lectores y escritores al fichero
#: de entrada: sin él, un documento hostil incrusta ``![](/etc/passwd)`` o
#: ``![](https://atacante/…)`` y, al escribir docx/odt (que embeben las
#: imágenes) o pdf, pandoc lee el fichero local o hace la petición HTTP
#: desde el contenedor. Afecta a los destinos docx, odt, pdf y html (con
#: recursos embebidos); md y txt no incrustan nada, pero el flag es
#: inocuo y así no depende del formato. Nota: ``--sandbox`` no acota la
#: producción del PDF por el motor LaTeX (documentado por pandoc); esa
#: ruta queda cubierta por el contenedor sin escritura y sin privilegios.
PANDOC_ARGS = ("--sandbox",)
TEXT_SUFFIXES = {".txt", ".md", ".markdown", ".html", ".htm"}

mcp = FastMCP(
    "docs",
    instructions="Conversión de documentos (pandoc) y extracción de texto.",
    host=os.getenv("MCP_HOST", "0.0.0.0"),
    port=int(os.getenv("MCP_PORT", "8102")),
)


def _workdir() -> Path:
    return Path(os.getenv("AM_DOCS_WORKDIR", "/data/docs")).resolve()


def _max_bytes() -> int:
    return int(float(os.getenv("AM_DOCS_MAX_MB", "10")) * 1024 * 1024)


def _safe_path(raw: str) -> Path:
    """Resuelve la ruta y garantiza que queda dentro del workdir."""
    path = Path(raw)
    if not path.is_absolute():
        path = _workdir() / path
    path = path.resolve()
    if not path.is_relative_to(_workdir()):
        raise ValueError(f"ruta fuera del directorio permitido ({_workdir()})")
    return path


class _HTMLTextExtractor(html.parser.HTMLParser):
    """Extractor básico de texto de HTML (stdlib, sin dependencias)."""

    SKIP = {"script", "style", "head"}

    def __init__(self) -> None:
        super().__init__()
        self._chunks: list[str] = []
        self._skip: list[str] = []

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in self.SKIP:
            self._skip.append(tag)

    def handle_startendtag(self, tag: str, attrs: Any) -> None:
        # `<script/>` abre y cierra a la vez: no debe dejar el saltado abierto.
        return None

    def handle_endtag(self, tag: str) -> None:
        # Cerrar por nombre, no por profundidad: un `<script>` sin cerrar
        # descartaba en silencio el resto del documento.
        if tag in self._skip:
            del self._skip[self._skip.index(tag):]

    def handle_data(self, data: str) -> None:
        if not self._skip and data.strip():
            self._chunks.append(data.strip())

    @property
    def text(self) -> str:
        return "\n".join(self._chunks)


#: Intentos de nombre libre para la salida antes de rendirse.
MAX_TARGET_ATTEMPTS = 100


def _free_target(source: Path, formato: str) -> Path | None:
    """Primera ruta de salida libre: ``x.fmt``, ``x-convertido.fmt``, ``x-convertido-2.fmt``...

    Nunca pisar en silencio: el workdir se comparte con el contenedor de la
    app y el original podría ser el único ejemplar. Con un solo nombre de
    respaldo, la tercera conversión del mismo fichero sobrescribía la
    segunda. Un symlink (aunque esté roto, ``exists()`` es falso) también
    cuenta como ocupado: pandoc escribiría a través de él, fuera del workdir.
    """
    for intento in range(MAX_TARGET_ATTEMPTS):
        sufijo = "" if intento == 0 else "-convertido" if intento == 1 else f"-convertido-{intento}"
        target = source.with_name(f"{source.stem}{sufijo}.{formato}")
        if not target.exists() and not target.is_symlink():
            return target
    return None


def convert_document(path_in: str, formato_destino: str) -> dict[str, Any]:
    """Convierte un documento al formato destino (md, html, docx, pdf...).

    Usa pypandoc si está instalado; si no, el binario ``pandoc``. Ambos
    ausentes → error claro (los tests mockean la conversión).
    """
    formato = formato_destino.lower().lstrip(".")
    if formato not in SUPPORTED_TARGETS:
        return {"error": f"formato '{formato}' no soportado ({sorted(SUPPORTED_TARGETS)})"}
    try:
        source = _safe_path(path_in)
    except ValueError as exc:
        return {"error": str(exc)}
    if not source.exists():
        return {"error": f"no existe el fichero {source}"}
    if source.stat().st_size > _max_bytes():
        return {"error": f"fichero supera el límite de {_max_bytes() // (1024 * 1024)} MB"}

    target = source.with_suffix(f".{formato}")
    if target == source:
        return {"error": f"el fichero ya está en formato '{formato}'"}
    target = _free_target(source, formato)
    if target is None:
        return {"error": f"demasiadas conversiones previas de '{source.name}' a '{formato}'"}
    pandoc_format = {"md": "markdown", "txt": "plain"}.get(formato, formato)
    try:
        try:
            import pypandoc  # lazy: opcional

            pypandoc.convert_file(
                str(source), pandoc_format, outputfile=str(target),
                extra_args=list(PANDOC_ARGS),
            )
        except ImportError:
            if shutil.which("pandoc") is None:
                return {"error": "ni pypandoc ni el binario pandoc están disponibles"}
            subprocess.run(
                ["pandoc", *PANDOC_ARGS, str(source), "-t", pandoc_format, "-o", str(target)],
                check=True,
                capture_output=True,
                timeout=120,
            )
    except subprocess.CalledProcessError as exc:
        return {"error": f"pandoc falló: {exc.stderr.decode(errors='replace')[:500]}"}
    except (subprocess.TimeoutExpired, RuntimeError, OSError) as exc:
        return {"error": f"conversión fallida: {exc}"}
    return {"path_out": str(target), "formato": formato}


def extract_text(path: str) -> dict[str, Any]:
    """Extrae texto plano de un fichero txt/md/html (con límite de tamaño)."""
    try:
        source = _safe_path(path)
    except ValueError as exc:
        return {"error": str(exc)}
    if not source.exists():
        return {"error": f"no existe el fichero {source}"}
    if source.suffix.lower() not in TEXT_SUFFIXES:
        return {"error": f"extensión '{source.suffix}' no soportada ({sorted(TEXT_SUFFIXES)})"}
    if source.stat().st_size > _max_bytes():
        return {"error": f"fichero supera el límite de {_max_bytes() // (1024 * 1024)} MB"}

    raw = source.read_text(encoding="utf-8", errors="replace")
    if source.suffix.lower() in {".html", ".htm"}:
        parser = _HTMLTextExtractor()
        parser.feed(raw)
        text = parser.text
    else:
        text = raw
    return {"path": str(source), "chars": len(text), "text": text}


def summarize_stub(path: str, max_chars: int = 6000) -> dict[str, Any]:
    """Prepara un documento para que el LLM del AGENTE lo resuma.

    Este servidor no llama a ningún LLM: devuelve el texto (troceado) y
    una estructura sugerida. La redacción del resumen es del agente.
    """
    extraction = extract_text(path)
    if "error" in extraction:
        return extraction
    text = extraction["text"]
    truncated = len(text) > max_chars
    return {
        "tarea": "resumir",
        "path": extraction["path"],
        "texto": text[:max_chars],
        "truncado": truncated,
        "chars_totales": extraction["chars"],
        "estructura_sugerida": [
            "1. Idea principal (2-3 frases)",
            "2. Puntos clave (viñetas)",
            "3. Datos/cifras relevantes",
            "4. Acciones o conclusiones",
        ],
        "nota": "El resumen lo redacta el LLM del agente, no este servidor.",
    }


mcp.tool()(convert_document)
mcp.tool()(extract_text)
mcp.tool()(summarize_stub)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
