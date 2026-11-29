"""Servidor MCP «code»: clonado acotado y análisis estático de repos.

Mini-proyecto autocontenido (FastMCP, streamable-http, puerto 8104).
Tools:

- ``clone_repo``: clona (``--depth 1``) desde hosts permitidos a una
  carpeta temporal con límite de tamaño (se borra si lo supera).
- ``run_static_analysis``: ejecuta ruff/bandit/radon vía subprocess si
  están instalados; si no, análisis propio básico (conteos, funciones
  largas por AST, TODOs, secretos por regex). Devuelve JSON de hallazgos.
- ``propose_fixes``: prioriza los hallazgos para que el LLM del agente
  redacte las propuestas (este servidor no llama a ningún LLM).

Seguridad: el contenedor corre endurecido (cap_drop, read_only, tmpfs,
mem_limit — ver compose.yaml); el código clonado es contenido no
confiable y jamás se ejecuta, solo se analiza estáticamente.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

mcp = FastMCP(
    "code",
    instructions="Clonado acotado de repositorios y análisis estático.",
    host=os.getenv("MCP_HOST", "0.0.0.0"),
    port=int(os.getenv("MCP_PORT", "8104")),
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("api_key_asignada", re.compile(
        r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[=:]\s*['\"][^'\"]{8,}['\"]"
    )),
    ("token_github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
]

TODO_PATTERN = re.compile(r"#\s*(?:TODO|FIXME|HACK|XXX)\b")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _workdir() -> Path:
    path = Path(os.getenv("AM_CODE_WORKDIR", str(Path(tempfile.gettempdir()) / "agentmesh-repos")))
    path.mkdir(parents=True, exist_ok=True)
    return path.resolve()


def _allowed_hosts() -> set[str]:
    raw = os.getenv("AM_CODE_ALLOWED_HOSTS", "github.com,gitlab.com")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _max_repo_mb() -> float:
    return float(os.getenv("AM_CODE_MAX_REPO_MB", "50"))


def _dir_size_mb(path: Path) -> float:
    total = 0
    for f in path.rglob("*"):
        try:
            if f.is_symlink() or not f.is_file():
                continue
            total += f.stat().st_size
        except OSError:
            # El fichero pudo desaparecer entre el listado y el stat.
            continue
    return total / (1024 * 1024)


def _safe_files(root: Path, pattern: str = "*.py", limit: int = 500) -> list[Path]:
    """Ficheros del repo que son REALMENTE del repo.

    ``rglob`` + ``read_text`` seguían los symlinks que git materializa, así
    que un repo hostil con ``x.py -> /proc/self/environ`` conseguía que su
    contenido acabara citado en los hallazgos.
    """
    encontrados: list[Path] = []
    for f in sorted(root.rglob(pattern)):
        if len(encontrados) >= limit:
            break
        try:
            if f.is_symlink() or not f.is_file():
                continue
            if not f.resolve().is_relative_to(root.resolve()):
                continue
        except OSError:
            continue
        encontrados.append(f)
    return encontrados


def _safe_repo_path(raw: str) -> Path:
    path = Path(raw).resolve()
    if not path.is_relative_to(_workdir()):
        raise ValueError(f"ruta fuera del workdir de repos ({_workdir()})")
    return path


def _workdir_quota_mb() -> float:
    """Espacio total que pueden ocupar los clones (tmpfs de 256 MB en compose)."""
    return float(os.getenv("AM_CODE_WORKDIR_QUOTA_MB", "180"))


def _evict_old_clones(needed_mb: float) -> None:
    """Borra los clones más antiguos hasta que quepa uno nuevo.

    Los clones exitosos no se borraban nunca. Con ``/tmp`` en un tmpfs de
    256 MB y un límite de 50 MB por repo, unos cinco clones dejaban el
    servidor inservible hasta reiniciar el contenedor.
    """
    workdir = _workdir()
    repos = sorted(
        (p for p in workdir.glob("repo-*") if p.is_dir()),
        key=lambda p: p.stat().st_mtime,
    )
    while repos and _dir_size_mb(workdir) + needed_mb > _workdir_quota_mb():
        shutil.rmtree(repos.pop(0), ignore_errors=True)


def clone_repo(url: str) -> dict[str, Any]:
    """Clona un repo git (https, host permitido) con límite de tamaño."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {"error": f"solo se admite https (recibido: '{parsed.scheme or 'sin esquema'}')"}
    host = (parsed.hostname or "").lower()
    if host not in _allowed_hosts():
        return {"error": f"host '{host}' fuera de la allowlist {sorted(_allowed_hosts())}"}

    if shutil.which("git") is None:
        return {"error": "git no está instalado en el servidor"}

    max_mb = _max_repo_mb()
    _evict_old_clones(max_mb)
    target = _workdir() / f"repo-{uuid.uuid4().hex[:8]}"
    try:
        subprocess.run(
            [
                "git",
                # Los symlinks de un repo hostil apuntan fuera del workdir y
                # el análisis los seguía al leer los ficheros.
                "-c", "core.symlinks=false",
                "clone", "--depth", "1", "--single-branch",
                # Acota el clone ANTES de que aterrice: comprobar el tamaño
                # después ya ha llenado el tmpfs.
                f"--filter=blob:limit={int(max_mb)}m",
                url, str(target),
            ],
            check=True,
            capture_output=True,
            timeout=180,
            # Sin terminal, git aborta rápido en vez de pedir credenciales.
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/true"},
        )
    except subprocess.CalledProcessError as exc:
        shutil.rmtree(target, ignore_errors=True)
        return {"error": f"git clone falló: {exc.stderr.decode(errors='replace')[:400]}"}
    except subprocess.TimeoutExpired:
        shutil.rmtree(target, ignore_errors=True)
        return {"error": "git clone superó el tiempo máximo (180 s)"}

    size_mb = _dir_size_mb(target)
    if size_mb > max_mb:
        shutil.rmtree(target, ignore_errors=True)
        return {"error": f"repo de {size_mb:.1f} MB supera el límite de {max_mb} MB"}
    return {"path": str(target), "size_mb": round(size_mb, 2), "url": url}


def delete_repo(path: str) -> dict[str, Any]:
    """Borra un clon (solo un ``repo-*`` que cuelgue directamente del workdir).

    ``_safe_repo_path`` da por válido el propio workdir (``is_relative_to``
    es cierto para la raíz), así que ``delete_repo(workdir)`` borraba de
    golpe TODOS los clones. Solo se admite lo que ``clone_repo`` crea: un
    hijo directo del workdir con prefijo ``repo-``; ni la raíz, ni
    subdirectorios de un clon, ni cualquier otra cosa que viva allí.
    """
    try:
        root = _safe_repo_path(path)
    except ValueError as exc:
        return {"error": str(exc)}
    if root.parent != _workdir() or not root.name.startswith("repo-"):
        return {
            "error": (
                f"solo se pueden borrar clones 'repo-*' directamente bajo el workdir "
                f"({_workdir()}), no {root}"
            )
        }
    if not root.is_dir():
        return {"error": f"no existe el directorio {root}"}
    shutil.rmtree(root, ignore_errors=True)
    _ANALYSIS_CACHE.pop(str(root), None)
    return {"borrado": str(root)}


def _basic_analysis(root: Path) -> list[dict[str, Any]]:
    """Análisis propio sin herramientas externas (determinista, stdlib)."""
    findings: list[dict[str, Any]] = []
    py_files = _safe_files(root)
    for file in py_files:
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(file.relative_to(root))
        lines = text.splitlines()

        # Una pasada por fichero en vez de cinco regex por línea: con 500
        # ficheros de 800 líneas eran ~1,6 M llamadas a re.search.
        for match in TODO_PATTERN.finditer(text):
            lineno = text.count("\n", 0, match.start()) + 1
            findings.append({
                "tool": "basic", "rule": "todo-pendiente", "severity": "info",
                "path": rel, "line": lineno,
                "message": f"Marcador pendiente: {lines[lineno - 1].strip()[:120]}",
            })
        for name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(text):
                findings.append({
                    "tool": "basic", "rule": f"posible-secreto-{name}",
                    "severity": "critical", "path": rel,
                    "line": text.count("\n", 0, match.start()) + 1,
                    "message": "Posible secreto embebido en el código",
                })

        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            findings.append({
                "tool": "basic", "rule": "syntax-error", "severity": "high",
                "path": rel, "line": exc.lineno or 0,
                "message": f"Error de sintaxis: {exc.msg}",
            })
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                end = getattr(node, "end_lineno", node.lineno)
                length = end - node.lineno + 1
                if length > 50:
                    findings.append({
                        "tool": "basic", "rule": "funcion-larga", "severity": "medium",
                        "path": rel, "line": node.lineno,
                        "message": f"Función '{node.name}' de {length} líneas (>50)",
                    })
        if len(lines) > 800:
            findings.append({
                "tool": "basic", "rule": "fichero-largo", "severity": "low",
                "path": rel, "line": 1,
                "message": f"Fichero de {len(lines)} líneas (>800)",
            })
    return findings


def _run_ruff(root: Path) -> list[dict[str, Any]]:
    result = subprocess.run(
        ["ruff", "check", "--isolated", "--output-format", "json", "--exit-zero", str(root)],
        capture_output=True, timeout=120, text=True,
    )
    items = json.loads(result.stdout or "[]")
    return [{
        "tool": "ruff", "rule": item.get("code") or "ruff", "severity": "medium",
        "path": str(Path(item.get("filename", "")).name),
        "line": (item.get("location") or {}).get("row", 0),
        "message": item.get("message", ""),
    } for item in items[:200]]


def _run_bandit(root: Path) -> list[dict[str, Any]]:
    result = subprocess.run(
        ["bandit", "-r", "-f", "json", "-q", "--ini", os.devnull, str(root)],
        capture_output=True, timeout=180, text=True,
    )
    data = json.loads(result.stdout or "{}")
    severity_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    return [{
        "tool": "bandit", "rule": item.get("test_id", "bandit"),
        "severity": severity_map.get(item.get("issue_severity", "LOW"), "low"),
        "path": str(Path(item.get("filename", "")).name),
        "line": item.get("line_number", 0),
        "message": item.get("issue_text", ""),
    } for item in data.get("results", [])[:200]]


def _run_radon(root: Path) -> list[dict[str, Any]]:
    result = subprocess.run(
        ["radon", "cc", "-j", "-n", "D", str(root)],
        capture_output=True, timeout=120, text=True,
    )
    data = json.loads(result.stdout or "{}")
    findings = []
    for file, blocks in data.items():
        if not isinstance(blocks, list):
            continue
        for block in blocks:
            findings.append({
                "tool": "radon", "rule": f"complejidad-{block.get('rank', '?')}",
                "severity": "medium", "path": str(Path(file).name),
                "line": block.get("lineno", 0),
                "message": (
                    f"{block.get('type', 'bloque')} '{block.get('name')}' con "
                    f"complejidad {block.get('complexity')} (rango {block.get('rank')})"
                ),
            })
    return findings[:100]


def run_static_analysis(path: str) -> dict[str, Any]:
    """Analiza un repo clonado. Externas si existen; si no, análisis básico."""
    try:
        root = _safe_repo_path(path)
    except ValueError as exc:
        return {"error": str(exc)}
    if not root.is_dir():
        return {"error": f"no existe el directorio {root}"}

    findings: list[dict[str, Any]] = []
    tools_used: list[str] = []
    tools_failed: list[dict[str, str]] = []
    for name, runner in (("ruff", _run_ruff), ("bandit", _run_bandit), ("radon", _run_radon)):
        if not shutil.which(name):
            tools_failed.append({"tool": name, "motivo": "no instalado"})
            continue
        try:
            findings.extend(runner(root))
            tools_used.append(name)
        except subprocess.TimeoutExpired:
            # `SubprocessError` incluye `TimeoutExpired`: al tragarlo, un
            # análisis que expiraba era indistinguible de uno limpio y el
            # informe declaraba éxito con hallazgos ausentes.
            tools_failed.append({"tool": name, "motivo": "tiempo de análisis agotado"})
        except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as exc:
            tools_failed.append({"tool": name, "motivo": f"{type(exc).__name__}: {exc}"[:200]})
    basic = _basic_analysis(root)
    findings.extend(basic)
    tools_used.append("basic")

    summary = {
        "ficheros_python": len(_safe_files(root, limit=10_000)),
        "hallazgos": len(findings),
        "por_severidad": {
            sev: sum(1 for f in findings if f["severity"] == sev)
            for sev in ("critical", "high", "medium", "low", "info")
        },
    }
    return {
        "path": str(root),
        "tools": tools_used,
        "tools_fallidas": tools_failed,
        "analisis_completo": not tools_failed,
        "summary": summary,
        "findings": findings,
    }


#: Último análisis por ruta: (huella del árbol, resultado).
_ANALYSIS_CACHE: dict[str, tuple[tuple[int, float], dict[str, Any]]] = {}
#: Análisis que se conservan. Cada clon tiene una ruta única y los clones se
#: desalojan (``_evict_old_clones``) o se borran (``delete_repo``): sin tope ni
#: purga, la caché retenía para siempre el informe de cada repo analizado y el
#: proceso crecía hasta el ``mem_limit`` del contenedor.
MAX_CACHED_ANALYSES = 8


def _store_analysis(root: Path, huella: tuple[int, float], resultado: dict[str, Any]) -> None:
    """Guarda un análisis purgando los de clones que ya no existen y los más viejos."""
    for ruta in [r for r in _ANALYSIS_CACHE if not Path(r).is_dir()]:
        del _ANALYSIS_CACHE[ruta]
    _ANALYSIS_CACHE.pop(str(root), None)  # reinsertar = el más reciente
    _ANALYSIS_CACHE[str(root)] = (huella, resultado)
    while len(_ANALYSIS_CACHE) > MAX_CACHED_ANALYSES:
        del _ANALYSIS_CACHE[next(iter(_ANALYSIS_CACHE))]


def _tree_fingerprint(root: Path) -> tuple[int, float]:
    """Número de ficheros y mtime más reciente: basta para invalidar."""
    ficheros = _safe_files(root, limit=10_000)
    return len(ficheros), max((f.stat().st_mtime for f in ficheros), default=0.0)


def _cached_analysis(path: str) -> dict[str, Any]:
    try:
        root = _safe_repo_path(path)
    except ValueError as exc:
        return {"error": str(exc)}
    if not root.is_dir():
        return {"error": f"no existe el directorio {root}"}
    huella = _tree_fingerprint(root)
    cacheado = _ANALYSIS_CACHE.get(str(root))
    if cacheado and cacheado[0] == huella:
        return cacheado[1]
    resultado = run_static_analysis(path)
    if "error" not in resultado:
        _store_analysis(root, huella, resultado)
    return resultado


def propose_fixes(path: str, max_items: int = 10) -> dict[str, Any]:
    """Prioriza hallazgos para que el LLM del agente redacte propuestas.

    Reutiliza el último análisis del mismo repo si no ha cambiado: volver a
    lanzar ruff+bandit+radon desde cero duplicaba un trabajo que puede
    costar minutos, y el flujo normal del agente es analizar y luego pedir
    propuestas.
    """
    analysis = _cached_analysis(path)
    if "error" in analysis:
        return analysis
    ordered = sorted(
        analysis["findings"],
        key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["path"], f["line"]),
    )[:max_items]
    return {
        "path": analysis["path"],
        "priorizados": ordered,
        "summary": analysis["summary"],
        "instruccion": (
            "Redacta para cada hallazgo priorizado una propuesta de corrección "
            "concreta (qué cambiar, por qué y riesgo si no se corrige). "
            "La redacción es tarea del LLM del agente."
        ),
    }


mcp.tool()(clone_repo)
mcp.tool()(run_static_analysis)
mcp.tool()(propose_fixes)
mcp.tool()(delete_repo)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
