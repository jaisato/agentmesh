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
    total = sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
    return total / (1024 * 1024)


def _safe_repo_path(raw: str) -> Path:
    path = Path(raw).resolve()
    if not path.is_relative_to(_workdir()):
        raise ValueError(f"ruta fuera del workdir de repos ({_workdir()})")
    return path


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

    target = _workdir() / f"repo-{uuid.uuid4().hex[:8]}"
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch", url, str(target)],
            check=True,
            capture_output=True,
            timeout=180,
        )
    except subprocess.CalledProcessError as exc:
        return {"error": f"git clone falló: {exc.stderr.decode(errors='replace')[:400]}"}
    except subprocess.TimeoutExpired:
        shutil.rmtree(target, ignore_errors=True)
        return {"error": "git clone superó el tiempo máximo (180 s)"}

    size_mb = _dir_size_mb(target)
    if size_mb > _max_repo_mb():
        shutil.rmtree(target, ignore_errors=True)
        return {"error": f"repo de {size_mb:.1f} MB supera el límite de {_max_repo_mb()} MB"}
    return {"path": str(target), "size_mb": round(size_mb, 2), "url": url}


def _basic_analysis(root: Path) -> list[dict[str, Any]]:
    """Análisis propio sin herramientas externas (determinista, stdlib)."""
    findings: list[dict[str, Any]] = []
    py_files = sorted(root.rglob("*.py"))[:500]
    for file in py_files:
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(file.relative_to(root))
        lines = text.splitlines()

        for lineno, line in enumerate(lines, 1):
            if re.search(r"#\s*(TODO|FIXME|HACK|XXX)\b", line):
                findings.append({
                    "tool": "basic", "rule": "todo-pendiente", "severity": "info",
                    "path": rel, "line": lineno,
                    "message": f"Marcador pendiente: {line.strip()[:120]}",
                })
            for name, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "tool": "basic", "rule": f"posible-secreto-{name}",
                        "severity": "critical", "path": rel, "line": lineno,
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
        ["ruff", "check", "--output-format", "json", "--exit-zero", str(root)],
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
        ["bandit", "-r", "-f", "json", "-q", str(root)],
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

    py_files = list(root.rglob("*.py"))
    summary = {
        "ficheros_python": len(py_files),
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


def propose_fixes(path: str, max_items: int = 10) -> dict[str, Any]:
    """Prioriza hallazgos para que el LLM del agente redacte propuestas."""
    analysis = run_static_analysis(path)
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


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
