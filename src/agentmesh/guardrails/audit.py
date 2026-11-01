"""Auditoría append-only con hash encadenado.

Cada llamada a tool (permitida o denegada) se registra en una tabla
sqlite con ``hash = SHA-256(hash_anterior + JSON canónico del evento)``.
Cualquier alteración o borrado posterior rompe la cadena y lo detecta
``verify_chain()``. Triggers SQL impiden UPDATE/DELETE (append-only real).

TODO(jairo): backend Postgres para producción multi-réplica (misma
interfaz; la cadena de hashes no cambia).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

# Sin clave, la «cadena a prueba de manipulación» no lo es: con acceso al
# fichero basta tirar los triggers, borrar un evento y recalcular los hashes
# desde el GENESIS público para que verify_chain() vuelva a decir True. Con
# HMAC hay que conocer además el secreto. El `id` entra en el payload firmado
# para que truncar la tabla tampoco pase desapercibido.
_SECRET_ENV = "AM_AUDIT_SECRET"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    agent TEXT NOT NULL,
    tool TEXT NOT NULL,
    decision TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update
    BEFORE UPDATE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit es append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete
    BEFORE DELETE ON audit
    BEGIN SELECT RAISE(ABORT, 'audit es append-only'); END;
"""


def _entry_hash(prev_hash: str, payload: dict[str, Any], secret: str) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hmac.new(
        secret.encode("utf-8"), (prev_hash + canonical).encode("utf-8"), hashlib.sha256
    ).hexdigest()


class AuditLog:
    """Registro de auditoría con cadena de hashes sobre sqlite.

    Operaciones cortas y síncronas; desde código async se invoca vía
    ``asyncio.to_thread`` si la latencia importa.
    """

    def __init__(self, db_path: str | Path, secret: str | None = None) -> None:
        self._path = Path(db_path)
        if self._path.parent and str(self._path.parent) not in ("", "."):
            self._path.parent.mkdir(parents=True, exist_ok=True)
        # Si no hay secreto configurado se deriva uno del propio fichero: la
        # cadena sigue siendo verificable en local y en tests, aunque la
        # garantía fuerte requiere un AM_AUDIT_SECRET fuera del alcance del
        # proceso que escribe (ver SECURITY.md).
        self._secret = secret or os.getenv(_SECRET_ENV) or f"local:{self._path.resolve()}"
        self._lock = threading.Lock()
        # `isolation_level=None` deja el control de la transacción en nuestras
        # manos: `record()` abre BEGIN IMMEDIATE para tomar el lock de
        # escritura ANTES de leer el último hash. Con un simple
        # `threading.Lock` dos procesos que compartieran el fichero (el caso
        # de las réplicas que documenta este módulo) leían el mismo
        # `prev_hash` y bifurcaban la cadena para siempre.
        self._conn = sqlite3.connect(self._path, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(_SCHEMA)

    def record(
        self,
        *,
        actor: str,
        agent: str,
        tool: str,
        decision: str,
        detail: dict[str, Any] | str = "",
    ) -> dict[str, Any]:
        """Añade un evento y devuelve la fila registrada (con su hash)."""
        if not isinstance(detail, str):
            detail = json.dumps(detail, ensure_ascii=False, default=str)
        ts = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = row[1] if row else GENESIS
                entry_id = (row[0] if row else 0) + 1
                payload = {
                    "id": entry_id,
                    "ts": ts,
                    "actor": actor,
                    "agent": agent,
                    "tool": tool,
                    "decision": decision,
                    "detail": detail,
                }
                entry_hash = _entry_hash(prev_hash, payload, self._secret)
                self._conn.execute(
                    "INSERT INTO audit (id, ts, actor, agent, tool, decision, detail,"
                    " prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (entry_id, ts, actor, agent, tool, decision, detail, prev_hash, entry_hash),
                )
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")
        return {**payload, "prev_hash": prev_hash, "hash": entry_hash}

    async def arecord(self, **kwargs: Any) -> dict[str, Any]:
        """Versión no bloqueante para los nodos y wrappers async.

        ``record`` hace I/O sqlite síncrono; llamarlo desde una corrutina
        bloquea el event loop que además está sirviendo el stream SSE.
        """
        return await asyncio.to_thread(lambda: self.record(**kwargs))

    _COLS = ("id", "ts", "actor", "agent", "tool", "decision", "detail", "prev_hash", "hash")

    def entries(
        self,
        *,
        limit: int | None = None,
        after_id: int = 0,
        agent: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
    ) -> list[dict[str, Any]]:
        """Eventos en orden de inserción, paginables y filtrables.

        La lectura toma el mismo lock que la escritura: la conexión es
        compartida (``check_same_thread=False``) y leerla mientras se
        escribe no es seguro.
        """
        clauses = ["id > ?"]
        params: list[Any] = [after_id]
        if agent is not None:
            clauses.append("agent = ?")
            params.append(agent)
        if tool is not None:
            clauses.append("tool = ?")
            params.append(tool)
        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision)
        where_sql = " AND ".join(clauses)
        query = f"SELECT {', '.join(self._COLS)} FROM audit WHERE {where_sql} ORDER BY id"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
        with self._lock:
            rows = self._conn.execute(query, tuple(params)).fetchall()
        return [dict(zip(self._COLS, row, strict=True)) for row in rows]

    def verify_status(self) -> dict[str, Any]:
        """Verifica la cadena HMAC completa y devuelve diagnóstico detallado.

        Se verifica una foto fija: el recuento, la cabeza y el último ``id``
        se leen juntos y solo se recorren los eventos hasta ese ``id``. Si no,
        con escrituras concurrentes se verificaban eventos posteriores a la
        foto y ``head_hash``/``total_entries`` no correspondían a lo verificado.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*), MAX(id),"
                " (SELECT hash FROM audit ORDER BY id DESC LIMIT 1) FROM audit"
            ).fetchone()
        total_entries = int(row[0]) if row else 0
        last_id = int(row[1]) if row and row[1] is not None else 0
        stored_head = str(row[2]) if row and row[2] is not None else GENESIS

        def resultado(broken_at_id: int | None) -> dict[str, Any]:
            return {
                "valid": broken_at_id is None,
                "total_entries": total_entries,
                "head_hash": stored_head,
                "broken_at_id": broken_at_id,
            }

        prev = GENESIS
        expected_id = 1
        after = 0
        while after < last_id:
            lote = self.entries(limit=500, after_id=after)
            if not lote:
                break
            for entry in lote:
                if entry["id"] > last_id:
                    break
                if entry["id"] != expected_id or entry["prev_hash"] != prev:
                    return resultado(entry["id"])
                payload = {
                    k: entry[k]
                    for k in ("id", "ts", "actor", "agent", "tool", "decision", "detail")
                }
                if entry["hash"] != _entry_hash(prev, payload, self._secret):
                    return resultado(entry["id"])
                prev = entry["hash"]
                expected_id += 1
            after = lote[-1]["id"]
        # La cabeza leída en la foto debe ser el último eslabón verificado.
        if prev != stored_head:
            return resultado(last_id or None)
        return resultado(None)

    def verify_chain(self) -> bool:
        """Recalcula la cadena completa; False si algún eslabón no cuadra.

        Se recorre por lotes para no cargar toda la tabla en memoria.
        """
        return bool(self.verify_status()["valid"])

    def close(self) -> None:
        self._conn.close()


def fetch_recent_audit_entries(
    get_fn: Any,
    *,
    decision: str = "todas",
    recent_limit: int = 20,
    page_size: int = 200,
) -> list[dict[str, Any]]:
    """Recorre `/audit` con cursor `after_id` y devuelve los últimos `recent_limit` eventos."""
    collected: list[dict[str, Any]] = []
    after_id = 0
    while True:
        query = f"/audit?limit={page_size}&after_id={after_id}"
        if decision and decision != "todas":
            query += f"&decision={decision}"
        batch = get_fn(query)
        if not batch:
            break
        collected.extend(batch)
        if len(collected) > recent_limit:
            collected = collected[-recent_limit:]
        if len(batch) < page_size:
            break
        after_id = int(batch[-1]["id"])
    return collected


def format_audit_overview(
    verify: dict[str, Any], entries: list[dict[str, Any]]
) -> dict[str, Any]:
    """Formatea el resumen de integridad y filas recientes para la UI o CLI."""
    valid = bool(verify.get("valid", False))
    total = int(verify.get("total_entries", 0))
    head = str(verify.get("head_hash", GENESIS))
    broken_at = verify.get("broken_at_id")
    if valid:
        status_text = f"Cadena íntegra ({total} eventos · head {head[:12]}…)"
    else:
        status_text = f"Cadena rota en id={broken_at} ({total} eventos · head {head[:12]}…)"
    rows = [
        {
            "id": e.get("id"),
            "agent": e.get("agent", ""),
            "tool": e.get("tool", ""),
            "decision": e.get("decision", ""),
            "hash": str(e.get("hash", ""))[:10],
        }
        for e in reversed(entries)
    ]
    return {
        "valid": valid,
        "status_text": status_text,
        "rows": rows,
    }
