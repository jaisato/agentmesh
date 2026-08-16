"""Auditoría append-only con hash encadenado.

Cada llamada a tool (permitida o denegada) se registra en una tabla
sqlite con ``hash = SHA-256(hash_anterior + JSON canónico del evento)``.
Cualquier alteración o borrado posterior rompe la cadena y lo detecta
``verify_chain()``. Triggers SQL impiden UPDATE/DELETE (append-only real).

TODO(jairo): backend Postgres para producción multi-réplica (misma
interfaz; la cadena de hashes no cambia).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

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


def _entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


class AuditLog:
    """Registro de auditoría con cadena de hashes sobre sqlite.

    Operaciones cortas y síncronas; desde código async se invoca vía
    ``asyncio.to_thread`` si la latencia importa.
    """

    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)
        if self._path.parent and str(self._path.parent) not in ("", "."):
            self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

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
            row = self._conn.execute(
                "SELECT hash FROM audit ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row[0] if row else GENESIS
            payload = {
                "ts": ts,
                "actor": actor,
                "agent": agent,
                "tool": tool,
                "decision": decision,
                "detail": detail,
            }
            entry_hash = _entry_hash(prev_hash, payload)
            self._conn.execute(
                "INSERT INTO audit (ts, actor, agent, tool, decision, detail,"
                " prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ts, actor, agent, tool, decision, detail, prev_hash, entry_hash),
            )
            self._conn.commit()
        return {**payload, "prev_hash": prev_hash, "hash": entry_hash}

    def entries(self) -> list[dict[str, Any]]:
        """Devuelve todos los eventos en orden de inserción."""
        cur = self._conn.execute(
            "SELECT ts, actor, agent, tool, decision, detail, prev_hash, hash"
            " FROM audit ORDER BY id"
        )
        cols = ["ts", "actor", "agent", "tool", "decision", "detail", "prev_hash", "hash"]
        return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]

    def verify_chain(self) -> bool:
        """Recalcula la cadena completa; False si algún eslabón no cuadra."""
        prev = GENESIS
        for entry in self.entries():
            payload = {k: entry[k] for k in ("ts", "actor", "agent", "tool", "decision", "detail")}
            if entry["prev_hash"] != prev or entry["hash"] != _entry_hash(prev, payload):
                return False
            prev = entry["hash"]
        return True

    def close(self) -> None:
        self._conn.close()
