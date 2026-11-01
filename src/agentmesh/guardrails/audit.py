"""Auditoría append-only con hash encadenado.

Cada llamada a tool (permitida o denegada) se registra en una tabla
sqlite con ``hash = SHA-256(hash_anterior + JSON canónico del evento)``.
Cualquier alteración o borrado posterior rompe la cadena y lo detecta
``verify_chain()``. Triggers SQL impiden UPDATE/DELETE (append-only real).

Límites de la detección dentro del propio fichero: borrar la **cola** de la
cadena no deja ningún eslabón que falle; se detecta porque ``sqlite_sequence``
recuerda el mayor ``id`` emitido, pero quien pueda escribir el fichero puede
también retocar esa tabla. La garantía fuerte exige **anclar fuera del
fichero** el ``head_hash`` (y ``total_entries``) que devuelve ``verify_status()``
—y ``GET /audit/verify``— y comparar con esa ancla en verificaciones
posteriores: una cadena válida cuyo ``total_entries`` o ``head_hash`` ya no
cuadran con la ancla ha sido truncada o reconstruida.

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
                # El siguiente id no sale solo de la última fila presente:
                # sqlite_sequence recuerda el mayor id emitido alguna vez, así
                # que si alguien borró la cola de la cadena el hueco se
                # conserva (y verify_status lo reporta) en vez de reutilizar
                # los ids borrados y «curar» la cadena con los eventos nuevos.
                entry_id = max(row[0] if row else 0, self._issued_max_id()) + 1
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

    def _issued_max_id(self) -> int:
        """Mayor ``id`` emitido alguna vez según ``sqlite_sequence`` (0 si ninguno).

        Se llama dentro de la transacción o del lock del llamador.
        """
        row = self._conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'audit'"
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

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
        before_id: int | None = None,
        agent: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
        order: str = "asc",
    ) -> list[dict[str, Any]]:
        """Eventos filtrables y paginables por cursor.

        ``after_id`` y ``before_id`` acotan la ventana de ids (exclusivos);
        ``order`` fija el sentido: ``asc`` (orden de inserción) o ``desc``
        (el más reciente primero: «los últimos N» sin recorrer el registro,
        que es lo que necesita el panel de la UI).

        La lectura toma el mismo lock que la escritura: la conexión es
        compartida (``check_same_thread=False``) y leerla mientras se
        escribe no es seguro.
        """
        if order not in ("asc", "desc"):
            raise ValueError(f"order debe ser 'asc' o 'desc', no {order!r}")
        clauses = ["id > ?"]
        params: list[Any] = [after_id]
        if before_id is not None:
            clauses.append("id < ?")
            params.append(before_id)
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
        sentido = " DESC" if order == "desc" else ""
        query = (
            f"SELECT {', '.join(self._COLS)} FROM audit WHERE {where_sql} ORDER BY id{sentido}"
        )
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

        Semántica del diagnóstico cuando ``valid`` es False:

        - ``broken_at_id`` es el ``id`` del primer eslabón almacenado que no
          cuadra (hash o ``prev_hash`` incorrectos, o un ``id`` distinto del
          esperado) y ``expected_id`` el que la cadena esperaba en ese punto.
          Si faltan eventos intermedios difieren: con el 2 borrado se
          reporta ``broken_at_id=3, expected_id=2`` (el hueco empieza en
          ``expected_id``).
        - Si lo borrado es la **cola** no hay eslabón que falle; se detecta
          comparando ``MAX(id)`` con el mayor ``id`` emitido que recuerda
          ``sqlite_sequence`` y se reporta ``broken_at_id = expected_id =
          MAX(id) + 1``. Es una mitigación: la garantía fuerte exige anclar
          ``head_hash`` fuera del fichero (ver el docstring del módulo).
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*), MAX(id),"
                " (SELECT hash FROM audit ORDER BY id DESC LIMIT 1),"
                " (SELECT seq FROM sqlite_sequence WHERE name = 'audit') FROM audit"
            ).fetchone()
        total_entries = int(row[0]) if row else 0
        last_id = int(row[1]) if row and row[1] is not None else 0
        stored_head = str(row[2]) if row and row[2] is not None else GENESIS
        issued_id = int(row[3]) if row and row[3] is not None else 0

        def resultado(
            broken_at_id: int | None, expected_id: int | None = None
        ) -> dict[str, Any]:
            return {
                "valid": broken_at_id is None,
                "total_entries": total_entries,
                "head_hash": stored_head,
                "broken_at_id": broken_at_id,
                "expected_id": expected_id,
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
                    return resultado(entry["id"], expected_id)
                payload = {
                    k: entry[k]
                    for k in ("id", "ts", "actor", "agent", "tool", "decision", "detail")
                }
                esperado = _entry_hash(prev, payload, self._secret)
                # En bytes: con str, compare_digest lanza TypeError si el
                # valor almacenado trae algún carácter no ASCII.
                if not hmac.compare_digest(str(entry["hash"]).encode(), esperado.encode()):
                    return resultado(entry["id"], expected_id)
                prev = entry["hash"]
                expected_id += 1
            after = lote[-1]["id"]
        # La cabeza leída en la foto debe ser el último eslabón verificado.
        if prev != stored_head:
            return resultado(last_id or None, last_id or None)
        # Se emitieron ids más allá del último presente: la cola se ha borrado.
        if issued_id > last_id:
            return resultado(last_id + 1, last_id + 1)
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
) -> list[dict[str, Any]]:
    """Últimos ``recent_limit`` eventos de ``/audit``, en orden de inserción.

    Una sola petición con ``order=desc``: antes se recorría el registro
    entero desde ``after_id=0`` (páginas de 200) en cada rerun del panel.
    """
    query = f"/audit?limit={recent_limit}&order=desc"
    if decision and decision != "todas":
        query += f"&decision={decision}"
    batch = get_fn(query) or []
    return list(reversed(batch))


def audit_error_message(status_code: int | None, detail: str | None = None) -> str:
    """Texto del panel cuando ``/audit`` no responde 200 (503 sin token, 401, red…)."""
    if status_code == 503:
        texto = detail or "la auditoría requiere AM_API_TOKEN"
        return texto[:1].upper() + texto[1:]
    if status_code == 401:
        return "Auditoría no disponible: el AM_API_TOKEN de la UI no coincide con el de la API."
    if status_code is not None:
        return f"No se pudo consultar la auditoría (HTTP {status_code})."
    return "No se pudo consultar la auditoría (la API no responde)."


def format_audit_overview(
    verify: dict[str, Any], entries: list[dict[str, Any]]
) -> dict[str, Any]:
    """Formatea el resumen de integridad y filas recientes para la UI o CLI."""
    valid = bool(verify.get("valid", False))
    total = int(verify.get("total_entries", 0))
    head = str(verify.get("head_hash", GENESIS))
    broken_at = verify.get("broken_at_id")
    expected = verify.get("expected_id")
    if valid:
        status_text = f"Cadena íntegra ({total} eventos · head {head[:12]}…)"
    elif expected is not None and expected != broken_at:
        status_text = (
            f"Cadena rota en id={broken_at}: faltan eventos desde id={expected}"
            f" ({total} eventos · head {head[:12]}…)"
        )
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
