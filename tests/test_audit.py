"""Auditoría: cadena de hashes íntegra, tampering detectado, append-only real."""

import hashlib
import json
import sqlite3

import pytest

from agentmesh.guardrails.audit import AuditLog


def test_cadena_integra(audit):
    for i in range(5):
        audit.record(actor="test", agent="datos", tool=f"t{i}", decision="allow",
                     detail={"i": i})
    assert len(audit.entries()) == 5
    assert audit.verify_chain()


def test_tampering_rompe_la_cadena(tmp_path):
    log = AuditLog(tmp_path / "a.sqlite3")
    log.record(actor="x", agent="datos", tool="t", decision="allow", detail="uno")
    log.record(actor="x", agent="datos", tool="t", decision="allow", detail="dos")
    log.close()

    conn = sqlite3.connect(tmp_path / "a.sqlite3")
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit SET detail = 'manipulado' WHERE id = 1")
    conn.commit()
    conn.close()

    reopened = AuditLog(tmp_path / "a.sqlite3")
    assert not reopened.verify_chain()
    reopened.close()


def test_borrar_una_entrada_y_recalcular_la_cadena_se_detecta(tmp_path):
    """La cadena debe estar KEYED: recalcularla no debe poder falsificarse.

    Con SHA-256 pelado y un GENESIS público, quien tenga acceso al fichero
    podía tirar los triggers, borrar un evento y regenerar todos los hashes
    desde cero: ``verify_chain()`` volvía a decir ``True`` y la manipulación
    quedaba invisible. Ese es justo el escenario que la auditoría promete
    detectar.
    """
    db = tmp_path / "a.sqlite3"
    log = AuditLog(db)
    for i in range(4):
        log.record(actor="x", agent="datos", tool=f"t{i}", decision="allow", detail=f"evento-{i}")
    assert log.verify_chain()
    log.close()

    # El atacante borra el evento 2 y reconstruye la cadena entera.
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER audit_no_delete")
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("DELETE FROM audit WHERE id = 2")
    filas = conn.execute(
        "SELECT id, ts, actor, agent, tool, decision, detail FROM audit ORDER BY id"
    ).fetchall()
    prev = "0" * 64
    for fila in filas:
        payload = {
            "ts": fila[1], "actor": fila[2], "agent": fila[3],
            "tool": fila[4], "decision": fila[5], "detail": fila[6],
        }
        nuevo = hashlib.sha256(
            (prev + json.dumps(payload, sort_keys=True, ensure_ascii=False)).encode("utf-8")
        ).hexdigest()
        conn.execute("UPDATE audit SET prev_hash = ?, hash = ? WHERE id = ?",
                     (prev, nuevo, fila[0]))
        prev = nuevo
    conn.commit()
    conn.close()

    reabierto = AuditLog(db)
    assert not reabierto.verify_chain(), "la cadena reforjada debería detectarse"
    reabierto.close()


def test_update_y_delete_bloqueados_por_trigger(audit, tmp_path):
    audit.record(actor="x", agent="datos", tool="t", decision="allow", detail="v")
    conn = sqlite3.connect(audit._path)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE audit SET detail = 'hack' WHERE id = 1")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM audit")
    conn.close()


def test_verify_status_es_una_foto_fija_con_escrituras_concurrentes(audit, monkeypatch):
    """head_hash y total_entries deben corresponder a lo que se verificó."""
    for i in range(3):
        audit.record(actor="x", agent="datos", tool=f"t{i}", decision="allow", detail=str(i))
    cabeza = audit.entries()[-1]["hash"]

    original = audit.entries
    escrito = False

    def entries_con_escritura(**kwargs):
        nonlocal escrito
        if not escrito:  # otro proceso añade un evento en mitad de la verificación
            escrito = True
            audit.record(actor="x", agent="datos", tool="tarde", decision="allow", detail="")
        return original(**kwargs)

    monkeypatch.setattr(audit, "entries", entries_con_escritura)
    estado = audit.verify_status()
    assert estado == {
        "valid": True,
        "total_entries": 3,
        "head_hash": cabeza,
        "broken_at_id": None,
    }
