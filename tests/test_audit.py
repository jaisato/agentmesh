"""Auditoría: cadena de hashes íntegra, tampering detectado, append-only real."""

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


def test_update_y_delete_bloqueados_por_trigger(audit, tmp_path):
    audit.record(actor="x", agent="datos", tool="t", decision="allow", detail="v")
    conn = sqlite3.connect(audit._path)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("UPDATE audit SET detail = 'hack' WHERE id = 1")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM audit")
    conn.close()
