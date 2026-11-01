"""Auditoría: cadena de hashes íntegra, tampering detectado, append-only real."""

import hashlib
import json
import sqlite3

import pytest

from agentmesh.guardrails.audit import (
    AuditLog,
    audit_error_message,
    fetch_recent_audit_entries,
    format_audit_overview,
)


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
        "expected_id": None,
    }


def _borrar(db, where: str) -> None:
    """Lo que haría quien tenga el fichero: tirar el trigger y borrar."""
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER audit_no_delete")
    conn.execute(f"DELETE FROM audit WHERE {where}")
    conn.commit()
    conn.close()


def _poblar(db, n: int) -> list[dict]:
    log = AuditLog(db)
    filas = [
        log.record(actor="x", agent="datos", tool=f"t{i}", decision="allow", detail=f"e-{i}")
        for i in range(1, n + 1)
    ]
    assert log.verify_chain()
    log.close()
    return filas


def test_borrar_la_cola_se_detecta_aunque_ningun_eslabon_falle(tmp_path):
    """Sin el último evento la cadena restante es perfecta: antes decía valid=True."""
    db = tmp_path / "a.sqlite3"
    filas = _poblar(db, 4)
    _borrar(db, "id = 4")

    reabierto = AuditLog(db)
    estado = reabierto.verify_status()
    reabierto.close()
    assert estado == {
        "valid": False,
        "total_entries": 3,
        "head_hash": filas[2]["hash"],
        "broken_at_id": 4,
        "expected_id": 4,
    }


def test_borrar_varios_de_la_cola_apunta_al_primer_id_que_falta(tmp_path):
    db = tmp_path / "a.sqlite3"
    _poblar(db, 6)
    _borrar(db, "id >= 4")
    reabierto = AuditLog(db)
    estado = reabierto.verify_status()
    reabierto.close()
    assert (estado["valid"], estado["total_entries"], estado["broken_at_id"]) == (False, 3, 4)


def test_tras_borrar_la_cola_los_eventos_nuevos_no_cierran_el_hueco(tmp_path):
    """Los ids no se reutilizan: el siguiente evento sale de sqlite_sequence, no de MAX(id).

    Si no, bastaba esperar a que el sistema escribiera un evento nuevo para
    que la cola borrada quedara «curada» (id 4 otra vez, MAX(id) == seq).
    """
    db = tmp_path / "a.sqlite3"
    _poblar(db, 4)
    _borrar(db, "id = 4")

    reabierto = AuditLog(db)
    nuevo = reabierto.record(actor="x", agent="datos", tool="t", decision="allow", detail="n")
    assert nuevo["id"] == 5
    assert nuevo["prev_hash"] == reabierto.entries()[-2]["hash"]  # encadena con el 3 presente
    estado = reabierto.verify_status()
    reabierto.close()
    assert estado["valid"] is False
    assert estado["total_entries"] == 4
    assert (estado["broken_at_id"], estado["expected_id"]) == (5, 4)


def test_truncar_toda_la_tabla_y_volver_a_escribir_se_detecta(tmp_path):
    db = tmp_path / "a.sqlite3"
    _poblar(db, 3)
    _borrar(db, "1 = 1")
    reabierto = AuditLog(db)
    assert reabierto.record(actor="x", agent="datos", tool="t", decision="allow")["id"] == 4
    estado = reabierto.verify_status()
    reabierto.close()
    assert estado["valid"] is False
    assert (estado["broken_at_id"], estado["expected_id"], estado["total_entries"]) == (4, 1, 1)


def test_hueco_intermedio_distingue_el_eslabon_roto_del_id_esperado(tmp_path):
    """Con el 2 borrado el primer eslabón que no cuadra es el 3; el hueco empieza en el 2."""
    db = tmp_path / "a.sqlite3"
    _poblar(db, 4)
    _borrar(db, "id = 2")
    reabierto = AuditLog(db)
    estado = reabierto.verify_status()
    reabierto.close()
    assert estado["valid"] is False
    assert estado["total_entries"] == 3
    assert (estado["broken_at_id"], estado["expected_id"]) == (3, 2)
    resumen = format_audit_overview(estado, [])
    assert "Cadena rota en id=3: faltan eventos desde id=2" in resumen["status_text"]


def test_hash_manipulado_broken_y_expected_coinciden(tmp_path):
    db = tmp_path / "a.sqlite3"
    _poblar(db, 3)
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit SET hash = 'ñ-no-ascii' WHERE id = 2")  # tampoco debe reventar
    conn.commit()
    conn.close()
    reabierto = AuditLog(db)
    estado = reabierto.verify_status()
    reabierto.close()
    assert (estado["valid"], estado["broken_at_id"], estado["expected_id"]) == (False, 2, 2)
    assert "Cadena rota en id=2 (" in format_audit_overview(estado, [])["status_text"]


def test_entries_order_desc_before_id_y_filtros(audit):
    decisiones = ["allow", "deny", "allow", "deny", "error", "allow"]
    for i, decision in enumerate(decisiones, start=1):
        audit.record(actor="x", agent="datos", tool=f"t{i}", decision=decision, detail="")

    ids = lambda filas: [f["id"] for f in filas]  # noqa: E731
    assert ids(audit.entries(order="desc", limit=2)) == [6, 5]
    assert ids(audit.entries(order="desc")) == [6, 5, 4, 3, 2, 1]
    assert ids(audit.entries(order="asc", limit=2)) == [1, 2]
    # Ventana exclusiva por los dos extremos, en ambos sentidos.
    assert ids(audit.entries(after_id=2, before_id=5)) == [3, 4]
    assert ids(audit.entries(after_id=2, before_id=5, order="desc")) == [4, 3]
    assert ids(audit.entries(order="desc", before_id=5, limit=2)) == [4, 3]
    assert ids(audit.entries(before_id=1)) == []
    # Combinado con filtros: los últimos N de una decisión concreta.
    assert ids(audit.entries(order="desc", decision="allow", limit=2)) == [6, 3]
    assert ids(audit.entries(order="desc", decision="deny", before_id=4)) == [2]
    with pytest.raises(ValueError, match="order"):
        audit.entries(order="sideways")


def test_fetch_recent_audit_entries_hace_una_sola_peticion_descendente():
    peticiones = []

    def get_fn(query):
        peticiones.append(query)
        return [{"id": 9}, {"id": 8}, {"id": 7}]  # como responde la API con order=desc

    recientes = fetch_recent_audit_entries(get_fn, decision="deny", recent_limit=3)
    assert peticiones == ["/audit?limit=3&order=desc&decision=deny"]
    assert [r["id"] for r in recientes] == [7, 8, 9]  # orden de inserción para la UI

    assert fetch_recent_audit_entries(lambda q: [], recent_limit=20) == []
    assert fetch_recent_audit_entries(lambda q: None) == []


def test_audit_error_message_segun_codigo():
    sin_token = audit_error_message(503, "la auditoría requiere AM_API_TOKEN: define el token")
    assert sin_token.startswith("La auditoría requiere AM_API_TOKEN")
    assert "AM_API_TOKEN" in audit_error_message(503, None)
    assert "no coincide" in audit_error_message(401)
    assert "HTTP 500" in audit_error_message(500)
    assert "no responde" in audit_error_message(None)
