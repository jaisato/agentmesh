"""API FastAPI con grafo mockeado y registry falso (sin MCP, sin LLM)."""

import json
from types import SimpleNamespace

from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage, ToolMessage

from agentmesh.api.app import create_app
from agentmesh.api.tokens import verify_approval_token
from agentmesh.config import Settings

SECRET = "secreto-api-test"

APPROVAL_INTERRUPT = {
    "type": "approval",
    "tool": "send_email",
    "args": {"draft_id": "d-1", "to": "equipo@example.com", "subject": "S", "body": "B"},
}


def snapshot(messages=None, interrupt=None, next_nodes=()):
    tasks = []
    if interrupt is not None:
        tasks.append(SimpleNamespace(interrupts=[SimpleNamespace(value=interrupt)]))
    return SimpleNamespace(values={"messages": messages or []}, tasks=tasks, next=next_nodes)


class FakeGraph:
    """Duck-type mínimo de CompiledStateGraph para la API."""

    def __init__(self, snap=None):
        self.checkpointer = None
        self.snap = snap or snapshot()
        self.last_invoke_input = None

    async def astream(self, graph_input, config, stream_mode=None):
        yield ("updates", {"supervisor": {"route": "comunicaciones"}})
        yield ("messages", (AIMessageChunk(content="Redactando"),
                            {"langgraph_node": "comunicaciones"}))
        yield ("updates", {"comunicaciones": {"messages": [
            AIMessage(content="", tool_calls=[{
                "name": "draft_email", "id": "c1", "type": "tool_call",
                "args": {"to": "equipo@example.com"},
            }]),
            ToolMessage(content="draft_id=d-1", tool_call_id="c1", name="draft_email"),
        ]}})
        yield ("updates", {"__interrupt__": (SimpleNamespace(value=APPROVAL_INTERRUPT),)})

    async def aget_state(self, config):
        return self.snap

    async def ainvoke(self, graph_input, config):
        self.last_invoke_input = graph_input
        return {"messages": [AIMessage(content="turno completado tras reanudar")]}


class FakeRegistry:
    def __init__(self, running=()):
        self.running = set(running)
        self.cancelled = []

    def register(self, thread_id, task):
        pass

    def cancel(self, thread_id):
        if thread_id in self.running:
            # Como el registry real: una vez cancelada deja de estar viva,
            # así el apagado del lifespan no vuelve a cancelarla.
            self.running.discard(thread_id)
            self.cancelled.append(thread_id)
            return True
        return False

    def is_running(self, thread_id):
        return thread_id in self.running

    def active_threads(self):
        return list(self.running)


def _provider(graph):
    async def provider():
        return graph

    return provider


def make_client(graph, registry=None):
    app = create_app(
        graph_provider=_provider(graph),
        registry=registry or FakeRegistry(),
        settings=Settings(approval_secret=SECRET),
    )
    return TestClient(app)


def parse_sse(lines):
    events = []
    current = None
    for line in lines:
        if line.startswith("event:"):
            current = line.split(":", 1)[1].strip()
        elif line.startswith("data:") and current:
            events.append((current, json.loads(line.split(":", 1)[1].strip() or "{}")))
    return events


def test_health():
    with make_client(FakeGraph()) as client:
        data = client.get("/health").json()
        assert data["status"] == "ok"
        assert data["graph_ready"] is True


def test_chat_streamea_eventos_tipados():
    with make_client(FakeGraph()) as client:
        with client.stream("POST", "/chat", json={"message": "redacta un email"}) as response:
            assert response.status_code == 200
            events = parse_sse(response.iter_lines())
    names = [name for name, _ in events]
    assert names[0] == "session"
    for expected in ("node", "token", "tool_call", "tool_result", "interrupt", "done"):
        assert expected in names, f"falta evento {expected} en {names}"
    done = dict(events)["done"]
    assert done["interrupted"] is True
    interrupt = dict(events)["interrupt"]
    assert interrupt["tool"] == "send_email"


class GrafoQueFalla(FakeGraph):
    """El grafo revienta a mitad de turno con datos personales en el mensaje."""

    async def astream(self, graph_input, config, stream_mode=None):
        yield ("updates", {"supervisor": {"route": "comunicaciones"}})
        raise RuntimeError(
            "no se pudo guardar el turno de ana.perez@example.com (tel. 612 345 678) "
            "en http://db.interna:5432"
        )


def test_el_evento_error_redacta_los_datos_personales_del_detalle():
    """Regresión: `error.detail` era `str(exc)` tal cual, sin pasar por la redacción."""
    with make_client(GrafoQueFalla()) as client:
        with client.stream("POST", "/chat", json={"message": "hola"}) as response:
            events = parse_sse(response.iter_lines())
    assert [name for name, _ in events] == ["session", "node", "error"]
    detalle = dict(events)["error"]["detail"]
    assert "ana.perez@example.com" not in detalle and "612 345 678" not in detalle
    # Quien depura conserva el motivo: solo cambia el dato personal.
    assert detalle == (
        "no se pudo guardar el turno de [EMAIL-REDACTADO] (tel. [TELEFONO-REDACTADO]) "
        "en http://db.interna:5432"
    )


def test_approve_emite_token_hmac_valido_y_reanuda():
    graph = FakeGraph(snap=snapshot(interrupt=APPROVAL_INTERRUPT, next_nodes=("comunicaciones",)))
    with make_client(graph) as client:
        response = client.post(
            "/sessions/t1/approve", json={"approved": True, "edits": {"subject": "Nuevo"}}
        )
        assert response.status_code == 200
        body = response.json()
        assert body["token_issued"] is True
        assert "reanudar" in body["final"]

    command = graph.last_invoke_input
    resume = command.resume
    assert resume["approved"] is True
    assert resume["edits"] == {"subject": "Nuevo"}
    # El token firma el mensaje aprobado: lo que venía en el interrupt más
    # la edición del humano.
    aprobado = {"to": "equipo@example.com", "subject": "Nuevo", "body": "B"}
    assert verify_approval_token(resume["approval_token"], "d-1", SECRET, message=aprobado)
    # Y no vale para el asunto original ni para otro destinatario.
    assert not verify_approval_token(
        resume["approval_token"], "d-1", SECRET, message={**aprobado, "subject": "S"}
    )
    assert not verify_approval_token(
        resume["approval_token"], "d-1", SECRET, message={**aprobado, "to": "malo@evil.tld"}
    )


def test_approve_con_ediciones_null_firma_lo_mostrado():
    """`{"to": null}` significa «sin cambios»: se firma el destinatario mostrado
    y no se propaga como edición (el policy engine también lo descarta)."""
    graph = FakeGraph(snap=snapshot(interrupt=APPROVAL_INTERRUPT, next_nodes=("comunicaciones",)))
    with make_client(graph) as client:
        response = client.post(
            "/sessions/t1/approve",
            json={"approved": True,
                  "edits": {"to": None, "subject": "Nuevo", "body": None, "draft_id": "otro"}},
        )
        assert response.status_code == 200

    resume = graph.last_invoke_input.resume
    assert resume["edits"] == {"subject": "Nuevo"}
    assert resume["approved_args"] == {"to": "equipo@example.com", "subject": "Nuevo", "body": "B"}
    assert verify_approval_token(
        resume["approval_token"], "d-1", SECRET, message=resume["approved_args"]
    )
    # Y NO vale para el mensaje que firmaba la versión anterior (`to` a null).
    assert not verify_approval_token(
        resume["approval_token"], "d-1", SECRET,
        message={"to": None, "subject": "Nuevo", "body": None},
    )


def test_approve_con_todas_las_ediciones_null_no_propaga_ediciones():
    graph = FakeGraph(snap=snapshot(interrupt=APPROVAL_INTERRUPT, next_nodes=("comunicaciones",)))
    with make_client(graph) as client:
        assert client.post(
            "/sessions/t1/approve", json={"approved": True, "edits": {"to": None}}
        ).status_code == 200
    resume = graph.last_invoke_input.resume
    assert "edits" not in resume
    assert verify_approval_token(
        resume["approval_token"], "d-1", SECRET,
        message={"to": "equipo@example.com", "subject": "S", "body": "B"},
    )


def test_approve_sin_interrupt_pendiente_409():
    with make_client(FakeGraph(snap=snapshot())) as client:
        assert client.post("/sessions/t1/approve", json={}).status_code == 409


def test_cancel_con_registry_falso():
    registry = FakeRegistry(running={"t-activo"})
    with make_client(FakeGraph(), registry) as client:
        assert client.post("/sessions/t-activo/cancel").json()["cancelled"] is True
        assert client.post("/sessions/t-parado/cancel").status_code == 404
    assert registry.cancelled == ["t-activo"]


def test_resume_aclaracion_pendiente():
    clarify = {"type": "clarify", "question": "¿qué ciudad?"}
    graph = FakeGraph(snap=snapshot(interrupt=clarify, next_nodes=("clarify",)))
    with make_client(graph) as client:
        response = client.post("/sessions/t1/resume", json={"answer": "Valencia"})
        assert response.status_code == 200
    assert graph.last_invoke_input.resume == {"answer": "Valencia"}


def test_resume_sin_nada_pendiente_409():
    with make_client(FakeGraph(snap=snapshot())) as client:
        assert client.post("/sessions/t1/resume", json={}).status_code == 409


def test_resume_con_aprobacion_pendiente_redirige_a_approve():
    graph = FakeGraph(snap=snapshot(interrupt=APPROVAL_INTERRUPT, next_nodes=("x",)))
    with make_client(graph) as client:
        response = client.post("/sessions/t1/resume", json={})
        assert response.status_code == 409
        assert "approve" in response.json()["detail"]


def test_history_mapea_roles_e_interrupt():
    messages = [
        HumanMessage(content="redacta un email"),
        AIMessage(content="voy a ello"),
        ToolMessage(content="draft_id=d-1", tool_call_id="c1", name="draft_email"),
    ]
    graph = FakeGraph(snap=snapshot(messages=messages, interrupt=APPROVAL_INTERRUPT))
    with make_client(graph) as client:
        data = client.get("/sessions/t1/history").json()
    roles = [m["role"] for m in data["messages"]]
    assert roles == ["user", "assistant", "tool"]
    assert data["pending_interrupt"]["type"] == "approval"


def test_history_redacta_pii_de_los_resultados_de_tools():
    """Como el evento SSE `tool_result`: el historial no devuelve la PII en claro."""
    messages = [
        HumanMessage(content="manda el informe a ana.perez@example.com"),
        ToolMessage(
            content="Borrador d-1 para ana.perez@example.com (tel. 612 345 678)",
            tool_call_id="c1",
            name="draft_email",
        ),
    ]
    with make_client(FakeGraph(snap=snapshot(messages=messages))) as client:
        data = client.get("/sessions/t1/history").json()
    tool = data["messages"][1]
    assert tool["tool"] == "draft_email"
    assert "ana.perez@example.com" not in tool["content"]
    assert "612 345 678" not in tool["content"]
    assert "[EMAIL-REDACTADO]" in tool["content"] and "[TELEFONO-REDACTADO]" in tool["content"]
    # Lo que escribió el propio usuario se le devuelve tal cual.
    assert data["messages"][0]["content"] == "manda el informe a ana.perez@example.com"


def test_sessions_vacio_sin_checkpointer():
    with make_client(FakeGraph()) as client:
        assert client.get("/sessions").json() == []


def test_token_opcional_de_la_api():
    """Vacío = demo local sin fricción; definido = obligatorio.

    Sin autenticación, quien alcanzara el puerto podía leer el historial de
    cualquier sesión y aprobar sus envíos de email.
    """
    app = create_app(
        graph_provider=_provider(FakeGraph(snap=snapshot())),
        registry=FakeRegistry(),
        settings=Settings(approval_secret=SECRET, api_token="token-secreto"),
    )
    with TestClient(app) as client:
        # /health queda abierto: lo consultan los healthchecks del compose.
        assert client.get("/health").status_code == 200

        assert client.get("/sessions").status_code == 401
        assert client.get("/sessions/t1/history").status_code == 401
        assert client.post("/sessions/t1/approve", json={}).status_code == 401
        assert client.post("/sessions/t1/cancel").status_code == 401

        cabeceras = {"Authorization": "Bearer token-secreto"}
        assert client.get("/sessions", headers=cabeceras).status_code == 200
        assert client.get("/sessions", headers={"Authorization": "Bearer otro"}).status_code == 401
        # Un carácter no ASCII hacía que compare_digest lanzara TypeError (500).
        no_ascii = {"Authorization": "Bearer tökén".encode("latin-1")}
        assert client.get("/sessions", headers=no_ascii).status_code == 401


def test_sin_token_configurado_no_hay_friccion():
    with make_client(FakeGraph()) as client:
        assert client.get("/sessions").status_code == 200


def test_health_avisa_de_agentes_sin_tools():
    """`graph_ready: true` con los agentes vacíos era engañoso.

    Si los servidores MCP no respondían al arrancar, la plataforma quedaba
    inservible pero se declaraba sana.
    """
    with make_client(FakeGraph()) as client:
        app = client.app
        app.state.tools_by_agent = {"datos": ["geocode_city"], "comunicaciones": []}
        data = client.get("/health").json()
    assert data["status"] == "degraded"
    assert data["agentes_sin_tools"] == ["comunicaciones"]
    assert data["tools_por_agente"] == {"datos": 1, "comunicaciones": 0}


def test_approve_rechaza_si_ya_hay_una_ejecucion_en_curso():
    """Dos `ainvoke` a la vez sobre un thread entrelazan los checkpoints."""
    graph = FakeGraph(snap=snapshot(interrupt=APPROVAL_INTERRUPT, next_nodes=("comunicaciones",)))
    registry = FakeRegistry(running={"t1"})
    with make_client(graph, registry) as client:
        assert client.post("/sessions/t1/approve", json={"approved": True}).status_code == 409
        assert client.post("/sessions/t1/resume", json={}).status_code == 409


def test_approve_informa_de_un_interrupt_encadenado():
    """Un turno puede pausarse otra vez (aclaración -> aprobación).

    Sin exponerlo, la UI pintaba el turno como terminado mientras el grafo
    seguía esperando al humano.
    """
    class GraphQueVuelveAPausar(FakeGraph):
        async def ainvoke(self, graph_input, config):
            self.last_invoke_input = graph_input
            return {
                "messages": [],
                "__interrupt__": (
                    SimpleNamespace(value={"type": "clarify", "question": "¿cuál?"}),
                ),
            }

    graph = GraphQueVuelveAPausar(snap=snapshot(interrupt=APPROVAL_INTERRUPT, next_nodes=("x",)))
    with make_client(graph) as client:
        body = client.post("/sessions/t1/approve", json={"approved": True}).json()
    assert body["pending_interrupt"]["type"] == "clarify"


def test_un_turno_pausado_no_devuelve_respuesta_final():
    """Con el turno pausado manda el formulario, no un mensaje intermedio.

    Rebuscar el último AIMessage devolvía texto interno del agente (a veces
    el error crudo de una tool) y la UI lo pintaba como si fuera la
    respuesta al usuario.
    """
    class GraphPausado(FakeGraph):
        async def ainvoke(self, graph_input, config):
            self.last_invoke_input = graph_input
            return {
                "messages": [AIMessage(content="send_email is not a valid tool...")],
                "__interrupt__": (
                    SimpleNamespace(value={"type": "approval", "tool": "send_email"}),
                ),
            }

    graph = GraphPausado(snap=snapshot(interrupt=APPROVAL_INTERRUPT, next_nodes=("x",)))
    with make_client(graph) as client:
        body = client.post("/sessions/t1/approve", json={"approved": True}).json()
    assert body["final"] == "", f"se coló un mensaje intermedio: {body['final']!r}"
    assert body["pending_interrupt"]["type"] == "approval"


def test_audit_endpoints_listan_filtran_y_verifican_cadena(tmp_path):
    from agentmesh.guardrails.audit import AuditLog

    audit = AuditLog(tmp_path / "audit.sqlite3")
    audit.record(actor="u1", agent="datos", tool="geocode_city", decision="allow", detail="ok")
    audit.record(actor="u1", agent="comunicaciones", tool="send_email", decision="deny", detail="x")
    try:
        app = create_app(
            graph_provider=_provider(FakeGraph()),
            registry=FakeRegistry(),
            settings=Settings(approval_secret=SECRET, api_token="t-secreto"),
            audit=audit,
        )
        with TestClient(app) as client:
            assert client.get("/audit").status_code == 401
            assert client.get("/audit/verify").status_code == 401

            headers = {"Authorization": "Bearer t-secreto"}
            entries = client.get("/audit", headers=headers).json()
            assert len(entries) == 2
            assert [e["agent"] for e in entries] == ["datos", "comunicaciones"]

            solo_deny = client.get("/audit?decision=deny", headers=headers).json()
            assert len(solo_deny) == 1
            assert solo_deny[0]["tool"] == "send_email"

            def ids(query: str) -> list[int]:
                return [e["id"] for e in client.get(query, headers=headers).json()]

            # order=desc: los más recientes primero, acotable y combinable con filtros.
            assert ids("/audit?order=desc") == [2, 1]
            assert ids("/audit?order=desc&limit=1") == [2]
            assert ids("/audit?order=desc&before_id=2") == [1]
            assert ids("/audit?after_id=1&before_id=2") == []
            assert ids("/audit?before_id=-5") == []
            assert ids("/audit?order=desc&decision=allow") == [1]
            assert client.get("/audit?order=sideways", headers=headers).status_code == 422

            ver = client.get("/audit/verify", headers=headers).json()
            assert ver["valid"] is True
            assert ver["total_entries"] == 2
            assert ver["head_hash"] == entries[-1]["hash"]
            assert ver["broken_at_id"] is None
            assert ver["expected_id"] is None

            # Corromper el primer registro mantiene total_entries y head_hash reales
            audit._conn.execute("DROP TRIGGER audit_no_update")
            audit._conn.execute("UPDATE audit SET detail = 'manipulado' WHERE id = 1")
            ver_roto = client.get("/audit/verify", headers=headers).json()
            assert ver_roto["valid"] is False
            assert ver_roto["total_entries"] == 2
            assert ver_roto["head_hash"] == entries[-1]["hash"]
            assert ver_roto["broken_at_id"] == 1
            assert ver_roto["expected_id"] == 1

            from agentmesh.guardrails.audit import (
                fetch_recent_audit_entries,
                format_audit_overview,
            )

            recientes = fetch_recent_audit_entries(
                lambda q: client.get(q, headers=headers).json(), recent_limit=1
            )
            assert [r["id"] for r in recientes] == [2]

            resumen_ok = format_audit_overview(ver, entries)
            assert resumen_ok["valid"] is True
            assert "Cadena íntegra (2 eventos" in resumen_ok["status_text"]
            assert [r["id"] for r in resumen_ok["rows"]] == [2, 1]

            resumen_roto = format_audit_overview(ver_roto, entries)
            assert resumen_roto["valid"] is False
            assert "Cadena rota en id=1" in resumen_roto["status_text"]
    finally:
        audit.close()


def test_audit_sin_token_configurado_responde_503_y_el_resto_sigue_abierto(tmp_path):
    """Sin AM_API_TOKEN la demo local no autentica, pero la auditoría no se sirve."""
    from agentmesh.guardrails.audit import AuditLog

    audit = AuditLog(tmp_path / "audit.sqlite3")
    audit.record(actor="u1", agent="datos", tool="geocode_city", decision="allow", detail="ok")
    try:
        app = create_app(
            graph_provider=_provider(FakeGraph()),
            registry=FakeRegistry(),
            settings=Settings(approval_secret=SECRET),  # api_token vacío (el valor por defecto)
            audit=audit,
        )
        with TestClient(app) as client:
            for ruta in ("/audit", "/audit?order=desc&limit=20", "/audit/verify"):
                respuesta = client.get(ruta)
                assert respuesta.status_code == 503, ruta
                assert "la auditoría requiere AM_API_TOKEN" in respuesta.json()["detail"]
            # Mandar un token cualquiera no cambia nada: no hay ninguno configurado.
            assert client.get("/audit", headers={"Authorization": "Bearer x"}).status_code == 503
            # El resto de la API conserva el comportamiento de demo local.
            assert client.get("/sessions").status_code == 200
            assert client.get("/health").status_code == 200
    finally:
        audit.close()


def test_audit_con_token_configurado_exige_el_token_correcto(tmp_path):
    from agentmesh.guardrails.audit import AuditLog

    audit = AuditLog(tmp_path / "audit.sqlite3")
    try:
        app = create_app(
            graph_provider=_provider(FakeGraph()),
            registry=FakeRegistry(),
            settings=Settings(approval_secret=SECRET, api_token="t-secreto"),
            audit=audit,
        )
        with TestClient(app) as client:
            assert client.get("/audit").status_code == 401
            mal = {"Authorization": "Bearer otro"}
            assert client.get("/audit/verify", headers=mal).status_code == 401
            ok = {"Authorization": "Bearer t-secreto"}
            assert client.get("/audit", headers=ok).status_code == 200
            assert client.get("/audit/verify", headers=ok).json()["valid"] is True
    finally:
        audit.close()


def test_audit_usa_la_clave_de_settings_y_tambien_desde_env_file(tmp_path, monkeypatch):
    """AM_AUDIT_SECRET se leía con os.getenv: en el .env (fuera de compose) se ignoraba."""
    from agentmesh.guardrails.audit import AuditLog

    env = tmp_path / ".env"
    env.write_text(f"AM_APPROVAL_SECRET={SECRET}\nAM_AUDIT_SECRET=clave-de-auditoria\n")
    monkeypatch.setitem(Settings.model_config, "env_file", str(env))
    settings = Settings(audit_db=str(tmp_path / "audit.sqlite3"), api_token="t")
    assert settings.effective_audit_secret == "clave-de-auditoria"
    assert Settings(approval_secret=SECRET, audit_secret="").effective_audit_secret == SECRET

    # Eventos escritos por el grafo con la clave de Settings...
    escritor = AuditLog(settings.audit_db, secret="clave-de-auditoria")
    escritor.record(actor="u", agent="datos", tool="t", decision="allow", detail="x")
    escritor.close()
    # ...y verificados por la API, que abre el log con la misma clave.
    app = create_app(
        graph_provider=_provider(FakeGraph()), registry=FakeRegistry(), settings=settings
    )
    with TestClient(app) as client:
        ver = client.get("/audit/verify", headers={"Authorization": "Bearer t"}).json()
    assert ver["valid"] is True
    assert ver["total_entries"] == 1


class GrafoLento(FakeGraph):
    """``ainvoke`` no termina solo: hay que cancelarlo con POST /cancel."""

    def __init__(self, snap):
        super().__init__(snap)
        import threading

        self.arrancado = threading.Event()

    async def ainvoke(self, graph_input, config):
        import asyncio

        self.arrancado.set()
        await asyncio.sleep(30)
        return {"messages": [AIMessage(content="nunca")]}


def _cancelar_a_mitad(snap, path, body):
    """Lanza ``path`` en un hilo, lo cancela con /cancel y devuelve su respuesta."""
    import threading

    from agentmesh.api.registry import TaskRegistry

    graph = GrafoLento(snap)
    app = create_app(
        graph_provider=_provider(graph),
        registry=TaskRegistry(),
        settings=Settings(approval_secret=SECRET),
    )
    respuesta = {}
    with TestClient(app, raise_server_exceptions=False) as client:
        hilo = threading.Thread(
            target=lambda: respuesta.setdefault("r", client.post(path, json=body))
        )
        hilo.start()
        assert graph.arrancado.wait(10), "el grafo no llegó a arrancar"
        assert client.post("/sessions/t1/cancel").json()["cancelled"] is True
        hilo.join(10)
        assert not hilo.is_alive(), "la petición siguió colgada tras cancelar"
        # La sesión queda libre para /resume.
        assert client.get("/sessions/t1/history").status_code == 200
    return respuesta["r"]


def test_cancelar_una_aprobacion_en_curso_no_acaba_en_500():
    """El CancelledError del /cancel salía del handler de /approve como un 500 vacío."""
    r = _cancelar_a_mitad(
        snapshot(interrupt=APPROVAL_INTERRUPT), "/sessions/t1/approve", {"approved": True}
    )
    assert r.status_code == 200
    body = r.json()
    assert body["cancelled"] is True and body["final"] == ""
    assert body["pending_interrupt"] is None


def test_cancelar_una_reanudacion_en_curso_no_acaba_en_500():
    r = _cancelar_a_mitad(
        snapshot(next_nodes=("supervisor",)), "/sessions/t1/resume", {}
    )
    assert r.status_code == 200
    assert r.json()["cancelled"] is True


def test_una_aprobacion_que_termina_no_aparece_como_cancelada():
    with make_client(FakeGraph(snapshot(interrupt=APPROVAL_INTERRUPT))) as client:
        body = client.post("/sessions/t1/approve", json={"approved": True}).json()
    assert body["cancelled"] is False
    assert body["final"] == "turno completado tras reanudar"
