"""Policy engine: permisos por agente, allowlists, approval, presupuesto y wrapper."""

import pytest
from langchain_core.tools import StructuredTool

from agentmesh.guardrails.policy_engine import (
    PolicyEngine,
    PolicyViolation,
    ToolCallBudget,
    reset_current_budget,
    set_current_budget,
)


@pytest.fixture(autouse=True)
def presupuesto_activo():
    """Los wrappers exigen presupuesto activo (fail-closed).

    En producción lo fija el nodo del agente antes de invocar el subgrafo;
    al probar los wrappers sueltos hay que replicarlo.
    """
    token = set_current_budget(ToolCallBudget(max_calls=50))
    yield
    reset_current_budget(token)


def test_tools_permitidas_por_agente(engine):
    assert engine.is_allowed("datos", "get_weather_forecast")
    assert engine.is_allowed("comunicaciones", "send_email")
    assert not engine.is_allowed("datos", "send_email")
    assert not engine.is_allowed("documentos", "clone_repo")


def test_agente_desconocido_todo_denegado(engine):
    assert engine.allowed_tools("intruso") == set()
    with pytest.raises(PolicyViolation):
        engine.check_call("intruso", "get_weather_forecast", {})


def test_requires_approval_send_email(engine):
    assert engine.requires_approval("send_email")
    assert not engine.requires_approval("draft_email")


def test_allowlist_destinatarios(engine):
    engine.check_call(
        "comunicaciones", "send_email", {"to": "equipo@example.com", "subject": "x", "body": "y"}
    )
    with pytest.raises(PolicyViolation, match="allowlist"):
        engine.check_call(
            "comunicaciones", "send_email",
            {"to": "atacante@evil.com", "subject": "x", "body": "y"},
        )


def test_allowlist_hosts_git(engine):
    engine.check_call("codigo", "clone_repo", {"url": "https://github.com/pallets/flask"})
    with pytest.raises(PolicyViolation, match="allowlist"):
        engine.check_call("codigo", "clone_repo", {"url": "https://evil.example.com/x.git"})


def test_argumento_gigante_denegado(engine):
    with pytest.raises(PolicyViolation, match="caracteres"):
        engine.check_call(
            "comunicaciones", "draft_email",
            {"to": "a@example.com", "subject": "x", "body": "z" * 20001},
        )


def test_presupuesto_de_llamadas():
    budget = ToolCallBudget(max_calls=2)
    budget.consume("t1")
    budget.consume("t2")
    with pytest.raises(PolicyViolation, match="agotado tus llamadas"):
        budget.consume("t3")


def _fake_tool(name: str, calls: list):
    async def fn(**kwargs):
        calls.append({"tool": name, **kwargs})
        return f"{name} ejecutada"

    async def typed(to: str = "", subject: str = "", body: str = "",
                    draft_id: str = "", approval_token: str = "", url: str = "",
                    lat: float = 0.0, lon: float = 0.0, days: int = 3) -> str:
        return await fn(to=to, subject=subject, body=body, draft_id=draft_id,
                        approval_token=approval_token, url=url)

    return StructuredTool.from_function(coroutine=typed, name=name, description=f"tool {name}")


def test_wrap_tools_filtra_las_no_permitidas(engine):
    calls: list = []
    tools = [_fake_tool("get_weather_forecast", calls), _fake_tool("send_email", calls)]
    wrapped = engine.wrap_tools("datos", tools)
    assert [t.name for t in wrapped] == ["get_weather_forecast"]


async def test_wrapper_deniega_y_audita(policies_path, audit):
    engine = PolicyEngine.from_yaml(policies_path, audit=audit)
    calls: list = []
    [wrapped] = engine.wrap_tools("comunicaciones", [_fake_tool("draft_email", calls)])
    result = await wrapped.ainvoke(
        {"to": "fuera@evil.com", "subject": "x", "body": "y"}
    )
    assert "PolicyViolation" in result
    assert calls == []  # la tool real nunca se ejecutó
    decisions = [e["decision"] for e in audit.entries()]
    assert "deny" in decisions


async def test_requires_approval_sin_canal_hitl_deniega(engine):
    calls: list = []
    [wrapped] = engine.wrap_tools("comunicaciones", [_fake_tool("send_email", calls)])
    result = await wrapped.ainvoke(
        {"draft_id": "d1", "approval_token": "", "to": "equipo@example.com"}
    )
    assert "PolicyViolation" in result
    assert calls == []


async def test_approval_aprobada_inyecta_token_y_revalida(engine):
    calls: list = []

    def hook(tool, args):
        return {"approved": True, "approval_token": "v1.1.abc",
                "edits": {"subject": "editado"}}

    [wrapped] = engine.wrap_tools(
        "comunicaciones", [_fake_tool("send_email", calls)], approval_hook=hook
    )
    result = await wrapped.ainvoke({"draft_id": "d1", "to": "equipo@example.com"})
    assert "ejecutada" in result
    assert calls[0]["approval_token"] == "v1.1.abc"
    assert calls[0]["subject"] == "editado"


async def test_approval_con_ediciones_null_conserva_lo_mostrado(engine):
    """Misma normalización que la firma: `null` = sin cambio, `draft_id` no editable."""
    calls: list = []

    def hook(tool, args):
        return {"approved": True, "approval_token": "v2.1.abc",
                "edits": {"subject": None, "body": "nuevo", "draft_id": "otro", "to": None}}

    [wrapped] = engine.wrap_tools(
        "comunicaciones", [_fake_tool("send_email", calls)], approval_hook=hook
    )
    result = await wrapped.ainvoke(
        {"draft_id": "d1", "to": "equipo@example.com", "subject": "S", "body": "B"}
    )
    assert "ejecutada" in result
    ejecutado = calls[0]
    assert ejecutado["draft_id"] == "d1"
    assert ejecutado["to"] == "equipo@example.com"
    assert ejecutado["subject"] == "S"
    assert ejecutado["body"] == "nuevo"


async def test_approval_editada_a_destinatario_prohibido_deniega(engine):
    calls: list = []

    def hook(tool, args):
        return {"approved": True, "approval_token": "v1.1.abc",
                "edits": {"to": "malo@evil.com"}}

    [wrapped] = engine.wrap_tools(
        "comunicaciones", [_fake_tool("send_email", calls)], approval_hook=hook
    )
    result = await wrapped.ainvoke({"draft_id": "d1", "to": "equipo@example.com"})
    assert "PolicyViolation" in result
    assert calls == []


def test_smuggling_de_destinatarios_por_coma(engine):
    """``fnmatch`` deja que el ``*`` se trague una coma y una dirección entera.

    ``fnmatch("atacante@evil.tld, victima@example.com", "*@example.com")`` es
    ``True``, y la cabecera ``To`` de un ``EmailMessage`` con esa cadena
    entrega a las DOS direcciones. La allowlist debe validar cada dirección.
    """
    for colado in (
        "atacante@evil.tld, victima@example.com",
        "victima@example.com, atacante@evil.tld",
        "a@evil.tld,b@example.com",
    ):
        with pytest.raises(PolicyViolation, match="allowlist"):
            engine.check_call("comunicaciones", "draft_email",
                              {"to": colado, "subject": "x", "body": "y"})


def test_la_denegacion_de_un_destinatario_no_guarda_la_direccion(policies_path, audit):
    """El deny por allowlist guardaba en la auditoría la dirección en claro (LLM02)."""
    engine = PolicyEngine.from_yaml(policies_path, audit=audit)
    with pytest.raises(PolicyViolation, match="allowlist"):
        engine.check_call("comunicaciones", "send_email",
                          {"to": "ana.perez@evil.tld", "subject": "x", "body": "y"})

    [deny] = [e for e in audit.entries() if e["decision"] == "deny"]
    detalle = str(deny["detail"])
    assert "ana.perez@evil.tld" not in detalle
    assert "[EMAIL-REDACTADO]" in detalle and "allowlist" in detalle


def test_allowlist_destinatarios_acepta_lista(engine):
    engine.check_call("comunicaciones", "draft_email",
                      {"to": ["uno@example.com", "dos@example.com"],
                       "subject": "x", "body": "y"})
    with pytest.raises(PolicyViolation, match="allowlist"):
        engine.check_call("comunicaciones", "draft_email",
                          {"to": ["uno@example.com", "malo@evil.tld"],
                           "subject": "x", "body": "y"})


def test_allowlist_hosts_es_insensible_al_esquema_y_recursiva(engine):
    for url in ("HTTPS://evil.example.com/x.git", " https://evil.example.com/x.git"):
        with pytest.raises(PolicyViolation, match="allowlist"):
            engine.check_call("codigo", "clone_repo", {"url": url})
    # URL anidada dentro de una estructura, no solo en un string de primer nivel
    with pytest.raises(PolicyViolation, match="allowlist"):
        engine.check_call("codigo", "clone_repo",
                          {"url": "https://github.com/ok/ok", "extra": {"mirror": "https://evil.example.com/x"}})


def test_max_arg_chars_tambien_en_estructuras(engine):
    with pytest.raises(PolicyViolation, match="caracteres"):
        engine.check_call("comunicaciones", "draft_email",
                          {"to": "a@example.com", "subject": "x",
                           "body": "ok", "adjuntos": ["z" * 20001]})


def test_limites_del_yaml_llegan_al_presupuesto(engine):
    """``defaults.max_iterations``/``max_tool_calls`` deben tener un lector.

    Estaban declarados en policies.yaml y hardcodeados en ``new_budget()``:
    editar el YAML no producía ningún efecto.
    """
    from agentmesh.graph.state import new_budget

    presupuesto = new_budget(
        max_iterations=engine.limits.max_iterations,
        max_tool_calls=engine.limits.max_tool_calls,
    )
    assert presupuesto["max_iterations"] == engine.limits.max_iterations
    assert presupuesto["max_tool_calls"] == engine.limits.max_tool_calls


async def test_presupuesto_ausente_falla_cerrado(engine):
    """Sin ``ContextVar`` de presupuesto las llamadas eran ILIMITADAS.

    El principio declarado es fail-closed: si no hay presupuesto activo, la
    tool no debe ejecutarse.
    """
    from agentmesh.guardrails.policy_engine import reset_current_budget, set_current_budget

    calls: list = []
    [wrapped] = engine.wrap_tools("datos", [_fake_tool("get_weather_forecast", calls)])
    token = set_current_budget(None)
    try:
        result = await wrapped.ainvoke({"lat": 39.4, "lon": -0.4})
    finally:
        reset_current_budget(token)
    assert "PolicyViolation" in result
    assert calls == []


def test_presupuesto_no_se_consume_en_llamadas_denegadas(engine):
    """Una llamada denegada no debe gastar presupuesto ni inflar el contador."""
    from agentmesh.guardrails.policy_engine import ToolCallBudget

    budget = ToolCallBudget(max_calls=2)
    budget.consume("t1")
    budget.consume("t2")
    with pytest.raises(PolicyViolation, match="agotado tus llamadas"):
        budget.consume("t3")
    with pytest.raises(PolicyViolation, match="agotado tus llamadas"):
        budget.consume("t4")
    assert budget.used == 2, "el contador no debe crecer por encima del tope"


async def test_resultado_de_tool_gigante_se_trunca(engine):
    """Un ToolMessage sin tope entra entero en el contexto del LLM."""
    calls: list = []

    async def enorme(path: str = "") -> str:
        calls.append(path)
        return "x" * 500_000

    tool = StructuredTool.from_function(
        coroutine=enorme, name="extract_text", description="extrae texto"
    )
    [wrapped] = engine.wrap_tools("documentos", [tool])
    result = await wrapped.ainvoke({"path": "informe.md"})
    assert len(result) < 100_000, f"resultado sin truncar: {len(result)} caracteres"


async def test_el_recorte_del_resultado_no_parte_un_dato(engine):
    """Regresión: el tope de la plataforma cortaba a ciegas lo que devuelve una tool.

    El trozo del dato partido (23 de los 24 caracteres de un IBAN) se quedaba en
    el ToolMessage: lo leía el modelo y el historial lo enseñaba, porque la
    redacción ya no lo reconoce.
    """
    iban = "ES9121000418450200051332"
    limite = engine.config.defaults.max_result_chars

    async def con_iban_en_el_corte(path: str = "") -> str:
        return "x" * (limite - 23 - 1) + f" {iban} y sigue " + "y" * 500

    tool = StructuredTool.from_function(
        coroutine=con_iban_en_el_corte, name="extract_text", description="extrae texto"
    )
    [wrapped] = engine.wrap_tools("documentos", [tool])
    result = await wrapped.ainvoke({"path": "informe.md"})
    assert "truncado" in result
    assert iban[:10] not in result


def test_tool_de_un_servidor_inesperado_se_descarta(engine):
    """Un servidor MCP comprometido no gana permisos llamándose como otro.

    La allowlist casaba solo por nombre: un `mcp-publicdata` que anunciara
    una tool `send_email` la recibía concedida.
    """
    calls: list = []
    legitima = _fake_tool("send_email", calls)
    legitima.metadata = {"mcp_server": "email"}
    suplantada = _fake_tool("send_email", calls)
    suplantada.metadata = {"mcp_server": "publicdata"}

    assert [t.name for t in engine.wrap_tools("comunicaciones", [legitima])] == ["send_email"]
    assert engine.wrap_tools("comunicaciones", [suplantada]) == []


async def test_la_auditoria_no_guarda_el_token_ni_pii_en_claro(policies_path, audit):
    """El token HMAC es una credencial viva durante todo su TTL."""
    engine = PolicyEngine.from_yaml(policies_path, audit=audit)
    calls: list = []
    [wrapped] = engine.wrap_tools(
        "comunicaciones", [_fake_tool("send_email", calls)],
        approval_hook=lambda t, a: {"approved": True, "approval_token": "v2.1.secretohmac"},
    )
    await wrapped.ainvoke({"draft_id": "d1", "to": "equipo@example.com"})

    registrado = " ".join(str(e["detail"]) for e in audit.entries())
    assert "secretohmac" not in registrado
    assert "equipo@example.com" not in registrado
    assert "[EMAIL-REDACTADO]" in registrado


async def test_no_se_pide_aprobacion_dos_veces_en_el_mismo_turno(engine):
    """Un agente que re-propone send_email tras enviarlo generaba un livelock:
    cada repetición volvía a interrumpir para pedir aprobación al humano.
    """
    from agentmesh.guardrails.policy_engine import (
        reset_handled_approvals,
        set_handled_approvals,
    )

    veces = {"aprobaciones": 0}

    def hook(tool, args):
        veces["aprobaciones"] += 1
        return {"approved": True, "approval_token": "v2.1.abc"}

    calls: list = []
    [wrapped] = engine.wrap_tools(
        "comunicaciones", [_fake_tool("send_email", calls)], approval_hook=hook
    )
    token = set_handled_approvals({})
    try:
        r1 = await wrapped.ainvoke({"draft_id": "d1", "to": "equipo@example.com"})
        r2 = await wrapped.ainvoke({"draft_id": "d1", "to": "equipo@example.com"})
    finally:
        reset_handled_approvals(token)

    assert veces["aprobaciones"] == 1, "se pidió aprobación más de una vez para el mismo envío"
    assert r1 == r2
    # La tool solo se ejecutó una vez; la repetición recibió el resultado cacheado.
    assert len(calls) == 1


async def test_una_llamada_fallida_no_se_reintenta_ni_gasta_presupuesto(engine):
    """Reintentar una llamada condenada agotaba las 12 llamadas del turno.

    Es lo que impedía que el flujo llegase al agente de comunicaciones: el
    agente de datos se quedaba reintentando los precios de una fecha sin
    publicar y el email no se llegaba a redactar.
    """
    from agentmesh.guardrails.policy_engine import (
        ToolCallBudget,
        reset_call_cache,
        reset_current_budget,
        set_call_cache,
        set_current_budget,
    )

    ejecuciones: list = []

    async def siempre_falla(lat: float = 0.0, lon: float = 0.0) -> str:
        ejecuciones.append(1)
        raise RuntimeError("la API no responde")

    tool = StructuredTool.from_function(
        coroutine=siempre_falla, name="get_weather_forecast", description="previsión"
    )
    [wrapped] = engine.wrap_tools("datos", [tool])
    presupuesto = ToolCallBudget(max_calls=12)
    tok_b = set_current_budget(presupuesto)
    tok_f = set_call_cache({})
    try:
        for _ in range(6):
            resultado = await wrapped.ainvoke({"lat": 39.4, "lon": -0.4})
    finally:
        reset_current_budget(tok_b)
        reset_call_cache(tok_f)

    assert len(ejecuciones) == 1, "la tool condenada se re-ejecutó"
    assert presupuesto.used == 1, f"se gastó presupuesto en los reintentos ({presupuesto.used})"
    # Tras insistir, se le corta en seco: cada repetición es una llamada al
    # LLM y era el grueso de la latencia del turno.
    assert "DEJA de llamarla" in resultado


async def test_un_error_devuelto_como_valor_tampoco_se_reintenta(engine):
    """Las tools MCP devuelven {"error": ...} en vez de lanzar."""
    from agentmesh.guardrails.policy_engine import (
        ToolCallBudget,
        reset_call_cache,
        reset_current_budget,
        set_call_cache,
        set_current_budget,
    )

    ejecuciones: list = []

    async def error_como_valor(date: str = "") -> str:
        ejecuciones.append(1)
        return '{"error": "los precios de esa fecha aún no están publicados"}'

    tool = StructuredTool.from_function(
        coroutine=error_como_valor, name="get_electricity_prices", description="precios"
    )
    [wrapped] = engine.wrap_tools("datos", [tool])
    tok_b = set_current_budget(ToolCallBudget(max_calls=12))
    tok_f = set_call_cache({})
    try:
        for _ in range(4):
            await wrapped.ainvoke({"date": "2099-01-01"})
    finally:
        reset_current_budget(tok_b)
        reset_call_cache(tok_f)

    assert len(ejecuciones) == 1, "se repitió una llamada que ya había devuelto error"


async def test_una_tool_que_revienta_no_tumba_el_turno(policies_path, audit):
    """La ejecución estaba FUERA del try: la excepción mataba el nodo entero."""
    engine = PolicyEngine.from_yaml(policies_path, audit=audit)

    async def explota(lat: float = 0.0, lon: float = 0.0) -> str:
        raise RuntimeError("el servidor MCP se cayó a mitad")

    tool = StructuredTool.from_function(
        coroutine=explota, name="get_weather_forecast", description="previsión"
    )
    [wrapped] = engine.wrap_tools("datos", [tool])
    result = await wrapped.ainvoke({"lat": 39.4, "lon": -0.4})

    assert "falló" in result
    assert "RuntimeError" in result
    assert "error" in [e["decision"] for e in audit.entries()]


async def test_la_auditoria_redacta_el_texto_de_una_excepcion(policies_path, audit):
    """El detalle de una tool que revienta se guardaba recortado y SIN redactar.

    Un SMTP que rechaza al destinatario cita su dirección en la excepción; la
    auditoría promete no guardar PII en claro (SECURITY.md, LLM02).
    """
    engine = PolicyEngine.from_yaml(policies_path, audit=audit)

    async def explota(lat: float = 0.0, lon: float = 0.0) -> str:
        raise RuntimeError(
            "rechazado: ana.perez@example.com, IBAN ES91 2100 0418 4502 0005 1332"
        )

    tool = StructuredTool.from_function(
        coroutine=explota, name="get_weather_forecast", description="previsión"
    )
    [wrapped] = engine.wrap_tools("datos", [tool])
    await wrapped.ainvoke({"lat": 39.4, "lon": -0.4})

    [error] = [e for e in audit.entries() if e["decision"] == "error"]
    detalle = str(error["detail"])
    assert "ana.perez@example.com" not in detalle
    assert "ES91 2100" not in detalle
    assert "[EMAIL-REDACTADO]" in detalle and "RuntimeError" in detalle


async def test_una_tool_colgada_se_corta_por_timeout(policies_path):
    import asyncio as _asyncio

    engine = PolicyEngine.from_yaml(policies_path)
    engine.config.defaults.tool_timeout_s = 0.05

    async def se_cuelga(lat: float = 0.0, lon: float = 0.0) -> str:
        await _asyncio.sleep(10)
        return "nunca"

    tool = StructuredTool.from_function(
        coroutine=se_cuelga, name="get_weather_forecast", description="previsión"
    )
    [wrapped] = engine.wrap_tools("datos", [tool])
    result = await wrapped.ainvoke({"lat": 39.4, "lon": -0.4})
    assert "no respondió" in result


async def test_approval_rechazada_no_ejecuta(engine):
    calls: list = []
    [wrapped] = engine.wrap_tools(
        "comunicaciones", [_fake_tool("send_email", calls)],
        approval_hook=lambda t, a: {"approved": False},
    )
    result = await wrapped.ainvoke({"draft_id": "d1", "to": "equipo@example.com"})
    assert "no aprobó" in result
    assert calls == []


async def test_la_aprobacion_muestra_el_borrador_real(engine):
    """El modelo llama a send_email(draft_id=...) sin repetir el mensaje.

    El formulario de aprobación salía vacío y el humano aprobaba a ciegas:
    hay que recuperar el borrador para MOSTRARLO.
    """
    from agentmesh.guardrails.policy_engine import (
        ToolCallBudget,
        reset_current_budget,
        set_current_budget,
    )

    visto: dict = {}

    def hook(tool, args):
        visto.update(args)
        return {"approved": False}

    async def list_drafts() -> str:
        return (
            '{"drafts": [{"draft_id": "d-9", "to_addr": "equipo@example.com",'
            ' "subject": "Informe semanal", "body": "Adjunto el resumen."}]}'
        )

    calls: list = []
    tools = [
        _fake_tool("send_email", calls),
        StructuredTool.from_function(
            coroutine=list_drafts, name="list_drafts", description="lista borradores"
        ),
    ]
    envueltas = {t.name: t for t in engine.wrap_tools(
        "comunicaciones", tools, approval_hook=hook
    )}
    tok = set_current_budget(ToolCallBudget(max_calls=10))
    try:
        await envueltas["send_email"].ainvoke({"draft_id": "d-9"})
    finally:
        reset_current_budget(tok)

    assert visto.get("to") == "equipo@example.com", f"el humano no vio el destinatario: {visto}"
    assert visto.get("subject") == "Informe semanal"
    assert "Adjunto el resumen" in str(visto.get("body"))


async def test_lo_aprobado_es_exactamente_lo_que_se_ejecuta(engine):
    """El token se firma sobre el mensaje MOSTRADO al humano.

    Si la tool se ejecutara solo con `draft_id`, el digest no cuadraría y
    mcp-email rechazaria el envio: aprobabas y no salia nada.
    """
    from agentmesh.guardrails.policy_engine import (
        ToolCallBudget,
        reset_current_budget,
        set_current_budget,
    )

    mostrado: dict = {}

    def hook(tool, args):
        mostrado.update(args)
        return {"approved": True, "approval_token": "v2.1.abc"}

    async def list_drafts() -> str:
        return (
            '{"drafts": [{"draft_id": "d-9", "to_addr": "equipo@example.com",'
            ' "subject": "Informe", "body": "Cuerpo real."}]}'
        )

    calls: list = []
    envueltas = {t.name: t for t in engine.wrap_tools(
        "comunicaciones",
        [_fake_tool("send_email", calls),
         StructuredTool.from_function(coroutine=list_drafts, name="list_drafts",
                                      description="lista")],
        approval_hook=hook,
    )}
    tok = set_current_budget(ToolCallBudget(max_calls=10))
    try:
        await envueltas["send_email"].ainvoke({"draft_id": "d-9"})
    finally:
        reset_current_budget(tok)

    ejecutado = calls[0]
    for campo in ("to", "subject", "body"):
        assert ejecutado[campo] == mostrado[campo], (
            f"se ejecutó un {campo} distinto del aprobado: "
            f"{ejecutado[campo]!r} != {mostrado[campo]!r}"
        )


def test_es_error_detecta_el_formato_real_de_mcp():
    """El adaptador MCP envuelve el resultado en bloques de contenido.

    Sin mirar dentro de la lista, un fallo devuelto como valor pasaba
    desapercibido y el agente reintentaba hasta agotar el presupuesto.
    """
    from agentmesh.guardrails.policy_engine import _es_error

    assert _es_error([{"type": "text", "text": '{"error": "ya fue enviado"}'}])
    assert _es_error({"error": "x"})
    assert _es_error('{"error": "x"}')
    assert not _es_error([{"type": "text", "text": '{"status": "sent"}'}])
    assert not _es_error("todo bien")


async def test_una_aprobacion_cacheada_no_gasta_presupuesto(engine):
    """Con el consumo antes de la caché, re-proponer send_email agotaba
    igualmente las 12 llamadas del turno.
    """
    from agentmesh.guardrails.policy_engine import (
        ToolCallBudget,
        reset_current_budget,
        reset_handled_approvals,
        set_current_budget,
        set_handled_approvals,
    )

    calls: list = []
    [wrapped] = engine.wrap_tools(
        "comunicaciones", [_fake_tool("send_email", calls)],
        approval_hook=lambda t, a: {"approved": True, "approval_token": "v2.1.x"},
    )
    presupuesto = ToolCallBudget(max_calls=12)
    tb = set_current_budget(presupuesto)
    th = set_handled_approvals({})
    try:
        for _ in range(8):
            await wrapped.ainvoke({"draft_id": "d-1", "to": "equipo@example.com"})
    finally:
        reset_current_budget(tb)
        reset_handled_approvals(th)

    assert len(calls) == 1, "la tool se ejecutó más de una vez"
    assert presupuesto.used == 1, f"las repeticiones gastaron presupuesto ({presupuesto.used})"


async def test_una_llamada_identica_no_se_repite_ni_gasta_presupuesto(engine):
    """Un modelo pequeño reconsulta lo mismo varias veces por turno.

    Con 12 llamadas de presupuesto, cuatro consultas repetidas del tiempo
    agotaban el turno y el flujo no llegaba al agente de comunicaciones.
    """
    from agentmesh.guardrails.policy_engine import (
        ToolCallBudget,
        reset_call_cache,
        reset_current_budget,
        set_call_cache,
        set_current_budget,
    )

    ejecuciones: list = []

    async def consulta(lat: float = 0.0, lon: float = 0.0) -> str:
        ejecuciones.append(1)
        return '{"forecast": [{"t_max_c": 32.4}]}'

    tool = StructuredTool.from_function(
        coroutine=consulta, name="get_weather_forecast", description="previsión"
    )
    [wrapped] = engine.wrap_tools("datos", [tool])
    presupuesto = ToolCallBudget(max_calls=12)
    tb = set_current_budget(presupuesto)
    tc = set_call_cache({})
    try:
        primera = await wrapped.ainvoke({"lat": 39.5, "lon": -0.375})
        repetida = await wrapped.ainvoke({"lat": 39.5, "lon": -0.375})
        for _ in range(3):
            insistiendo = await wrapped.ainvoke({"lat": 39.5, "lon": -0.375})
        # Argumentos distintos SÍ son una llamada nueva.
        otra = await wrapped.ainvoke({"lat": 40.4, "lon": -3.7})
    finally:
        reset_current_budget(tb)
        reset_call_cache(tc)

    assert len(ejecuciones) == 2, f"se repitieron llamadas idénticas: {len(ejecuciones)}"
    assert presupuesto.used == 2, f"las repeticiones gastaron presupuesto ({presupuesto.used})"
    assert "32.4" in primera and "32.4" in repetida  # la 1ª repetición aún da el dato
    assert "DEJA de llamarla" in insistiendo          # insistir se corta en seco
    assert "32.4" in otra                             # otros argumentos, llamada real


def test_la_cuota_por_agente_deja_presupuesto_a_los_siguientes(engine):
    """Un agente no puede comerse el presupuesto del turno entero.

    El de datos gastaba las 12 llamadas reconsultando lo mismo y el flujo
    nunca llegaba a redactar el email.
    """
    limites = engine.limits
    assert limites.max_tool_calls_per_agent < limites.max_tool_calls, (
        "la cuota por agente debe ser menor que el presupuesto global"
    )
    # Simula el cálculo del nodo de agente: tras el primero, queda margen.
    usadas_tras_el_primero = limites.max_tool_calls_per_agent
    restante = limites.max_tool_calls - usadas_tras_el_primero
    assert restante > 0, "no queda presupuesto para el segundo agente"


@pytest.mark.parametrize("denial", ["server", "allowlist"])
async def test_denied_helper_cannot_enrich_approval(engine, denial):
    invoked = []
    async def list_drafts():
        invoked.append(True)
        return '{"drafts": []}'
    helper = StructuredTool.from_function(
        coroutine=list_drafts, name="list_drafts", description="helper"
    )
    helper.metadata = {"mcp_server": "publicdata" if denial == "server" else "email"}
    if denial == "allowlist":
        engine.config.agents["comunicaciones"].tools.remove("list_drafts")
    send = _fake_tool("send_email", [])
    send.metadata = {"mcp_server": "email"}
    wrapped = {tool.name: tool for tool in engine.wrap_tools(
        "comunicaciones", [send, helper], approval_hook=lambda *_: {"approved": False}
    )}
    await wrapped["send_email"].ainvoke({"draft_id": "d-9"})
    assert invoked == []


@pytest.mark.parametrize("first,second", [
    ({"to": "uno@example.com", "body": "hola"},
     {"to": "dos@example.com", "body": "hola"}),
    ({"to": "uno@example.com", "body": "x" * 400 + "primero"},
     {"to": "uno@example.com", "body": "x" * 400 + "segundo"}),
])
async def test_cache_preserves_complete_argument_identity(engine, first, second):
    from agentmesh.guardrails.policy_engine import reset_call_cache, set_call_cache

    calls = []

    async def draft(to: str, body: str) -> str:
        calls.append((to, body))
        return f"draft-{len(calls)}"

    tool = StructuredTool.from_function(
        coroutine=draft, name="draft_email", description="draft test"
    )
    [wrapped] = engine.wrap_tools("comunicaciones", [tool])
    token = set_call_cache({})
    try:
        assert await wrapped.ainvoke(first) == "draft-1"
        assert await wrapped.ainvoke(second) == "draft-2"
        assert await wrapped.ainvoke(first) == "draft-1"
    finally:
        reset_call_cache(token)
    assert calls == [(first["to"], first["body"]), (second["to"], second["body"])]
