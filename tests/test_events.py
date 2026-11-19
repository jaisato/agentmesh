"""Eventos SSE: la PII no llega al cliente aunque el LLM la parta en chunks."""

import json
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage, AIMessageChunk, ToolMessage

from agentmesh.api.events import redact_args, stream_graph_events
from agentmesh.config import Settings
from agentmesh.graph.synthesizer import synthesize

EMAIL = "ana.perez@example.com"
IBAN = "ES9121000418450200051332"
TELEFONO = "612 345 678"


class GrafoTroceado:
    """Emite un texto en chunks de ``tamano`` caracteres y luego tool calls."""

    def __init__(self, texto: str, tamano: int = 3, nodo: str = "comunicaciones") -> None:
        self.texto = texto
        self.tamano = tamano
        self.nodo = nodo

    async def astream(self, graph_input, config, stream_mode=None):
        yield ("updates", {"supervisor": {"route": self.nodo}})
        for i in range(0, len(self.texto), self.tamano):
            yield ("messages", (AIMessageChunk(content=self.texto[i:i + self.tamano], id="m1"),
                                {"langgraph_node": self.nodo}))
        yield ("updates", {self.nodo: {"messages": [
            AIMessage(content="", tool_calls=[{
                "name": "draft_email", "id": "c1", "type": "tool_call",
                "args": {"to": EMAIL, "subject": "Hola", "body": f"IBAN {IBAN}",
                         "cc": [EMAIL], "meta": {"tel": "612 345 678", "n": 3}},
            }]),
            ToolMessage(content=f"borrador para {EMAIL}", tool_call_id="c1",
                        name="draft_email"),
        ]}})


async def _eventos(graph) -> list[tuple[str, dict]]:
    return [
        (e["event"], json.loads(e["data"]))
        async for e in stream_graph_events(graph, {"messages": []}, {})
    ]


def _tokens(eventos):
    return [d for name, d in eventos if name == "token"]


async def test_email_partido_entre_chunks_no_sale_en_claro():
    """Regresión: con `redact` por chunk, «ana.perez@exam» + «ple.com» pasaba."""
    texto = f"Escribo a {EMAIL} con el IBAN {IBAN} ahora mismo"
    for tamano in (1, 2, 3, 5, 8):
        eventos = await _eventos(GrafoTroceado(texto, tamano))
        tokens = _tokens(eventos)
        concatenado = "".join(t["content"] for t in tokens)
        assert EMAIL not in concatenado and IBAN not in concatenado, (tamano, concatenado)
        assert concatenado == (
            "Escribo a [EMAIL-REDACTADO] con el IBAN [IBAN-REDACTADO] ahora mismo"
        )
        assert all(t["node"] == "comunicaciones" for t in tokens)


async def test_los_tokens_retenidos_salen_antes_que_la_actualizacion_del_nodo():
    """El buffer se vacía en cada update: el texto no llega tras las tool calls."""
    eventos = await _eventos(GrafoTroceado(f"Aviso a {EMAIL}", tamano=4))
    nombres = [name for name, _ in eventos]
    ultimo_token = max(i for i, n in enumerate(nombres) if n == "token")
    primer_tool_call = nombres.index("tool_call")
    assert ultimo_token < primer_tool_call
    assert nombres[-1] == "done"


async def test_los_argumentos_de_las_tool_calls_se_redactan():
    eventos = await _eventos(GrafoTroceado("ok"))
    [(_, tool_call)] = [(n, d) for n, d in eventos if n == "tool_call"]
    args = tool_call["args"]
    assert args["to"] == "[EMAIL-REDACTADO]"
    assert args["cc"] == ["[EMAIL-REDACTADO]"]
    assert args["body"] == "IBAN [IBAN-REDACTADO]"
    assert args["meta"] == {"tel": "[TELEFONO-REDACTADO]", "n": 3}
    assert EMAIL not in json.dumps(eventos)
    [(_, resultado)] = [(n, d) for n, d in eventos if n == "tool_result"]
    assert resultado["content"] == "borrador para [EMAIL-REDACTADO]"


def test_redact_args_conserva_la_estructura_y_los_tipos():
    assert redact_args({"a": [1, None, {"b": EMAIL}], "c": 2.5, "d": (EMAIL,)}) == {
        "a": [1, None, {"b": "[EMAIL-REDACTADO]"}], "c": 2.5, "d": ["[EMAIL-REDACTADO]"],
    }


class GrafoDosSegmentos:
    """Dos nodos seguidos: la cola retenida del primero no se mezcla con el segundo."""

    async def astream(self, graph_input, config, stream_mode=None):
        # El primer nodo se queda a medias de un email…
        yield ("messages", (AIMessageChunk(content="Contacto: ana.perez@exam", id="a"),
                            {"langgraph_node": "datos"}))
        # …y el segundo empieza con lo que lo completaría.
        yield ("messages", (AIMessageChunk(content="ple.com listo", id="b"),
                            {"langgraph_node": "synthesize"}))
        yield ("updates", {"synthesize": {"messages": [AIMessage(content="final")]}})


async def test_cambio_de_segmento_vacia_el_buffer_con_su_propio_nodo():
    eventos = await _eventos(GrafoDosSegmentos())
    tokens = _tokens(eventos)
    por_nodo = {}
    for t in tokens:
        por_nodo[t["node"]] = por_nodo.get(t["node"], "") + t["content"]
    # Cada segmento se redacta por separado: «ana.perez@exam» solo no es un
    # email, y no se debe fabricar uno pegándole el texto del nodo siguiente.
    assert por_nodo == {"datos": "Contacto: ana.perez@exam", "synthesize": "ple.com listo"}
    assert eventos[-1] == ("done", {"final": "final", "interrupted": False})


class GrafoSinUpdates:
    async def astream(self, graph_input, config, stream_mode=None):
        yield ("messages", (AIMessageChunk(content="Llama al 612 345 6", id="x"),
                            {"langgraph_node": "datos"}))
        yield ("messages", (AIMessageChunk(content="78 ya", id="x"),
                            {"langgraph_node": "datos"}))


async def test_el_final_del_turno_vacia_lo_retenido():
    eventos = await _eventos(GrafoSinUpdates())
    assert "".join(t["content"] for t in _tokens(eventos)) == "Llama al [TELEFONO-REDACTADO] ya"
    assert eventos[-1][0] == "done"


PROSA_INTERMEDIA = f"El contacto es {EMAIL} (tel. {TELEFONO})."


class GrafoConProsaIntermedia:
    """Un agente termina con prosa que lleva PII; después el turno se pausa o termina.

    La prosa de un agente es interna (``am_internal``): no pasa por el
    sintetizador, que es quien redacta la respuesta final.
    """

    def __init__(self, cierre: dict) -> None:
        self.cierre = cierre

    async def astream(self, graph_input, config, stream_mode=None):
        yield ("updates", {"supervisor": {"route": "datos"}})
        for i in range(0, len(PROSA_INTERMEDIA), 7):
            yield ("messages", (AIMessageChunk(content=PROSA_INTERMEDIA[i:i + 7], id="m1"),
                                {"langgraph_node": "datos"}))
        yield ("updates", {"datos": {"messages": [
            AIMessage(content=PROSA_INTERMEDIA, additional_kwargs={"am_internal": True}),
        ]}})
        yield ("updates", self.cierre)


def _sin_pii(eventos) -> bool:
    volcado = json.dumps(eventos, ensure_ascii=False)
    return EMAIL not in volcado and TELEFONO not in volcado


async def test_un_turno_pausado_no_lleva_la_prosa_intermedia_en_done():
    """Regresión: `done.final` repetía en claro la prosa que los `token` redactan."""
    aprobacion = SimpleNamespace(value={"type": "approval", "tool": "send_email",
                                        "args": {"draft_id": "d-1"}})
    eventos = await _eventos(GrafoConProsaIntermedia({"__interrupt__": (aprobacion,)}))
    assert "".join(t["content"] for t in _tokens(eventos)) == (
        "El contacto es [EMAIL-REDACTADO] (tel. [TELEFONO-REDACTADO])."
    )
    assert ("interrupt", aprobacion.value) in eventos
    # Un turno pausado todavía no tiene respuesta final, igual que en el
    # camino sin streaming (/approve y /resume).
    assert eventos[-1] == ("done", {"final": "", "interrupted": True})
    assert _sin_pii(eventos)


async def test_un_turno_completo_sigue_llevando_la_respuesta_del_sintetizador():
    """Lo contrario: sin pausa, `done.final` es la respuesta final, ya redactada."""
    respuesta = await synthesize(
        "¿a quién hay que avisar?",
        {"datos": [{"tool": "buscar_contacto", "content": PROSA_INTERMEDIA}]},
        Settings(),
        use_llm=False,
    )
    assert "[EMAIL-REDACTADO]" in respuesta and "[TELEFONO-REDACTADO]" in respuesta
    eventos = await _eventos(GrafoConProsaIntermedia(
        {"synthesizer": {"messages": [AIMessage(content=respuesta)]}}
    ))
    assert eventos[-1] == ("done", {"final": respuesta, "interrupted": False})
    assert _sin_pii(eventos)


class GrafoConResultado:
    """Una tool devuelve ``contenido`` y el turno sigue."""

    def __init__(self, contenido: str) -> None:
        self.contenido = contenido

    async def astream(self, graph_input, config, stream_mode=None):
        yield ("updates", {"documentos": {"messages": [
            ToolMessage(content=self.contenido, tool_call_id="c1", name="extract_text"),
        ]}})


async def _tool_result(contenido: str) -> str:
    eventos = await _eventos(GrafoConResultado(contenido))
    [resultado] = [d for nombre, d in eventos if nombre == "tool_result"]
    return resultado["content"]


@pytest.mark.parametrize(
    ("dato", "visibles", "marca"),
    [(IBAN, 23, "[IBAN-REDACTADO]"), (TELEFONO, 10, "[TELEFONO-REDACTADO]"),
     (EMAIL, 10, "[EMAIL-REDACTADO]")],
)
async def test_un_dato_partido_por_el_recorte_del_tool_result_sale_redactado(
    dato, visibles, marca
):
    """Regresión: se recortaba a 2000 ANTES de redactar.

    El trozo que quedaba dentro del corte ya no casaba con su patrón y salía
    en claro: 23 de los 24 caracteres de un IBAN, «612 345 67» de un teléfono.
    """
    relleno = "x" * (2000 - visibles - 1) + " "
    contenido = await _tool_result(relleno + dato + " y sigue")
    assert dato[:visibles] not in contenido
    assert contenido == (relleno + marca + " y sigue")[:2000]


async def test_el_tool_result_no_supera_el_tope_aunque_la_redaccion_lo_alargue():
    """«[TELEFONO-REDACTADO]» ocupa más que un teléfono: el tope va sobre lo redactado."""
    contenido = await _tool_result("612345678 " * 300)
    assert len(contenido) == 2000
    assert "612345678" not in contenido
