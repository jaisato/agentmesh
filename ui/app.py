"""UI Streamlit de AgentMesh.

Chat con streaming SSE contra la API (puerto 8030), selector de
sesiones persistidas, aprobación de emails con borrador editable,
cancelación y reanudación, e indicador del agente/tool activo.

Ejecución: ``streamlit run ui/app.py`` (o servicio ``ui`` del compose).
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx
import streamlit as st

from agentmesh.guardrails.audit import (
    audit_error_message,
    fetch_recent_audit_entries,
    format_audit_overview,
)
from agentmesh.guardrails.output_filter import neutralize_markdown_images

API_URL = os.getenv("AM_API_URL", "http://localhost:8030")
#: Bearer opcional: vacío en la demo local, obligatorio en producción.
API_TOKEN = os.getenv("AM_API_TOKEN", "")
AUTH_HEADERS = {"Authorization": f"Bearer {API_TOKEN}"} if API_TOKEN else {}

st.set_page_config(page_title="AgentMesh", page_icon="🕸️", layout="wide")


# ----------------------------------------------------------------------
# Utilidades API
# ----------------------------------------------------------------------
def api_get(path: str) -> Any:
    response = httpx.get(f"{API_URL}{path}", timeout=30, headers=AUTH_HEADERS)
    response.raise_for_status()
    return response.json()


def api_post(path: str, payload: dict[str, Any] | None = None) -> Any:
    response = httpx.post(
        f"{API_URL}{path}", json=payload or {}, timeout=300, headers=AUTH_HEADERS
    )
    response.raise_for_status()
    return response.json()


@st.cache_data(ttl=60, show_spinner=False)
def verificar_auditoria() -> dict[str, Any]:
    """``/audit/verify`` recorre y re-firma la cadena entera (O(N)).

    Cacheado 60 s: Streamlit re-ejecuta el script en cada interacción y la
    verificación completa se lanzaba en cada rerun. El botón «Verificar
    ahora» del panel vacía la caché.
    """
    return api_get("/audit/verify")


def _detalle_http(exc: httpx.HTTPStatusError) -> str | None:
    """``detail`` del error JSON de FastAPI, si lo hay."""
    try:
        detalle = exc.response.json().get("detail")
    except ValueError:
        return None
    return detalle if isinstance(detalle, str) else None


def iter_sse(message: str, thread_id: str | None):
    """Streamea /chat y va cediendo eventos (event, data) ya parseados."""
    payload: dict[str, Any] = {"message": message}
    if thread_id:
        payload["thread_id"] = thread_id
    with httpx.stream(
        "POST", f"{API_URL}/chat", json=payload,
        timeout=httpx.Timeout(300, connect=10), headers=AUTH_HEADERS,
    ) as response:
        response.raise_for_status()
        event = ""
        for line in response.iter_lines():
            if line.startswith("event:"):
                event = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                raw = line.split(":", 1)[1].strip()
                try:
                    data = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    data = {"raw": raw}
                yield event, data


# ----------------------------------------------------------------------
# Estado de la sesión Streamlit
# ----------------------------------------------------------------------
state = st.session_state
state.setdefault("thread_id", None)
state.setdefault("history", [])
state.setdefault("pending_approval", None)
state.setdefault("pending_clarify", None)


def load_history(thread_id: str) -> None:
    data = api_get(f"/sessions/{thread_id}/history")
    state.history = [
        {"role": m["role"], "content": m["content"], "tool": m.get("tool")}
        for m in data["messages"]
        if m["role"] in ("user", "assistant")
    ]
    interrupt = data.get("pending_interrupt") or {}
    state.pending_approval = interrupt if interrupt.get("type") == "approval" else None
    state.pending_clarify = interrupt if interrupt.get("type") == "clarify" else None


def resolver(post_result: dict) -> None:
    """Aplica el resultado de /approve o /resume y re-sincroniza con el servidor.

    La verdad de si el turno terminó o sigue pausado (un interrupt puede
    encadenar otro) vive en el servidor: se recarga en vez de adivinarla.
    """
    if post_result.get("final"):
        state.history.append({"role": "assistant", "content": post_result["final"]})
    state.pending_approval = None
    state.pending_clarify = None
    if state.thread_id:
        load_history(state.thread_id)


def sincronizar_pendientes() -> bool:
    """Re-lee del servidor si sigue habiendo algo pendiente. Devuelve si corre.

    El estado de Streamlit sobrevive a los reruns, asi que una aprobacion ya
    resuelta seguia pintandose para siempre: el usuario veia un formulario
    zombi cuyo interrupt ya no existia, y cualquier accion sobre el fallaba.
    La verdad vive en el checkpointer, no en la sesion del navegador.
    """
    if not state.thread_id:
        return False
    try:
        data = api_get(f"/sessions/{state.thread_id}/history")
    except httpx.HTTPError:
        return False  # sin conexion, se deja lo que hubiera
    interrupt = data.get("pending_interrupt") or {}
    state.pending_approval = interrupt if interrupt.get("type") == "approval" else None
    state.pending_clarify = interrupt if interrupt.get("type") == "clarify" else None
    try:
        sesiones = api_get("/sessions")
    except httpx.HTTPError:
        return False
    return any(x["thread_id"] == state.thread_id and x["running"] for x in sesiones)


def accion_hitl(descripcion: str, fn) -> bool:
    """Ejecuta una acción HITL capturando errores en vez de romper la página.

    Un 409 (ya hay una ejecución en curso) subía como traza httpx cruda.
    """
    try:
        fn()
        return True
    except httpx.HTTPStatusError as exc:
        detalle = exc
        try:
            detalle = exc.response.json().get("detail", exc)
        except Exception:  # noqa: BLE001
            pass
        if exc.response.status_code == 409:
            # Re-sincronizar: puede que la acción ya se hubiera resuelto y lo
            # único obsoleto fuese el formulario que el navegador seguía
            # pintando. Sin esto el usuario quedaba atascado sin salida.
            sincronizar_pendientes()
            st.warning(
                f"{descripcion}: el turno anterior sigue procesándose (con un modelo "
                "local puede tardar minutos). La página se ha resincronizado con el "
                "servidor; si el formulario sigue arriba, reintenta en unos segundos."
            )
        else:
            st.error(f"{descripcion}: {detalle}")
        return False
    except httpx.HTTPError as exc:
        st.error(f"{descripcion}: no se pudo contactar con la API ({exc}).")
        return False


# ----------------------------------------------------------------------
# Sidebar: sesiones y controles
# ----------------------------------------------------------------------
with st.sidebar:
    st.title("🕸️ AgentMesh")
    st.caption("Multiagente LangGraph + MCP con HITL")

    try:
        health = api_get("/health")
        ready = health.get("graph_ready", False)
        st.success("API conectada" + ("" if ready else " (grafo no listo)"))
    except httpx.HTTPError:
        st.error(f"API no disponible en {API_URL}")
        st.stop()

    if st.button("➕ Nueva sesión", width="stretch"):
        state.thread_id = None
        state.history = []
        state.pending_approval = None
        state.pending_clarify = None
        st.rerun()

    st.subheader("Sesiones")
    try:
        sessions = api_get("/sessions")
    except httpx.HTTPError:
        sessions = []
    for session in sessions[:20]:
        tid = session["thread_id"]
        label = f"{'▶ ' if session.get('running') else ''}{tid}"
        if st.button(label, key=f"sess-{tid}", width="stretch"):
            state.thread_id = tid
            load_history(tid)
            st.rerun()

    st.divider()
    col_cancel, col_resume = st.columns(2)
    if col_cancel.button("⏹ Cancelar", width="stretch", disabled=not state.thread_id):
        try:
            api_post(f"/sessions/{state.thread_id}/cancel")
            st.toast("Ejecución cancelada; el estado queda en el último checkpoint.")
        except httpx.HTTPStatusError as exc:
            st.toast(f"Nada que cancelar ({exc.response.status_code})")
    if col_resume.button("⏵ Reanudar", width="stretch", disabled=not state.thread_id):
        try:
            result = api_post(f"/sessions/{state.thread_id}/resume", {})
            if result.get("final"):
                state.history.append({"role": "assistant", "content": result["final"]})
            st.toast("Sesión reanudada")
            load_history(state.thread_id)
            st.rerun()
        except httpx.HTTPStatusError as exc:
            st.toast(f"No se pudo reanudar: {exc.response.json().get('detail', exc)}")

    st.divider()
    with st.expander("🔒 Auditoría HMAC", expanded=False):
        # El motor solo registra allow, deny y error: `require_approval` es
        # una propiedad de la política, nunca una decisión auditada.
        decision_filter = st.selectbox(
            "Filtrar por decisión",
            options=["todas", "allow", "deny", "error"],
            index=0,
            key="audit-decision-filter",
        )
        if st.button("🔁 Verificar ahora", key="audit-verify-now", width="stretch"):
            verificar_auditoria.clear()
        try:
            # Verificación completa cacheada (60 s); las últimas 20 filas
            # llegan en una sola petición con `order=desc`.
            verify_data = verificar_auditoria()
            audit_entries = fetch_recent_audit_entries(
                api_get, decision=decision_filter, recent_limit=20
            )
            overview = format_audit_overview(verify_data, audit_entries)
            if overview["valid"]:
                st.success(overview["status_text"])
            else:
                st.error(overview["status_text"])
            if overview["rows"]:
                st.dataframe(overview["rows"], width="stretch", hide_index=True)
            else:
                st.caption("Sin eventos de auditoría para este filtro.")
        except httpx.HTTPStatusError as exc:
            # 503 = la API no sirve la auditoría sin AM_API_TOKEN: es una
            # configuración, no una avería; se explica en vez de avisar.
            mensaje = audit_error_message(exc.response.status_code, _detalle_http(exc))
            if exc.response.status_code == 503:
                st.info(mensaje)
            else:
                st.warning(mensaje)
        except httpx.HTTPError:
            st.warning(audit_error_message(None))


# ----------------------------------------------------------------------
# Zona principal: historial + aprobaciones + chat
# ----------------------------------------------------------------------
st.header("Chat")
if state.thread_id:
    st.caption(f"Sesión: `{state.thread_id}`")

for message in state.history:
    with st.chat_message(message["role"]):
        st.markdown(neutralize_markdown_images(message["content"]))

# El servidor manda: si la aprobación ya se resolvió, el formulario debe
# desaparecer solo, sin que el usuario tenga que refrescar nada a mano.
_ejecutando = sincronizar_pendientes()
if _ejecutando:
    st.info("⏳ El turno se está procesando. Con el modelo local puede tardar; "
            "esta página se actualiza al interactuar con ella.")

# --- Aprobación pendiente: borrador editable -------------------------
if state.pending_approval:
    payload = state.pending_approval
    args = payload.get("args", {})
    with st.container(border=True):
        st.subheader("✋ Aprobación requerida")
        st.write(neutralize_markdown_images(
            payload.get("mensaje", f"La tool '{payload.get('tool')}' requiere aprobación.")
        ))
        to = st.text_input("Para", value=str(args.get("to", "")), key="appr-to")
        subject = st.text_input("Asunto", value=str(args.get("subject", "")), key="appr-subject")
        body = st.text_area("Cuerpo", value=str(args.get("body", "")), height=180, key="appr-body")
        col_ok, col_no = st.columns(2)
        if col_ok.button("✅ Aprobar y enviar", type="primary", width="stretch"):
            edits = {}
            if to and to != args.get("to"):
                edits["to"] = to
            if subject and subject != args.get("subject"):
                edits["subject"] = subject
            if body and body != args.get("body"):
                edits["body"] = body

            def _aprobar():
                resolver(api_post(
                    f"/sessions/{state.thread_id}/approve",
                    {"approved": True, "edits": edits or None},
                ))

            if accion_hitl("No se pudo aprobar", _aprobar):
                st.rerun()
        if col_no.button("❌ Rechazar", width="stretch"):
            if accion_hitl(
                "No se pudo rechazar",
                lambda: resolver(api_post(
                    f"/sessions/{state.thread_id}/approve", {"approved": False}
                )),
            ):
                st.rerun()

# --- Aclaración pendiente --------------------------------------------
if state.pending_clarify:
    with st.container(border=True):
        st.subheader("❓ El asistente necesita una aclaración")
        st.write(neutralize_markdown_images(state.pending_clarify.get("question", "")))
        answer = st.text_input("Tu respuesta", key="clarify-answer")
        if st.button("Responder", type="primary") and answer:
            if accion_hitl(
                "No se pudo responder",
                lambda: resolver(api_post(
                    f"/sessions/{state.thread_id}/resume", {"answer": answer}
                )),
            ):
                st.rerun()

# --- Entrada de chat con streaming -----------------------------------
# Con una aprobación/aclaración pendiente, escribir un mensaje nuevo lo
# inyectaba como turno suelto (la causa de que 'approve' acabara en el chat).
# Se desactiva la entrada y se guía al usuario hacia los botones.
_hay_pendiente = bool(state.pending_approval or state.pending_clarify)
prompt = st.chat_input(
    "Responde a la aprobación/aclaración de arriba para continuar…"
    if _hay_pendiente
    else "Escribe tu petición (p. ej. el guion de demo del README)…",
    disabled=_hay_pendiente,
)
if prompt:
    state.history.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(neutralize_markdown_images(prompt))

    with st.chat_message("assistant"):
        status = st.status("Supervisando…", expanded=False)
        placeholder = st.empty()
        streamed = ""
        final_text = ""
        interrupted = False
        try:
            for event, data in iter_sse(prompt, state.thread_id):
                if event == "session":
                    state.thread_id = data.get("thread_id")
                elif event == "node":
                    status.update(label=f"Nodo activo: **{data.get('node')}**")
                elif event == "tool_call":
                    status.write(neutralize_markdown_images(
                        f"🔧 Tool: `{data.get('tool')}` args={data.get('args')}"
                    ))
                elif event == "tool_result":
                    status.write(neutralize_markdown_images(
                        f"📦 Resultado de `{data.get('tool')}` recibido"
                    ))
                elif event == "token":
                    streamed += data.get("content", "")
                    # Sobre el texto ACUMULADO: «!» y «[» pueden llegar en tokens distintos.
                    placeholder.markdown(neutralize_markdown_images(streamed + "▌"))
                elif event == "interrupt":
                    interrupted = True
                    if data.get("type") == "approval":
                        state.pending_approval = data
                    elif data.get("type") == "clarify":
                        state.pending_clarify = data
                elif event == "done":
                    final_text = data.get("final") or streamed
                elif event in ("error", "cancelled"):
                    final_text = f"⚠️ {event}: {data.get('detail', data)}"
        except httpx.HTTPError as exc:
            final_text = f"⚠️ Error de conexión con la API: {exc}"

        status.update(label="Turno completado", state="complete")
        if interrupted and not final_text:
            final_text = "⏸️ Ejecución pausada: revisa la aprobación/aclaración pendiente."
        placeholder.markdown(
            neutralize_markdown_images(final_text or streamed or "(sin respuesta)")
        )
        state.history.append({"role": "assistant", "content": final_text or streamed})
    st.rerun()
