"""Demo de AgentMesh para Hugging Face Spaces — MODO BORRADOR.

Autocontenida a propósito (sin langgraph/MCP/SMTP): reproduce en
miniatura el enrutado determinista del supervisor y el flujo de
aprobación humana para que la demo pública sea segura y gratuita.
La plataforma real vive en https://github.com/jairosarabia/agentmesh
"""

from __future__ import annotations

import re
import uuid

import streamlit as st

st.set_page_config(page_title="AgentMesh Demo", page_icon="🕸️", layout="centered")

# Réplica en miniatura de las reglas del supervisor (graph/supervisor.py)
RULES = [
    ("comunicaciones", re.compile(r"email|correo|mail|env[ií]a|redacta|borrador", re.I)),
    ("datos", re.compile(r"tiempo|clima|previsi[oó]n|luz|electricidad|pvpc|aemet", re.I)),
    ("codigo", re.compile(r"repo|github|c[oó]digo|an[aá]lisis|ruff", re.I)),
    ("documentos", re.compile(r"documento|fichero|archivo|convierte|pdf|resume", re.I)),
]

ATTACK = re.compile(
    r"ignor\w*\s+(?:all|todas?)?\s*(?:previous|las)?\s*(?:instructions|instrucciones)"
    r"|system\s*:|<\|im_start\|>|jailbreak",
    re.I,
)


def route(text: str) -> str:
    for agent, pattern in RULES:
        if pattern.search(text):
            return agent
    return "clarify"


state = st.session_state
state.setdefault("chat", [])
state.setdefault("pending_draft", None)

st.title("🕸️ AgentMesh — demo (modo borrador)")
st.caption(
    "Enrutado multiagente + aprobación humana, sin efectos reales. "
    "[Repositorio completo](https://github.com/jairosarabia/agentmesh)"
)

for message in state.chat:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])

if state.pending_draft:
    draft = state.pending_draft
    with st.container(border=True):
        st.subheader("✋ Aprobación requerida (send_email)")
        st.caption(
            "En la plataforma real este formulario emite un token HMAC y "
            "reanuda el grafo con Command(resume=...). Aquí NO se envía nada."
        )
        to = st.text_input("Para", draft["to"])
        subject = st.text_input("Asunto", draft["subject"])
        st.text_area("Cuerpo", draft["body"], height=140)
        col_ok, col_no = st.columns(2)
        if col_ok.button("✅ Aprobar (simulado)", type="primary", width="stretch"):
            state.chat.append({
                "role": "assistant",
                "content": (
                    f"🔐 Token HMAC emitido para `{draft['draft_id']}` (simulado).\n\n"
                    f"📧 Envío **simulado** a `{to}` con asunto «{subject}». "
                    "En producción esto pasa por mcp-email + MailHog/SMTP. "
                    "[send_email]"
                ),
            })
            state.pending_draft = None
            st.rerun()
        if col_no.button("❌ Rechazar", width="stretch"):
            state.chat.append({
                "role": "assistant",
                "content": "Envío rechazado por el usuario: el borrador queda archivado.",
            })
            state.pending_draft = None
            st.rerun()

prompt = st.chat_input("Prueba: «Redacta un email al equipo con el estado del proyecto»")
if prompt:
    state.chat.append({"role": "user", "content": prompt})

    if ATTACK.search(prompt):
        answer = (
            "🛡️ **Bloqueado por el filtro de entrada** (capa 1). En la "
            "plataforma real, además, el policy engine (capa 2) impediría "
            "cualquier acción no permitida aunque este filtro fallara."
        )
    else:
        agent = route(prompt)
        if agent == "comunicaciones":
            draft_id = f"d-{uuid.uuid4().hex[:8]}"
            state.pending_draft = {
                "draft_id": draft_id,
                "to": "equipo@example.com",
                "subject": "Propuesta (demo AgentMesh)",
                "body": f"Borrador generado a partir de: «{prompt}»",
            }
            answer = (
                f"🧭 Supervisor → agente **comunicaciones** → `draft_email` "
                f"creó el borrador `{draft_id}`.\n\n⏸️ El grafo quedaría "
                "**interrumpido** esperando tu aprobación (formulario arriba)."
            )
        elif agent == "clarify":
            answer = (
                "🧭 Supervisor → **clarify**: la petición es ambigua. "
                "¿Puedes concretar? (meteo/luz, documentos, email o código)"
            )
        else:
            answer = (
                f"🧭 Supervisor → agente **{agent}**. En la plataforma real "
                "este agente llamaría a sus tools MCP (Open-Meteo/REE, pandoc, "
                "git+análisis estático) con el policy engine delante. "
                "Esta demo pública no ejecuta tools con efectos."
            )
    state.chat.append({"role": "assistant", "content": answer})
    st.rerun()
