"""Human-in-the-loop: hook de aprobación basado en ``interrupt()``.

El policy engine invoca este hook para las tools ``requires_approval``.
``interrupt()`` pausa el grafo dejando un checkpoint consistente; la API
reanuda con ``Command(resume=payload)`` donde ``payload`` incluye la
decisión humana, las ediciones del borrador y el ``approval_token`` HMAC
emitido por la app (que el servidor mcp-email verifica de nuevo).

Nota de semántica LangGraph: al reanudar, el nodo del agente se
re-ejecuta desde su inicio hasta el punto del ``interrupt``, que entonces
devuelve el payload. Por eso las tools previas deben ser idempotentes
(p. ej. ``draft_email`` re-crea un borrador equivalente).
"""

from __future__ import annotations

from typing import Any

from langgraph.types import interrupt


def approval_hook(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Pausa el grafo y espera la decisión humana para ``tool``.

    El valor del interrupt llega a la API/UI como evento SSE y contiene
    todo lo necesario para pintar el borrador editable.
    """
    payload = interrupt(
        {
            "type": "approval",
            "tool": tool,
            "args": args,
            "mensaje": _describir(tool, args),
        }
    )
    return payload if isinstance(payload, dict) else {"approved": False}


def _describir(tool: str, args: dict[str, Any]) -> str:
    """Describe en concreto la acción que se va a autorizar.

    Un "la tool X requiere aprobación humana" no dice qué se va a hacer:
    el humano tiene que poder decidir sin adivinar ni recordar en qué
    punto de la conversación está.
    """
    if tool == "send_email":
        destino = args.get("to")
        asunto = args.get("subject")
        detalle = (
            f"Se enviará un email a {destino}" if destino
            else "Se enviará el email al destinatario del borrador"
        )
        if asunto:
            detalle += f' con el asunto «{asunto}»'
        borrador = args.get("draft_id")
        if borrador:
            detalle += f" (borrador {borrador})"
        return (
            f"{detalle}. Nada sale hasta que pulses Aprobar; puedes editar "
            "destinatario, asunto y cuerpo antes de hacerlo."
        )
    return (
        f"Se va a ejecutar '{tool}', que requiere tu autorización. "
        "Revisa los datos y edítalos si hace falta antes de aprobar."
    )


def ask_user(question: str) -> str:
    """Interrupt de aclaración: pregunta al usuario y devuelve su respuesta."""
    payload = interrupt({"type": "clarify", "question": question})
    if isinstance(payload, dict):
        return str(payload.get("answer", ""))
    return str(payload)
