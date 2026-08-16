# ADR-0001 — Topología multiagente: supervisor con router vs swarm

- Estado: aceptada
- Fecha: 2026-08-01

## Contexto

AgentMesh orquesta cuatro agentes especializados (datos, documentos,
comunicaciones, código). LangGraph permite dos topologías principales:

1. **Supervisor**: un nodo router decide a qué agente delegar cada petición;
   los agentes devuelven el control y un sintetizador redacta la respuesta.
2. **Swarm / handoffs**: los agentes se transfieren el control entre sí
   directamente (herramientas de handoff), sin coordinador central.

## Decisión

Usamos **supervisor con salida estructurada** (`RouterDecision` Pydantic) y un
**fallback determinista por reglas** si el LLM falla o devuelve JSON inválido.

## Justificación

- **Trazabilidad y evaluación**: la decisión de enrutado es un dato tipado que
  se registra y se evalúa (evals/tool_selection.jsonl exige accuracy >= 0.9).
  En un swarm la "decisión" queda diluida en handoffs difíciles de auditar.
- **Guardarraíles**: con un único punto de entrada, el policy engine y el
  filtro de entrada se aplican una sola vez y antes de ejecutar nada.
- **HITL**: las interrupciones (aprobación de email, aclaraciones) encajan de
  forma natural en un grafo jerárquico con checkpoints por thread.
- **Coste**: el router es una llamada corta; los handoffs multiplican turnos.
- El fallback por reglas hace el sistema **testeable sin LLM** (CI sin GPU).

## Consecuencias

- Peticiones multi-dominio se resuelven por rondas (el supervisor re-enruta
  tras cada agente hasta agotar el plan o el presupuesto), no en paralelo.
- TODO(jairo): explorar `langgraph-swarm` para colaboraciones entre pares
  cuando exista una suite de evaluación de trayectorias que lo mida.
