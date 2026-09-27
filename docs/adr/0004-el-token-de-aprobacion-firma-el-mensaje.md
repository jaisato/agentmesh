# ADR-0004 — El token de aprobación firma el mensaje, no solo el borrador

- **Estado**: aceptado
- **Fecha**: 2026-08-16
- **Contexto previo**: [ADR-0003](0003-policy-engine-fuera-del-llm.md)

## Contexto

El flujo human-in-the-loop de `send_email` es la garantía más fuerte de la
plataforma: `interrupt()` pausa el grafo, el humano ve el borrador, y solo
entonces la app emite un `approval_token` HMAC que el propio `mcp-email`
vuelve a verificar. Es defensa **en el recurso**: aunque el agente esté
comprometido, sin token válido el SMTP no se toca.

La primera versión firmaba `draft_id.timestamp`. Parecía suficiente: el token
está atado a un borrador concreto y caduca a los 900 s.

No lo era. `send_email` acepta `to`, `subject` y `body` como argumentos
opcionales para aplicar las ediciones que el humano haga durante la
aprobación, y los aplicaba **después** de verificar la firma:

```python
valid, reason = _verify_token(approval_token, draft_id)   # ok
...
final_to = to or row["to_addr"]                           # ← sin validar
```

Un token legítimo autorizaba, durante todo su TTL, el envío de **cualquier
contenido a cualquier dirección**. La allowlist de destinatarios vivía solo en
el policy engine de la app, así que quien alcanzara el servidor MCP —o
reutilizara un token filtrado— se la saltaba entera. El humano aprobaba una
cosa y podía enviarse otra.

## Decisión

El token firma `(draft_id, timestamp, hash(overrides))`, donde `overrides` son
los valores de `to`/`subject`/`body` que acompañan a la llamada. Formato `v2`.

Se firman los **overrides** y no el mensaje ya resuelto. La diferencia importa:

- `send_email(draft_id=D)` sin ediciones tiene overrides `null` y sigue
  validando. El borrador es inmutable en la base y su destinatario ya pasó la
  allowlist al crearse con `draft_email`.
- Si el humano edita el asunto, la app firma ese asunto concreto y el servidor
  recalcula el hash sobre lo que va a enviar: cuadra.
- Si alguien cambia `to` con un token que no lo cubría, la firma no cuadra y
  el envío se rechaza en el recurso, no en la app.

`mcp-email` replica la verificación (es un mini-proyecto autocontenido, ver
[ADR-0002](0002-mcp-streamable-http-vs-stdio.md)) y `tests/test_tokens.py`
cruza ambas implementaciones para que no puedan divergir en silencio.

## Consecuencias

- La política de destinatarios deja de depender de que el atacante pase por la
  app: el mensaje aprobado viaja criptográficamente atado al permiso.
- Romper el formato del token invalida los emitidos antes de desplegar. Es
  aceptable: caducan en 15 minutos.
- `MESSAGE_FIELDS` es ahora parte del contrato entre la app y `mcp-email`.
  Añadir un campo editable obliga a tocar los dos lados; el test cruzado lo
  detecta.
- Las ediciones del humano se normalizan en UN solo sitio
  (`agentmesh/approvals.py`) y lo usan tanto quien firma (`POST /approve`)
  como quien ejecuta (el wrapper del policy engine). Cada lado lo hacía por
  su cuenta y un `{"to": null}` se firmaba como «sin override» pero se
  ejecutaba con el destinatario mostrado: el hash no cuadraba y el envío se
  rechazaba sin explicación. `tests/test_approvals.py` hace la ida y vuelta
  completa (firma → ejecución → verificación en `mcp-email`).

## Nota sobre `interrupt()` y las tools no idempotentes

`graph/hitl.py` advierte de que, al reanudar, LangGraph re-ejecuta el nodo
desde el principio, y de ahí la exigencia de que las tools previas sean
idempotentes — algo que `draft_email` no cumple, porque acuña un `uuid4`.

Se midió y **esa re-ejecución no ocurre** con la topología actual:
`langchain.agents.create_agent` compila un subgrafo cuyas tool calls
completadas quedan checkpointeadas, así que al reanudar solo se retoma la
tarea interrumpida y el `draft_id` aprobado sobrevive intacto.

La advertencia se mantiene porque la garantía depende de la implementación de
una dependencia, no de nuestro contrato.
`tests/test_graph_flow.py::test_el_envio_usa_el_borrador_que_el_humano_aprobo`
fija ese comportamiento con un `draft_id` no determinista: si una subida de
versión cambiara la semántica, el token quedaría huérfano y el email dejaría
de salir **en silencio**. Es exactamente el tipo de fallo que un test de
regresión tiene que atrapar.
