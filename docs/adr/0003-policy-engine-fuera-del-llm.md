# ADR-0003 — Policy engine declarativo fuera del LLM

- Estado: aceptada
- Fecha: 2026-08-01

## Contexto

Un sistema agéntico con tools de efectos reales (email, clonado de repos)
no puede fiar su seguridad a las instrucciones del prompt: la inyección
(directa o indirecta) puede convencer al modelo de saltárselas
(OWASP LLM01, LLM06 "excessive agency").

Alternativas evaluadas:
1. Confiar en el system prompt ("no envíes emails sin permiso").
2. Guardarraíles solo de entrada/salida (clasificadores).
3. **Política declarativa aplicada en código, alrededor de cada tool.**

## Decisión

`policies/policies.yaml` define, fuera del modelo: tools permitidas por
agente, tools con `requires_approval`, allowlists (destinatarios de email,
hosts git, dominios salientes), límites de tamaño y presupuestos
(`max_iterations`, `max_tool_calls`). `PolicyEngine.wrap_tools()` envuelve
cada tool LangChain: filtra las no permitidas, valida argumentos antes de
ejecutar, exige aprobación humana donde toca y registra TODO en la
auditoría append-only con hash encadenado. La violación lanza
`PolicyViolation`: el agente recibe el error como observación, pero la
acción NUNCA se ejecuta.

## Justificación

- **El prompt es una sugerencia; el wrapper es una barrera.** Aunque el LLM
  esté comprometido, la llamada se valida con código determinista.
- **Auditable y testeable sin LLM**: la suite de ataques (evals/attacks.jsonl)
  y los tests de policy corren en CI sin GPU ni red.
- **Defensa adicional en el recurso**: `send_email` exige además un token
  HMAC emitido por la app SOLO tras la aprobación humana; ni siquiera un
  agente comprometido puede enviar sin ese token (verificación en el
  propio servidor mcp-email con secreto compartido).

## Consecuencias

- Añadir una tool exige declararla en la política (falla cerrado: lo no
  listado se deniega). Es fricción deliberada.
- La política es YAML versionado: los cambios de permisos pasan por PR.
