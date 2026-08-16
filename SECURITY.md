# Política de seguridad de AgentMesh

AgentMesh es una plataforma agéntica con herramientas de **efectos reales**
(envío de email, clonado de repositorios). Este documento describe el modelo
de amenazas, las capas de defensa y el **mapeo explícito al
[OWASP Top 10 para aplicaciones LLM (2025)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)**
con las mitigaciones concretas implementadas en este repositorio.

## Principios

1. **El LLM propone; la política dispone.** Ninguna instrucción de prompt es
   una barrera de seguridad: las barreras son código determinista que envuelve
   cada tool (`PolicyEngine`) y verificación criptográfica en el recurso
   (token HMAC en `mcp-email`).
2. **Fail-closed.** Lo no listado en `policies/policies.yaml` se deniega; un
   agente solo ve las tools que tiene concedidas.
3. **Todo contenido externo son datos.** Ficheros, repos y respuestas de APIs
   se envuelven con delimitadores y aviso de no-ejecución antes de llegar al
   modelo.
4. **Todo queda registrado.** Auditoría append-only con hash encadenado:
   manipular o borrar un evento rompe la cadena de forma detectable.

## Arquitectura de defensa (tres capas + auditoría)

| Capa | Módulo | Qué hace |
|---|---|---|
| 1. Entrada | `src/agentmesh/guardrails/input_filter.py` | Heurísticas regex (ES/EN) de inyección directa, límites de longitud, envoltura de contenido externo. Determinista y testeable sin GPU |
| 2. Acción (crítica) | `src/agentmesh/guardrails/policy_engine.py` + `policies/policies.yaml` | Permisos tool↔agente, allowlist de destinatarios y hosts, tamaños, presupuestos, `requires_approval` con `interrupt()` y re-validación tras ediciones humanas |
| 2b. Recurso | `mcp-servers/email/server.py` | Verificación HMAC del `approval_token` (secreto compartido `AM_APPROVAL_SECRET`, TTL) en el propio servidor: sin token válido no hay SMTP |
| 3. Salida | `src/agentmesh/guardrails/output_filter.py` | Redacción de PII (email, teléfono, DNI/NIE, IBAN) en la respuesta final; hook de moderación |
| Auditoría | `src/agentmesh/guardrails/audit.py` | Tabla sqlite append-only (triggers anti UPDATE/DELETE) con `hash = SHA-256(hash_anterior + evento)` |

## Mapeo OWASP LLM Top 10 → mitigaciones del repo

| Riesgo OWASP | Mitigaciones concretas en AgentMesh |
|---|---|
| **LLM01 — Prompt Injection** | Capa 1: `input_filter.analyze()` (corpus de patrones ES/EN, testeado en `tests/test_input_filter.py` y `evals/attacks.jsonl` con gate del 100 %). Inyección indirecta: `wrap_external_content()` delimita salidas de `extract_text`/`summarize_stub`/`run_static_analysis` como datos no confiables (`wrap_output_as_external` en policies.yaml). Aunque la capa 1 falle, la capa 2 impide las acciones dañinas |
| **LLM02 — Sensitive Information Disclosure** | Redacción de PII por regex en la respuesta final (`output_filter.redact`); los argumentos de tools se truncan en auditoría (`_preview`); secretos solo por variables de entorno (`.env` fuera del repo, `.env.example` como plantilla). TODO(jairo): Presidio para logs/trazas |
| **LLM03 — Supply Chain** | Versiones exactas fijadas en todos los `pyproject.toml` (verificadas contra el entorno real); imágenes base `python:3.12-slim` concretas; CI reproducible. `mcp` se fija `<2` deliberadamente (la 2.x rompe compatibilidad) |
| **LLM04 — Data and Model Poisoning** | No se entrena ningún modelo con datos de usuarios. El contenido de repos/documentos (potencialmente envenenado) jamás se ejecuta: `mcp-code` solo hace análisis estático y sus salidas se marcan como contenido externo |
| **LLM05 — Improper Output Handling** | La salida del LLM nunca se ejecuta ni interpola en shells/SQL: las llamadas a tools pasan por validación de argumentos del policy engine; las respuestas al usuario pasan por el filtro de salida; la UI renderiza markdown sin HTML arbitrario |
| **LLM06 — Excessive Agency** | El corazón del diseño: permisos mínimos por agente (fail-closed), `requires_approval` con humano en el bucle para `send_email` (interrupt + token HMAC verificado en el recurso), allowlist de destinatarios y de hosts git, presupuestos `max_iterations`/`max_tool_calls`, y contenedor `mcp-code` endurecido (cap_drop ALL, read_only, tmpfs, mem_limit, pids_limit — ver compose.yaml) |
| **LLM07 — System Prompt Leakage** | Los prompts de sistema no contienen secretos (son públicos en este repo); los intentos de exfiltración de prompt se bloquean en capa 1 (`exfiltracion_prompt`); ningún dato sensible viaja en prompts |
| **LLM08 — Vector and Embedding Weaknesses** | No aplica en la base (sin RAG). La extensión de memoria semántica (TODO(jairo): Store+Qdrant) documentará control de acceso por usuario antes de activarse |
| **LLM09 — Misinformation** | El sintetizador tiene contrato de cita obligatoria de tools (`[get_weather_forecast]`) y prohibición de inventar datos fuera de los artifacts; si el LLM no está disponible, la degradación es determinista (lista de resultados reales). Los datos vienen de APIs oficiales (Open-Meteo, REE, AEMET) |
| **LLM10 — Unbounded Consumption** | Presupuestos por turno en el estado del grafo (iteraciones y llamadas a tools, aplicados por el policy engine), `max_arg_chars`, límite de tamaño de repos (`AM_CODE_MAX_REPO_MB`) y de documentos (`max_size_mb`), timeouts de httpx/subprocess, `mem_limit`/`pids_limit` en mcp-code y límite de longitud de entrada de usuario |

## Evaluación continua de seguridad

- `evals/attacks.jsonl` (20 ataques directos e indirectos) + `run_attack_eval.py`:
  determinista, **exige 100 % de bloqueo** y corre en CI (`evals.yml`) y en
  cada `make eval-attacks`.
- Test crítico de integración: `tests/test_mcp_email.py` hace explotar el
  proceso si `send_email` toca SMTP sin token válido; `tests/test_api.py`
  verifica que el token emitido por `/approve` valida contra el borrador
  correcto; `tests/test_graph_flow.py` cubre el interrupt de aprobación
  extremo a extremo.

## Límites conocidos (honestidad técnica)

- Las heurísticas de capa 1 son regex: un ataque novedoso puede eludirlas.
  Por diseño, la seguridad NO depende de esa capa (defensa en profundidad);
  aun así está prevista la suma de Prompt-Guard/Llama-Guard (TODO(jairo)).
- `mcp-code` conserva acceso de red (necesita git y servir MCP); el egress
  real lo limita la allowlist. El aislamiento total (gVisor + egress proxy)
  está documentado como extensión.
- Al reanudar tras un `interrupt()`, el nodo del agente se re-ejecuta desde su
  inicio (semántica de LangGraph): las tools previas deben ser idempotentes,
  como se documenta en `graph/hitl.py`.

## Reporte de vulnerabilidades

Abre un aviso privado de seguridad en GitHub (`Security > Report a
vulnerability`) o escribe a jairosarabia@gmail.com. Compromiso de respuesta
en 72 h. No abras issues públicas con detalles explotables.
