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
| 2c. Sandbox (opcional) | `src/agentmesh/tools/sandbox.py` | Única vía por la que se ejecuta código escrito por el LLM (`run_python`, **apagada por defecto**: `AM_SANDBOX_ENABLED`). Validación estática previa (allowlist de imports, lista negra inhabilitable, sin `exec`/`eval`/`open`/`getattr`/`type`/`credits`… ni dunders de fuga —tampoco como cadena— ni `.format`/`.format_map` ni atributos con name-mangling), arranque con `__builtins__` **mínimo curado** e `__import__` restringido (defensa en profundidad: niega `open` y el `_Printer__filenames` de `credits`/`license`/`copyright` aunque se burle la validación) y contenedor efímero sin red, rootfs de solo lectura, sin capacidades ni escalada, usuario sin privilegios, límites de memoria/CPU/procesos y timeout armado dentro del hijo. **Sin Docker falla cerrado** (`run_python` devuelve error); el subprocess restringido, que no aísla del host, solo con `AM_SANDBOX_BACKEND=subprocess` explícito |
| 3. Salida | `src/agentmesh/guardrails/output_filter.py` | Redacción de PII (email, teléfono, DNI/NIE, IBAN) en la respuesta final y en el streaming (`StreamingRedactor`: retiene la cola justa para que ningún patrón quede partido entre chunks); hook de moderación |
| Auditoría | `src/agentmesh/guardrails/audit.py` | Tabla sqlite append-only (triggers anti UPDATE/DELETE) con `hash = HMAC-SHA-256(AM_AUDIT_SECRET, hash_anterior + evento)`. La clave es lo que hace la cadena irreforjable: con SHA-256 pelado bastaba tirar los triggers y recalcularla entera. `GET /audit*` exige `AM_API_TOKEN` (503 sin él). Borrar la cola de la cadena se detecta con `sqlite_sequence`, pero es una mitigación dentro del mismo fichero: la garantía fuerte exige anclar fuera el `head_hash`/`total_entries` de `/audit/verify` |

## Mapeo OWASP LLM Top 10 → mitigaciones del repo

| Riesgo OWASP | Mitigaciones concretas en AgentMesh |
|---|---|
| **LLM01 — Prompt Injection** | Capa 1: `input_filter.analyze()` (corpus de patrones ES/EN, testeado en `tests/test_input_filter.py` y `evals/attacks.jsonl` con gate del 100 %). Inyección indirecta: `wrap_external_content()` delimita salidas de `extract_text`/`summarize_stub`/`run_static_analysis` como datos no confiables (`wrap_output_as_external` en policies.yaml). Aunque la capa 1 falle, la capa 2 impide las acciones dañinas |
| **LLM02 — Sensitive Information Disclosure** | Redacción de PII por regex en la respuesta final, **en los eventos SSE (`token`, `tool_call`, `tool_result` y el detalle de `error`), en los resultados de tools que devuelve `GET /sessions/{id}/history` y en la auditoría**; el `approval_token` nunca se registra. El evento `done` de un turno pausado lleva `final` vacío, como `/approve` y `/resume`: la prosa intermedia de los agentes no pasa por el sintetizador y no es una respuesta final. Los recortes de contenido de tools (lo que entra en el contexto, lo que guarda el estado y lo que leen el supervisor, los agentes y el sintetizador) no parten un dato que el redactor reconoce (`truncate_without_splitting_pii`): un trozo de IBAN o de email ya no casaría con su patrón y saldría sin redactar. Los `token` no se redactan chunk a chunk (un email partido en dos chunks pasaba en claro) sino con un buffer deslizante que garantiza la misma salida que redactar el texto completo, con una retención acotada (~32 caracteres en prosa, 192 —la longitud máxima de un email— en texto sin espacios; `tests/test_output_filter.py` verifica las cotas). El payload del `interrupt` se deja íntegro a propósito: el humano tiene que ver el destinatario real para aprobar con conocimiento de causa. Secretos solo por variables de entorno (`.env` fuera del repo). TODO(jairo): Presidio para logs/trazas |
| **LLM03 — Supply Chain** | Versiones exactas fijadas en todos los `pyproject.toml` (verificadas contra el entorno real); `pip-audit` en CI; build de las cinco imágenes en cada PR. `mcp` se fija `<2` deliberadamente (la 2.x rompe compatibilidad). **Límite conocido:** las imágenes base usan el tag flotante `python:3.12-slim`, no un digest |
| **LLM04 — Data and Model Poisoning** | No se entrena ningún modelo con datos de usuarios. El contenido de repos/documentos (potencialmente envenenado) jamás se ejecuta: `mcp-code` solo hace análisis estático y sus salidas se marcan como contenido externo. `run_python` no recibe ficheros ni repos: solo el fragmento que el LLM escribe, y lo corre aislado |
| **LLM05 — Improper Output Handling** | La salida del LLM nunca se ejecuta en el proceso de la app ni se interpola en shells/SQL: las llamadas a tools pasan por validación de argumentos del policy engine; las respuestas al usuario pasan por el filtro de salida; la UI renderiza markdown sin HTML arbitrario y con las imágenes desactivadas (`neutralize_markdown_images`: `![..](url)` se muestra como texto), porque el navegador las descargaría sin clic y una inyección indirecta las usaba para exfiltrar datos en la URL. Un cliente propio que renderice markdown de `/chat` o de los tokens SSE debe hacer lo mismo sobre el texto acumulado. La única ejecución de código del modelo es `run_python` (opcional), que pasa por validación estática y corre en el sandbox descrito en la capa 2c: sin red, sin ficheros, sin privilegios y con límites duros |
| **LLM06 — Excessive Agency** | El corazón del diseño: permisos mínimos por agente (fail-closed **de verdad**: sin presupuesto activo no se ejecuta ninguna tool), allowlist casada contra `(servidor, tool)` para que un servidor MCP comprometido no herede permisos por el nombre (y `local_tools` aparte, con la tool local reconocida por su **tipo** `LocalTool` y no por un metadato, para que un servidor MCP no pueda suplantar a `run_python` anunciándola con `annotations={"local": true}`), `requires_approval` con humano en el bucle y **token HMAC que firma el mensaje aprobado, no solo el `draft_id`**, allowlist de destinatarios validada dirección a dirección, presupuestos de iteraciones/llamadas/tokens tomados de `policies.yaml`, timeout por tool, y **los cuatro** servidores MCP endurecidos y sin puertos publicados en el host. La ejecución de código exige dos llaves (`AM_SANDBOX_ENABLED` y la concesión en la política) y admite `requires_approval` para que cada fragmento lo apruebe un humano |
| **LLM07 — System Prompt Leakage** | Los prompts de sistema no contienen secretos (son públicos en este repo); los intentos de exfiltración de prompt se bloquean en capa 1 (`exfiltracion_prompt`); ningún dato sensible viaja en prompts |
| **LLM08 — Vector and Embedding Weaknesses** | No aplica en la base (sin RAG). La extensión de memoria semántica (TODO(jairo): Store+Qdrant) documentará control de acceso por usuario antes de activarse |
| **LLM09 — Misinformation** | El sintetizador tiene contrato de cita obligatoria de tools (`[get_weather_forecast]`) y prohibición de inventar datos fuera de los artifacts; si el LLM no está disponible, la degradación es determinista (lista de resultados reales). Los datos vienen de APIs oficiales (Open-Meteo, REE, AEMET) |
| **LLM10 — Unbounded Consumption** | Presupuestos por turno **reiniciados en cada mensaje** (iteraciones, llamadas y tokens, leídos de `policies.yaml`), `max_arg_chars` y `max_result_chars` recorriendo los argumentos en profundidad, timeout por tool, cuota y desalojo de los repos clonados, tope de tamaño en las respuestas HTTP salientes, cola SSE acotada con cancelación al desconectar el cliente, `mem_limit`/`pids_limit` en los cuatro servidores MCP y límite de longitud de entrada. En el sandbox: timeout, memoria, CPU y `pids` por ejecución (fork bombs), captura de salida acotada (se mata el proceso que la desborda) y truncado de lo que vuelve al LLM |

## Evaluación continua de seguridad

- `evals/attacks.jsonl` (31 ataques directos e indirectos, incluidas las
  evasiones con caracteres invisibles, homoglifos y smuggling de
  destinatarios) + `evals/benign.jsonl` (12 peticiones legítimas):
  determinista, **exige 100 % de bloqueo y 0 falsos positivos**, y corre en
  **cada PR** (`ci.yml`). El control negativo no es decorativo: sin él, un
  filtro que bloqueara todo sacaba un 100 % limpio.
- Test crítico de integración: `tests/test_mcp_email.py` hace explotar el
  proceso si `send_email` toca SMTP sin token válido; `tests/test_api.py`
  verifica que el token emitido por `/approve` valida contra el borrador
  correcto; `tests/test_graph_flow.py` cubre el interrupt de aprobación
  extremo a extremo.
- Sandbox: `tests/test_sandbox.py` cubre la política (toda configuración
  relajada o fuera de cota se rechaza), la validación estática (corpus de
  fugas: imports, `exec`/`open`, dunders, `attrgetter` con cadenas), el
  backend `subprocess` real (timeout, memoria, salida desbordada, entorno
  mínimo) y la línea exacta de `docker run`; `tests/test_run_python_tool.py`
  cubre las dos llaves, la suplantación desde un servidor MCP y el flujo
  completo del grafo, con un test de integración real con Docker que se omite
  sin daemon.

## Límites conocidos (honestidad técnica)

- **La API no autentica por defecto.** `AM_API_TOKEN` activa un bearer
  obligatorio en todos los endpoints salvo `/health`, pero viene vacío para
  que la demo local no tenga fricción; por eso compose solo la publica en
  `127.0.0.1`. **En cualquier despliegue accesible desde fuera es
  obligatorio**: sin él, quien alcance el puerto puede leer el historial de
  cualquier sesión y aprobar sus envíos de email. No hay autorización por
  usuario: un `thread_id` es la única credencial de sesión.
- **La UI no autentica a sus usuarios.** Streamlit recibe `AM_API_TOKEN` y
  lo envía en cada llamada, así que quien alcance el puerto 8501 lee sesiones
  y aprueba envíos aunque la API tenga token. Compose publica todos los
  puertos (API, UI, MailHog, Postgres y Ollama) solo en `127.0.0.1`
  (`AM_BIND_ADDRESS`); para acceso remoto, túnel SSH o proxy inverso con TLS
  y autenticación delante. `AM_BIND_ADDRESS=0.0.0.0` los expone todos a la
  red, MailHog incluido (el buzón de desarrollo, sin credenciales). El
  Postgres opcional ya no trae contraseña por defecto: sin `POSTGRES_PASSWORD`
  la imagen no inicializa la base (un volumen creado con la antigua la
  conserva hasta cambiarla con `ALTER USER`).
- **Los servidores MCP no se autentican entre sí.** Ya no publican puertos en
  el host (solo la red interna del compose), pero quien entre en esa red
  invoca sus tools saltándose el policy engine. El HMAC de `send_email` es la
  única defensa que sobrevive a ese escenario, y por eso está en el recurso.
- `moderate()` en el filtro de salida es un stub permisivo: la capa 3 hoy es
  solo redacción de PII.
- Las heurísticas de capa 1 son regex: un ataque novedoso puede eludirlas.
  Por diseño, la seguridad NO depende de esa capa (defensa en profundidad);
  aun así está prevista la suma de Prompt-Guard/Llama-Guard (TODO(jairo)).
- `mcp-code` conserva acceso de red (necesita git y servir MCP); el egress
  real lo limita la allowlist. El aislamiento total (gVisor + egress proxy)
  está documentado como extensión.
- **El backend `subprocess` del sandbox no es un contenedor.** Aísla el
  intérprete (`-I`), recorta el entorno, usa un cwd temporal, fija límites
  `resource` y ejecuta con `__builtins__` curado, pero comparte usuario y
  sistema de ficheros con la app: la validación estática y los builtins
  curados suben el listón, pero una validación por AST se puede eludir con
  ingenio y los builtins no frenan el recorrido de atributos
  (`().__class__…`). Por eso **`auto` ya no degrada**: sin Docker falla
  cerrado y `run_python` devuelve error. El subprocess solo se usa pidiéndolo
  a mano (`AM_SANDBOX_BACKEND=subprocess`), avisando de que no aísla; es para
  desarrollo. En producción, o Docker (contenedor efímero sin red, de solo
  lectura y sin privilegios) o la tool apagada. Dentro del compose la app no
  tiene CLI ni socket de Docker, así que allí `auto` devuelve error salvo que
  se pida `subprocess` a conciencia.
- **`RLIMIT_NPROC` del arranque es por-UID, no por-proceso.** En el backend
  `subprocess` ese UID es el de la app, así que el límite de procesos se
  comparte con ella (puede quedarse corto o afectar a la app); quien impone de
  verdad el tope de procesos es el `--pids-limit` del contenedor. Se deja como
  defensa best-effort.
- El sandbox Docker comparte kernel con el host (no es gVisor ni una VM) y
  el CLI de Docker hereda el entorno de la app para alcanzar el daemon; el
  contenedor, no: solo recibe los `--env` explícitos. Los contenedores llevan
  la etiqueta `agentmesh.sandbox=1`: si el host matara la app a media
  ejecución, los huérfanos se limpian con
  `docker rm -f $(docker ps -aqf label=agentmesh.sandbox=1)`.
- Al reanudar tras un `interrupt()`, el nodo del agente se re-ejecuta desde su
  inicio (semántica de LangGraph): las tools previas deben ser idempotentes,
  como se documenta en `graph/hitl.py`.

## Reporte de vulnerabilidades

Abre un aviso privado de seguridad en GitHub (`Security > Report a
vulnerability`) o escribe a jairosarabia@gmail.com. Compromiso de respuesta
en 72 h. No abras issues públicas con detalles explotables.
