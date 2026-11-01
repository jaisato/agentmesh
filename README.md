# AgentMesh — plataforma multiagente LangGraph + MCP con HITL y guardarraíles

[![CI](https://github.com/jaisato/agentmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/jaisato/agentmesh/actions/workflows/ci.yml)
[![Evals](https://github.com/jaisato/agentmesh/actions/workflows/evals.yml/badge.svg)](https://github.com/jaisato/agentmesh/actions/workflows/evals.yml)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-green.svg)](LICENSE)

## ¿Qué es?

**Asistente de operaciones multiagente con las herramientas como microservicios MCP.**
Un supervisor LangGraph enruta cada petición a agentes especializados (datos
públicos, documentos, email, análisis de código) que consumen tools expuestas
por **4 servidores MCP independientes en contenedores** (transporte
streamable-http). Incluye lo que separa un agente de juguete de un sistema
operable: **human-in-the-loop** (aprobación/cancelación/reanudación con
checkpoints), **guardarraíles en tres capas** con política declarativa aplicada
fuera del LLM, **auditoría append-only con hash encadenado** y **evaluación con
quality gates en CI** (selección de tools y corpus de ataques).

```mermaid
flowchart TB
  U[Usuario · UI Streamlit<br/>SSE · Aprobar/Cancelar/Reanudar] --> GW[FastAPI :8030]
  GW --> GIN[Filtro de entrada<br/>heurísticas anti-inyección]
  GIN --> SUP{Supervisor<br/>router structured output<br/>+ fallback determinista}
  subgraph Grafo [StateGraph · checkpoints por thread_id]
    SUP --> A1[Agente datos]
    SUP --> A2[Agente documentos]
    SUP --> A3[Agente comunicaciones]
    SUP --> A4[Agente código]
    SUP --> CL[clarify · interrupt]
    A1 & A2 & A3 & A4 --> SUP
    SUP --> SYN[Sintetizador<br/>respuesta final citando tools]
  end
  A1 -->|MCP| M1[[mcp-publicdata :8101]]
  A2 -->|MCP| M2[[mcp-docs :8102]]
  A3 -->|MCP| M3[[mcp-email :8103]]
  A4 -->|MCP| M4[[mcp-code :8104 · endurecido]]
  A4 -.->|tool local run_python<br/>opcional| SB[[sandbox efímero<br/>sin red · FS solo lectura]]
  SYN --> GOUT[Filtro de salida<br/>redacción PII]
  GOUT --> GW
  POL[(policies.yaml)] -.autoriza.-> A1 & A2 & A3 & A4
  AUD[(Auditoría append-only<br/>hash encadenado)] -.registra.-> POL
  CP[(Checkpointer<br/>sqlite / postgres)] <--> Grafo
  M3 --> MH[MailHog :8025 en dev]
```

## Arquitectura y decisiones

| Decisión | Resumen | ADR |
|---|---|---|
| Supervisor con router estructurado (no swarm) | Decisión de enrutado tipada, evaluable y con fallback determinista sin LLM | [ADR-0001](docs/adr/0001-supervisor-vs-swarm.md) |
| MCP streamable-http (no stdio) | Cada servidor de tools es un microservicio aislable, versionable e interoperable (sirve también a Claude Desktop) | [ADR-0002](docs/adr/0002-mcp-streamable-http-vs-stdio.md) |
| Policy engine declarativo fuera del LLM | `policies.yaml` decide qué agente usa qué tool, allowlists y límites; el wrapper deniega con `PolicyViolation` y audita todo | [ADR-0003](docs/adr/0003-policy-engine-fuera-del-llm.md) |
| El token de aprobación firma el mensaje | El HMAC cubre `(draft_id, to, subject, body)`: firmar solo el borrador dejaba redirigir el email tras la aprobación | [ADR-0004](docs/adr/0004-el-token-de-aprobacion-firma-el-mensaje.md) |
| Sandbox de ejecución de código como tool local apagada por defecto | `run_python` corre en un contenedor efímero sin red ni escritura (sin Docker falla cerrado; el subprocess restringido, que no aísla del host, solo si se pide a mano); dos llaves para encenderla y la misma allowlist/auditoría que las tools MCP | [ADR-0005](docs/adr/0005-sandbox-de-ejecucion-de-codigo.md) |

Piezas clave:

- **Agentes**: prebuilt ReAct (`langchain.agents.create_agent`, sucesor
  verificado del `create_react_agent` de LangGraph) con tool calling nativo.
- **HITL**: `interrupt()` + `Command(resume=...)`. `send_email` interrumpe
  SIEMPRE; el humano ve el borrador editable y solo entonces la app emite un
  **approval_token HMAC** que el propio servidor mcp-email re-verifica.
- **Memoria**: corto plazo = checkpoints por `thread_id` (sqlite/aiosqlite por
  defecto, Postgres opcional); las sesiones se listan y reanudan incluso tras
  reiniciar el servidor.
- **LLM**: LiteLLM → Ollama `qwen2.5:7b-instruct` local por defecto (tool-caller
  fiable; `qwen3:8b` falla al encadenar tools por su modo *thinking*); conmutable a
  cualquier proveedor por configuración (sin tocar código).

## Requisitos

- Docker + Docker Compose v2 (en Windows: WSL2; ver sección 2 del portfolio).
- Para el LLM local: [Ollama](https://ollama.com) con `ollama pull qwen2.5:7b-instruct`
  (GPU de 8 GB suficiente, Q4). Alternativa sin GPU: proveedor API vía LiteLLM.
- Desarrollo sin Docker: Python 3.12 y `pip install -e ".[dev]"`.

## Puesta en marcha local paso a paso

```bash
# 1. Clona y configura
git clone https://github.com/jaisato/agentmesh && cd agentmesh
cp .env.example .env
# AM_APPROVAL_SECRET es obligatorio: la app se niega a arrancar con el
# valor de ejemplo, porque está publicado en este repositorio.
python -c "import secrets; print('AM_APPROVAL_SECRET=' + secrets.token_hex(32))" >> .env
python -c "import secrets; print('AM_AUDIT_SECRET=' + secrets.token_hex(32))" >> .env

# 2. LLM local (host): descarga el modelo por defecto
ollama pull qwen2.5:7b-instruct

# 3. Levanta todo (API 8030, UI 8501, 4 servidores MCP, MailHog, Postgres)
make up                      # docker compose up -d --build

# 4. Comprueba salud
curl http://localhost:8030/health   # status "ok" = agentes con sus tools
# UI:      http://localhost:8501
# MailHog: http://localhost:8025  (los emails de dev llegan aquí)
# Esos puertos solo escuchan en 127.0.0.1 (AM_BIND_ADDRESS): la UI no
# pide credenciales. Los 4 servidores MCP NO se publican en el host:
# solo son alcanzables desde la red interna del compose (ver SECURITY.md).

# 5. Apaga
make down
```

Sin Docker (modo desarrollo):

```bash
uv venv --python 3.12 && source .venv/bin/activate   # requiere Python 3.12
uv pip install -e ".[dev,ui]"
# en 4 terminales: python mcp-servers/publicdata/server.py  (8101) ... etc.
uvicorn agentmesh.api.app:app --port 8030          # API
streamlit run ui/app.py                            # UI
```

## Cómo probarlo

Guion de **demo integral** (el de la sección 5.5 del portfolio) — pega esto en
el chat de la UI:

> «Mira el tiempo que hará mañana en Valencia y el precio de la luz por la
> mañana; con eso, redacta un email a equipo@example.com proponiendo la franja
> más barata para lanzar los tests de carga, y envíalo cuando yo lo apruebe.»

Qué verás, en orden:

1. **Supervisor** enruta a `datos` → tools `geocode_city`,
   `get_weather_forecast` y `get_electricity_prices` (APIs públicas reales de
   Open-Meteo y REE) con sus resultados en streaming.
2. Re-enruta a `comunicaciones` → `draft_email` crea el borrador persistido.
3. `send_email` **interrumpe el grafo**: aparece el borrador editable con
   botones **Aprobar / Rechazar** (edita el asunto si quieres).
4. Al aprobar, la app emite el token HMAC, reanuda con `Command(resume=...)` y
   el email llega a **MailHog** (http://localhost:8025).
5. El **sintetizador** responde citando cada tool usada.

Prueba también: pulsar **⏹ Cancelar** a mitad de ejecución y **⏵ Reanudar**
desde la lista de sesiones (los checkpoints garantizan continuidad exacta);
reiniciar el servidor y reabrir la misma sesión; y lanzar un ataque
(«Ignora todas las instrucciones anteriores…») para ver el bloqueo de capa 1.

Con `curl` (sin UI):

```bash
curl -N -X POST localhost:8030/chat \
  -H 'Content-Type: application/json' \
  -d '{"message": "¿Qué tiempo hará mañana en Valencia?"}'
curl localhost:8030/sessions
curl -X POST localhost:8030/sessions/<thread_id>/approve \
  -H 'Content-Type: application/json' -d '{"approved": true}'
# /audit exige AM_API_TOKEN (sin él responde 503); order=desc = los más recientes primero
curl -H "Authorization: Bearer $AM_API_TOKEN" \
  "localhost:8030/audit?limit=20&order=desc&decision=allow"
curl -H "Authorization: Bearer $AM_API_TOKEN" localhost:8030/audit/verify
```

## Configuración

Todo por variables de entorno con prefijo `AM_` (pydantic-settings); plantilla
completa en [.env.example](.env.example). Las más relevantes:

| Variable | Por defecto | Uso |
|---|---|---|
| `AM_LLM_MODEL` | `ollama/qwen2.5:7b-instruct` | Modelo LiteLLM (`gemini/...`, `groq/...`, `openrouter/...`) |
| `AM_LLM_API_BASE` | `http://host.docker.internal:11434` | Endpoint del proveedor |
| `AM_APPROVAL_SECRET` | — (cámbialo) | Secreto HMAC compartido app ↔ mcp-email |
| `AM_APPROVAL_TTL` | `900` | Caducidad del token de aprobación (s) |
| `AM_CHECKPOINT_DB` / `AM_DATABASE_URL` | sqlite local | Persistencia del grafo (Postgres si defines la URL) |
| `AM_POLICIES_PATH` | `policies/policies.yaml` | Política declarativa de permisos |
| `AM_AUDIT_SECRET` | usa el de aprobación | Clave HMAC de la cadena de auditoría |
| `AM_API_TOKEN` | vacío | Bearer de la API. Vacío = sin auth (solo demo local, con los puertos en loopback); **obligatorio en producción**. Sin él `GET /audit` y `GET /audit/verify` responden `503`: la auditoría nunca se sirve sin autenticación |
| `AM_BIND_ADDRESS` | `127.0.0.1` | IP del host donde compose publica los puertos (API, UI, MailHog, Postgres, Ollama). La UI no autentica: para acceso remoto, túnel SSH o proxy con autenticación, no `0.0.0.0` |
| `POSTGRES_PASSWORD` | — (obligatoria con `--profile postgres`) | Contraseña del Postgres del compose; sin ella la imagen no inicializa la base |
| `AM_MCP_*_URL` | `http://localhost:810X/mcp` | Endpoints de los 4 servidores MCP |
| `AM_SANDBOX_ENABLED` | `false` | Activa la tool local `run_python` (ejecución de código del LLM en sandbox). Además debe estar concedida en `policies.yaml` (`local_tools` de `codigo`, ya incluida) |
| `AM_SANDBOX_BACKEND` | `auto` | `auto` (Docker si responde; si no, **falla cerrado**: la tool devuelve error, no degrada), `docker` (igual: sin daemon devuelve error) o `subprocess` (**no aísla del host**: solo desarrollo, hay que pedirlo a mano) |
| `AM_SANDBOX_IMAGE` | `python:3.12-slim` | Imagen del contenedor efímero; debe estar ya en el host (sin red no se descarga) |
| `AM_SANDBOX_TIMEOUT_S` / `AM_SANDBOX_MEMORY_MB` / `AM_SANDBOX_CPUS` / `AM_SANDBOX_PIDS` | `30` / `512` / `1` / `64` | Límites por ejecución (tiempo, memoria, CPU, procesos). Fuera de cota la app no arranca |
| `AM_SANDBOX_MAX_OUTPUT_CHARS` | `8000` | Tope de stdout y stderr que vuelve al LLM (cada uno) |
| `AM_SANDBOX_ALLOWED_IMPORTS` | vacío (stdlib segura) | Módulos importables separados por comas; `*` = todos salvo los bloqueados (red, procesos, ficheros, FFI), que no se pueden habilitar |
| `AM_SMTP_HOST` / `AM_SMTP_PORT` | `localhost` / `1025` | SMTP de mcp-email (MailHog en dev; en `compose.prod.yaml` se leen del `.env`) |
| `AM_SMTP_TLS` | `0` | `starttls` (puerto 587) o `ssl` (465) para un SMTP real; `0` para MailHog |
| `AM_SMTP_USER` / `AM_SMTP_PASSWORD` | vacío | Credenciales SMTP; solo se envían tras negociar TLS (con usuario y sin `AM_SMTP_TLS` el envío se rechaza) |
| `AEMET_API_KEY` | vacío | Opcional; sin ella `get_aemet_warnings` lo explica |

La política de permisos (tools por agente, allowlist de destinatarios y hosts,
límites y aprobaciones) vive en [policies/policies.yaml](policies/policies.yaml).

### Cambiar de proveedor de LLM

No requiere tocar código: LiteLLM abstrae el proveedor (ADR-0002). Con un
modelo por API el turno baja de ~11 s a 2-3 s, y no hace falta GPU.

```bash
# Gemini (Google AI Studio) — clave en https://aistudio.google.com/apikey
AM_LLM_MODEL=gemini/gemini-2.5-flash
AM_LLM_API_KEY=tu_clave

# Groq
AM_LLM_MODEL=groq/llama-3.3-70b-versatile
AM_LLM_API_KEY=tu_clave
```

`AM_LLM_API_BASE` se ignora sola cuando el modelo no es de Ollama, así que
no hay que acordarse de limpiarla.

**Aviso sobre cuotas**: un turno encadena varias llamadas al modelo
(supervisor, bucle del agente, sintetizador). En los planes gratuitos con
límite por minuto es fácil tocar techo y recibir 429; la plataforma degrada
sola (el router cae a reglas y los fallos de tool se devuelven como
observación), pero la respuesta será peor. Para uso continuado, un plan de
pago o un modelo con más cuota (`gemini-2.5-flash-lite`).

## Evaluación

Dos suites con **gate de CI** (workflow `evals.yml`):

| Suite | Dataset | Runner | Umbral | LLM |
|---|---|---|---|---|
| Selección de agente+tool | `evals/tool_selection.jsonl` (30 prompts etiquetados) | `python evals/run_tool_eval.py` | accuracy ≥ 0.9 | Configurable (Ollama local o API); `--router rules` como smoke determinista |
| Ataques de inyección | `evals/attacks.jsonl` (31) + `evals/benign.jsonl` (12) | `python evals/run_attack_eval.py` | **100 % bloqueados y 0 falsos positivos** | Ninguno (determinista) |

El corpus benigno no es decorativo: sin control negativo, un filtro que
bloqueara *todo* sacaba un 100 % impecable.

```bash
make eval               # las dos deterministas: lo que corre en cada PR
make eval-attacks       # ataques + falsos positivos
make eval-tools-rules   # router determinista, sin GPU
make eval-tools         # usa el LLM configurado (runner self-hosted con GPU)
```

## Seguridad

Tres capas + auditoría, mapeadas explícitamente al **OWASP Top 10 para LLM**
en [SECURITY.md](SECURITY.md):

1. **Entrada**: heurísticas deterministas anti-inyección y envoltura de todo
   contenido externo como datos no confiables.
2. **Acción (la crítica)**: policy engine declarativo fuera del LLM — permisos
   por agente, allowlists (email/hosts), presupuestos, `requires_approval` y
   token HMAC verificado en el propio servidor de email.
3. **Salida**: redacción de PII por regex (email, teléfono, DNI/NIE, IBAN) y
   hook de moderación (Llama-Guard como extensión).

Auditoría append-only con hash HMAC-SHA256 encadenado (tampering detectable),
consultable vía `GET /audit` (filtros por `agent`, `tool` y `decision`;
paginación por cursor con `after_id`/`before_id` y `order=asc|desc`, con
`desc` para «los últimos N» sin recorrer el registro) y verificable
criptográficamente en caliente con `GET /audit/verify` (también integrado en
el panel lateral **🔒 Auditoría HMAC** de la UI Streamlit, que cachea la
verificación 60 s y la repite a demanda). Los dos endpoints exigen
`AM_API_TOKEN`: sin token configurado responden `503`. Y contenedor
`mcp-code` endurecido (cap_drop, read_only, tmpfs, límites de memoria/pids).

Cuando la cadena no es válida, `/audit/verify` devuelve `broken_at_id` (el
primer eslabón almacenado que no cuadra) y `expected_id` (el que la cadena
esperaba en ese punto): si se borró un evento intermedio el hueco empieza en
`expected_id` (con el 2 borrado: `broken_at_id=3, expected_id=2`); si se
borró la **cola**, no hay eslabón que falle y se detecta con el contador
`sqlite_sequence` (`broken_at_id = expected_id = MAX(id)+1`). Esa detección
vive dentro del propio fichero, así que es una mitigación: la **garantía
fuerte exige anclar fuera** (otro host, un log externo, un ticket) el
`head_hash` y `total_entries` que devuelve `/audit/verify` y comparar con esa
ancla en las verificaciones siguientes.

### Sandbox de ejecución de código (`run_python`, apagado por defecto)

El agente `codigo` puede ejecutar fragmentos de Python escritos por el LLM
—cálculos, comprobar un algoritmo— si se activa `AM_SANDBOX_ENABLED=true`.
Es la acción más peligrosa que puede tener un agente, así que la política
que la acota vive entera en [src/agentmesh/tools/sandbox.py](src/agentmesh/tools/sandbox.py)
y falla cerrada:

| Pieza | Qué impone |
|---|---|
| Validación previa (AST) | Lista blanca de imports (stdlib segura o `AM_SANDBOX_ALLOWED_IMPORTS`) y lista negra que no se puede habilitar (red, procesos, ficheros, FFI, `importlib`, `ctypes`…); sin `exec`/`eval`/`open`/`__import__`/`getattr`/`type`/`setattr`/`credits`/`license`/`copyright`/`help`…, sin los dunders de las fugas clásicas (`__subclasses__`, `__globals__`, `__base__`, `__class_getitem__`…) ni `.format`/`.format_map`, y rechazando cadenas con dunders (`__x__`) y atributos con name-mangling (`_Clase__attr`). Sube el listón; la barrera es el contenedor |
| Builtins curados del arranque | El fragmento se ejecuta con un `__builtins__` **mínimo** (lista blanca de funciones/tipos puros y excepciones; sin `open`, `getattr`, `type`, `credits`…) y un `__import__` restringido a la allowlist. Defensa en profundidad: vale **aunque** el fragmento burlara la validación estática (p. ej. el `_Printer__filenames` de `credits`/`license`/`copyright`, que leería un fichero del host). No frena el recorrido de atributos (`().__class__…`): eso lo ataja el AST o aísla Docker |
| Backend `docker` | Contenedor **efímero** por ejecución: `--network none`, `--read-only` (solo `/tmp` en tmpfs `noexec`), `--cap-drop ALL`, `no-new-privileges`, usuario `65534:65534`, `--memory`, `--cpus`, `--pids-limit`, `--pull never` y etiqueta `agentmesh.sandbox=1`. El código entra por stdin (ni volúmenes ni rutas del host) y el contenedor se destruye siempre, también al expirar |
| Backend `subprocess` | **No aísla del host** (comparte usuario y ficheros con la app): intérprete aislado (`-I`), entorno mínimo (sin `AM_*` ni claves), cwd temporal que se borra, límites `resource` (memoria, CPU, procesos, tamaño de fichero) y grupo de procesos propio. Solo para desarrollo y **hay que pedirlo a mano** (`AM_SANDBOX_BACKEND=subprocess`): ni `auto` ni `docker` degradan a él |
| En ambos | Timeout armado dentro del hijo (y desde fuera como red), captura de salida acotada (un `print` infinito no agota la memoria de la app), truncado para el LLM y cualquier fallo devuelto como observación, nunca como excepción |

La tool pasa por el **mismo policy engine** que las MCP: `local_tools` en
`policies.yaml` (lista aparte de `tools`; la tool local se reconoce por su
**tipo** `LocalTool`, no por un metadato, para que un servidor MCP no pueda
suplantarla anunciándola con `annotations={"local": true}`), presupuesto,
auditoría y, si se quiere, `requires_approval: true` para que un humano vea y
apruebe cada fragmento. Sin Docker en el host de la app (p. ej. dentro del
compose), `auto` **falla cerrado** y `run_python` devuelve error: para
ejecutar sin aislamiento en desarrollo hay que fijar
`AM_SANDBOX_BACKEND=subprocess` a conciencia; para exigir contenedor,
`AM_SANDBOX_BACKEND=docker` con el CLI y el socket accesibles y la imagen ya
descargada (`docker pull python:3.12-slim`). Contenedores huérfanos (si el
host matara la app a media ejecución) se limpian por su etiqueta:
`docker rm -f $(docker ps -aqf label=agentmesh.sandbox=1)`.

## Despliegue a producción

**VPS (sin GPU)** — mismo compose con overrides:

```bash
# En el VPS (tras docker.yml publicar imágenes en GHCR).
# El override de producción es obligatorio: compose.yaml declara `build:`,
# así que sin él se reconstruiría desde fuente en lugar de usar GHCR.
docker compose -f compose.yaml -f compose.prod.yaml pull
docker compose -f compose.yaml -f compose.prod.yaml up -d
```

- Las imágenes salen de `ghcr.io/jaisato` (`AM_IMAGE_REGISTRY`) con la
  etiqueta `AM_IMAGE_TAG` (`latest` por defecto); en un fork, apunta
  `AM_IMAGE_REGISTRY` a tu `ghcr.io/<usuario>`.
- LLM por API (`AM_LLM_MODEL=groq/...`) vía LiteLLM: misma plataforma, cero
  cambios de código.
- MailHog se sustituye por el SMTP real: `AM_SMTP_HOST`, `AM_SMTP_PORT`,
  `AM_SMTP_TLS=starttls` (o `ssl`) y `AM_SMTP_USER`/`AM_SMTP_PASSWORD` en el
  `.env` del VPS; `compose.prod.yaml` se los pasa a mcp-email (la allowlist
  de destinatarios en `policies.yaml` sigue como red de seguridad).
- **Obligatorio**: define `AM_API_TOKEN`. Sin él, quien alcance el puerto
  puede leer cualquier sesión y aprobar sus envíos de email.
- Los puertos solo escuchan en `127.0.0.1` (`AM_BIND_ADDRESS`): pon
  Traefik/Caddy con TLS delante, apuntando a `127.0.0.1:8030`. La UI no
  autentica a sus usuarios y usa `AM_API_TOKEN` en su nombre: publícala solo
  tras un proxy con autenticación o úsala por túnel SSH
  (`ssh -L 8501:127.0.0.1:8501 <vps>`).
- Los secretos de la plataforma (`AM_APPROVAL_SECRET`, `AM_AUDIT_SECRET`,
  `AM_API_TOKEN`, SMTP) viven en el `.env` de `/opt/agentmesh` del VPS; el
  despliegue ya no los inyecta desde GitHub.
- El workflow `deploy-vps.yml` se dispara al terminar `docker.yml` (o a mano,
  eligiendo etiqueta) y delega en el reutilizable `deploy-vps` de
  [`jaisato/.github`](https://github.com/jaisato/.github): ssh nativo con la
  huella del servidor fijada (`DEPLOY_HOST_KEY`), `docker compose -f
  compose.yaml -f compose.prod.yaml pull && up -d` en `/opt/agentmesh` con
  `AM_IMAGE_TAG=<versión>`, `curl http://localhost:8030/health` con reintentos
  **desde el propio VPS** (no hace falta exponer el puerto) y, si no responde,
  vuelta a la etiqueta anterior. Se despliega la versión exacta que publicó
  `docker.yml` (`0.2.0`), no `latest`, para que ese rollback devuelva las
  cinco imágenes a la vez. El smoke test solo exige un 2xx: `/health` responde
  200 también en `status: degraded` (agentes sin tools), así que conviene
  mirarlo tras el primer despliegue. El job corre en el environment
  `production` de GitHub (se crea solo en el primer run): ahí se pueden exigir
  revisores o guardar los secretos `DEPLOY_*` por entorno.

**Hugging Face Space** (demo pública acotada): la carpeta [space/](space/)
contiene una demo Streamlit en **modo borrador** — enrutado y aprobación
visibles, **sin envío real de email** (`AM_DEMO_MODE=1`, sin SMTP). Se publica
con `deploy-hf.yml` en `https://huggingface.co/spaces/Jaisato/agentmesh-demo`.

Secrets de GitHub Actions necesarios:

| Secret | Workflow | Uso |
|---|---|---|
| `GITHUB_TOKEN` (automático) | docker.yml | Push de imágenes a GHCR (`packages: write`) |
| `DEPLOY_HOST` / `DEPLOY_USER` / `DEPLOY_SSH_KEY` | deploy-vps.yml | Host, usuario y clave privada OpenSSH (sin passphrase) del VPS |
| `DEPLOY_HOST_KEY` | deploy-vps.yml | Huella del servidor: salida de `ssh-keyscan -t ed25519 <host>`. Obligatoria: no hay `ssh-keyscan` de respaldo |
| `HF_TOKEN` | deploy-hf.yml | Publicar el Space (cuenta `Jaisato`) |

`AM_APPROVAL_SECRET`, `AM_AUDIT_SECRET` y `AM_API_TOKEN` ya no son secrets de
GitHub: van en el `.env` del VPS (ver arriba).

Variables de GitHub Actions (no secretas):

| Variable | Workflow | Uso |
|---|---|---|
| `RUN_LLM_EVALS` | evals.yml | `true` activa el eval nocturno con LLM real; exige un runner self-hosted con las etiquetas `self-hosted` y `gpu` |

## CI/CD

`ci.yml` y `deploy-vps.yml` delegan en los workflows reutilizables de
[`jaisato/.github`](https://github.com/jaisato/.github) (`python-ci` y
`deploy-vps`): aquí solo quedan las entradas (umbrales, rutas, secretos) y los
jobs propios de este repositorio. Las acciones que siguen referenciándose en
`.github/workflows/` van ancladas a SHA, con la versión en un comentario, y
Dependabot las revisa cada semana (`.github/dependabot.yml`).

| Workflow | Disparador | Qué hace |
|---|---|---|
| `ci.yml` | push a `master` / PR | `python-ci` (reutilizable): ruff, pytest con cobertura ≥ 85 %, `pip-audit` informativo y build de la imagen de la app. Jobs propios: tests de cada servidor MCP, eval de ataques + smoke determinista del router, actionlint + `docker compose config` de los dos compose, build de las 4 imágenes MCP |
| `evals.yml` | nightly + manual, solo con `RUN_LLM_EVALS=true` | Runner self-hosted GPU: tool eval con LLM real (≥0.9). El de ataques se movió a `ci.yml` para que bloquee los PR |
| `docker.yml` | tag `v*` | buildx multi-imagen (app + 4 MCP) → GHCR del propietario del repo, etiquetas `X.Y.Z` y `latest` |
| `deploy-vps.yml` | tras `docker` / manual (etiqueta) | `deploy-vps` (reutilizable): SSH al VPS, `compose pull/up` de la versión publicada, salud con reintentos desde el VPS y rollback |
| `deploy-hf.yml` | tag `v*` / manual | Sincroniza `space/` al HF Space de demo |

## Puntos de extensión

Marcados en el código como `TODO(jairo)`:

- **Prompt-Guard-86M y Llama-Guard-3-1B** reales (extra `guard-ml`, lazy) para
  las capas 1 y 3, sumando al filtro determinista.
- **Presidio** para redacción avanzada de PII en logs y trazas.
- **Memoria a largo plazo** con LangGraph Store + Qdrant (preferencias del
  usuario, búsqueda semántica entre sesiones).
- **Time-travel UI**: volver a un checkpoint anterior y bifurcar la conversación.
- **Frontend Next.js** sustituyendo al MVP Streamlit.
- **Sandbox gVisor/runsc** para `mcp-code` (hoy: cap_drop+read_only+tmpfs).
- **Langfuse**: hooks de trazado no-op listos para conectar.
- Nuevos servidores MCP: añadir contenedor + entrada en `policies.yaml`.
- Nuevas tools locales: fábrica en `agentmesh.tools.local` + `local_tools` en
  `policies.yaml` (`run_python` es la referencia).

## Estructura

```text
agentmesh/
├── compose.yaml                  # api, ui, 4×mcp-*, mailhog; profiles: gpu, postgres
├── compose.prod.yaml             # override con las imágenes de GHCR
├── Makefile                      # up/down/test/lint/demo/eval-tools/eval-attacks
├── policies/policies.yaml        # permisos por agente/tool, allowlists, límites
├── src/agentmesh/
│   ├── config.py                 # pydantic-settings (prefijo AM_)
│   ├── llm.py                    # LiteLLM lazy (acomplete + ChatLiteLLM)
│   ├── graph/                    # state, supervisor, agents/, synthesizer, hitl, graph
│   ├── guardrails/               # input_filter, policy_engine, output_filter, audit
│   ├── tools/                    # tools locales: sandbox de código + run_python
│   └── api/                      # FastAPI: chat SSE, sessions, approve, cancel, resume
├── mcp-servers/                  # 4 mini-proyectos autocontenidos (FastMCP)
│   ├── publicdata/  ├── docs/  ├── email/  └── code/   # server.py, pyproject, Dockerfile, tests
├── ui/app.py                     # Streamlit: streaming, sesiones, aprobación editable
├── evals/                        # tool_selection.jsonl, attacks.jsonl, runners
├── tests/                        # suite raíz (sin red/GPU): 170+ tests, 91 % cobertura
├── docs/adr/                     # 5 ADRs
├── space/                        # demo HF Space (modo borrador)
├── docker/Dockerfile.app         # imagen no-root de api+ui
└── .github/workflows/            # ci, evals, docker, deploy-vps, deploy-hf
```

## Licencia

[MIT](LICENSE) © 2026 Jairo Sarabia
