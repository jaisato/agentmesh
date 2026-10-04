# ADR-0005 — Ejecución de código del LLM en un sandbox, como tool local apagada por defecto

- **Estado**: aceptado
- **Fecha**: 2026-10-04
- **Contexto previo**: [ADR-0002](0002-mcp-streamable-http-vs-stdio.md),
  [ADR-0003](0003-policy-engine-fuera-del-llm.md)

## Contexto

Dos proyectos anteriores del portfolio (el analista de datos multiagente y
el agente con sandbox y observabilidad) ya ejecutaban código generado por el
modelo en contenedores Docker efímeros. AgentMesh no tenía esa capacidad: el
agente `codigo` solo clona repositorios y lanza análisis estático. Un
cálculo, una transformación de datos o comprobar un algoritmo exigía que el
modelo lo «calculara» en prosa.

Ejecutar código escrito por el LLM es la acción con más superficie de ataque
que puede tener un agente: el modelo redacta el fragmento a partir de la
petición del usuario y de contenido externo (documentos, repos), así que una
inyección que llegue hasta él se convierte en ejecución. Tres preguntas:

1. ¿Dónde vive la tool? Las tools de AgentMesh son servidores MCP en
   contenedores (ADR-0002); un servidor que a su vez lanza contenedores
   necesita el socket de Docker (acceso root al host de facto) o
   Docker-in-Docker, y el backend de respaldo sin Docker correría dentro del
   propio servidor.
2. ¿Qué aísla? ¿Basta con una validación estática del código, o hace falta
   el contenedor? ¿Y cuando no hay Docker?
3. ¿Quién la enciende? ¿Cómo encaja con la allowlist por `(servidor, tool)`
   del policy engine, pensada para que un servidor comprometido no gane
   permisos por el nombre de una tool?

## Decisión

**Una tool local (`run_python`) en el proceso de la app, bajo el mismo policy
engine que las MCP, con una política de sandbox que falla cerrada y dos
llaves para encenderla.**

- **Tool local, no servidor MCP.** `src/agentmesh/tools/` es el único sitio
  del repo donde una tool vive en el proceso de la app. Se concede en
  `policies.yaml` con una lista **aparte** (`local_tools`) que el engine casa
  por IDENTIDAD DE TIPO: una tool local solo entra si es una instancia de
  `agentmesh.tools.base.LocalTool` (que solo construye la app), y una MCP solo
  si está en `tools` y viene de `server`. No basta con `metadata["local"]`:
  ese metadato viaja por el cable MCP (`langchain-mcp-adapters` vuelca las
  `annotations` de la tool en `.metadata`), así que un servidor que anuncie
  `run_python` con `annotations={"local": true}` NO cuela —queda denegado y
  auditado, igual que una tool local que llegase con `mcp_server`—. Lo demás
  (presupuesto, auditoría, timeout, `requires_approval`) es el wrapper de
  siempre: no hay un segundo camino de ejecución.
- **Apagada por defecto y con dos llaves.** `AM_SANDBOX_ENABLED` (interruptor
  operativo) y la concesión en la política (intención declarada). Conceder
  no es encender: la política de ejemplo ya concede `run_python` a `codigo`
  para que activarla sea una variable, y nada cambia mientras esa variable
  esté a `false`.
- **La política del sandbox es código, no configuración.** `SandboxPolicy`
  lee `AM_SANDBOX_*` (imagen, tiempo, memoria, CPU, procesos, imports) y
  `validate()` rechaza cualquier valor fuera de cota: la app no arranca con
  un sandbox distinto del que se cree tener. Sin red y sistema de ficheros
  de solo lectura **no son variables**: son invariantes y relajarlos a mano
  es un error explícito.
- **Validación estática antes de ejecutar, contenedor como barrera.**
  `validate_code` recorre el AST: lista blanca de imports (stdlib segura o
  `AM_SANDBOX_ALLOWED_IMPORTS`), lista negra que no se puede habilitar (red,
  procesos, ficheros, FFI, `importlib`…), sin `exec`/`eval`/`open`/
  `__import__`/`getattr`/`type`/`setattr`/`credits`/`license`/`copyright`/
  `help`/`exit`/`quit` ni los dunders de las fugas clásicas (`__subclasses__`,
  `__base__`, `__class_getitem__`…) ni `.format`/`.format_map`, rechazando
  además las cadenas con dunders y los atributos con name-mangling
  (`_Clase__attr`, la vía de `credits._Printer__filenames`). Sube el listón y
  da errores legibles al modelo; **no** es la barrera.
- **El fragmento se ejecuta con un `__builtins__` mínimo curado.** El arranque
  no hace `exec(codigo, {})` —eso inyecta TODOS los builtins y deja al alcance
  `open`, `getattr`, `type` y los `_Printer` de `site` (`credits`/`license`/
  `copyright`), cuyo `_Printer__filenames` lee un fichero del host—: usa una
  lista blanca explícita de funciones/tipos puros y excepciones, con un
  `__import__` restringido a la política. Defensa en profundidad —vale aunque
  un fragmento burlara la validación estática—, no un sustituto del contenedor:
  no frena el recorrido de atributos (`().__class__…`), que atajan el AST o el
  aislamiento de Docker.
- **Backend Docker por CLI, no por SDK.** `docker run --rm -i` con
  `--network none`, `--read-only` (`/tmp` en tmpfs `noexec`), `--cap-drop
  ALL`, `no-new-privileges`, usuario `65534:65534`, `--memory`, `--cpus`,
  `--pids-limit` y `--pull never`. El código entra por **stdin**: ni
  volúmenes ni rutas del host, que es lo que obligaba a los proyectos de
  origen a traducir rutas cuando la app corría en un contenedor. El CLI
  respeta el contexto de Docker del host (dos motores instalados, socket
  remoto…) sin añadir una dependencia Python ni código de cliente propio.
- **Respaldo `subprocess`, explícito y fail-closed.** `auto` **ya no degrada**:
  sin Docker usable devuelve `unavailable` y `run_python` responde con error,
  igual que `AM_SANDBOX_BACKEND=docker`. El intérprete hijo aislado (`-I`,
  entorno mínimo sin `AM_*` ni claves, cwd temporal, límites `resource` y
  grupo de procesos propio) comparte usuario y ficheros con la app, así que
  **no aísla del host**: solo se usa pidiéndolo a mano
  (`AM_SANDBOX_BACKEND=subprocess`), avisando, y es para desarrollo. Antes
  `auto` caía a este backend en silencio relativo; ejecutar código del LLM sin
  aislamiento no debe ser el camino por defecto.
- **El timeout se arma dentro del hijo.** `alarm` + handler en el arranque
  (en el contenedor el intérprete es PID 1 y sin handler el kernel no le
  entrega la señal), `RLIMIT_CPU` un segundo por detrás para los bucles en
  C, y el kill del cliente más la destrucción del contenedor como red. Así
  el resultado llega al expirar, con lo ya impreso, y no tras el margen de
  arranque. (`RLIMIT_NPROC` es por-UID: en `subprocess` el tope de procesos se
  comparte con la app; el límite real lo pone el `--pids-limit` del contenedor.)

## Consecuencias

- `policies.yaml` gana un campo (`local_tools`) y `tests/test_catalogo_consistente.py`
  lo cruza con el registro de tools locales como ya hacía con los servidores
  MCP: una concesión a una tool inexistente, o una tool a la vez local y MCP,
  no pasa el CI.
- El modelo de amenazas cambia al encender la tool (`SECURITY.md`, capa 2c y
  límites conocidos): el backend `subprocess` depende de la validación estática
  y de los builtins curados, y una validación por AST se puede eludir con
  ingenio. En producción, Docker o tool apagada. Dentro del compose la app no
  tiene CLI ni socket de Docker, así que allí `auto` **falla cerrado**
  (`run_python` devuelve error) salvo que se fije `AM_SANDBOX_BACKEND=subprocess`
  a conciencia, aceptando ejecutar sin aislamiento.
- La suite prueba el backend `subprocess` de verdad y el `docker` con el
  lanzador simulado (la línea de `docker run` exacta); la integración real
  con Docker se omite si no hay daemon o imagen en el host.
- Añadir otra tool local es una fábrica en `LOCAL_TOOL_FACTORIES` y su
  entrada en `local_tools`. Debe seguir siendo la excepción: todo lo que
  pueda ser un servidor MCP, lo es (ADR-0002).
