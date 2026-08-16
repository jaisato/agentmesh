# ADR-0002 — Transporte MCP: streamable-http vs stdio

- Estado: aceptada
- Fecha: 2026-08-01

## Contexto

Las herramientas viven en 4 servidores MCP (FastMCP, SDK Python oficial).
MCP soporta varios transportes; los relevantes aquí:

- **stdio**: el cliente lanza el servidor como subproceso local.
- **streamable-http**: el servidor es un servicio HTTP independiente
  (sustituye a SSE puro como transporte remoto recomendado del protocolo).

## Decisión

Todos los servidores usan **streamable-http**, cada uno en su contenedor
(puertos 8101-8104), consumidos con `MultiServerMCPClient` de
`langchain-mcp-adapters`.

## Justificación

- **Microservicios reales**: ciclo de vida, imagen, usuario no-root, límites
  de recursos y red POR SERVIDOR. Con stdio, las tools heredarían el proceso
  y los permisos del gateway (imposible aislar mcp-code del resto).
- **Defensa en profundidad**: mcp-email es el único con acceso al SMTP;
  mcp-code corre endurecido (cap_drop, read_only, tmpfs). Con stdio todo
  correría con los privilegios de la app.
- **Interoperabilidad**: los mismos servidores sirven a Claude Desktop u
  otros clientes MCP apuntando a la URL; añadir capacidad = añadir servidor,
  sin tocar el código de los agentes.
- **Escalado y despliegue**: en el VPS cada servidor se replica/actualiza
  de forma independiente; stdio obligaría a redistribuir el monolito.

## Consecuencias

- Hay latencia de red y descubrimiento de tools en arranque (aceptable).
- Los tests NO levantan servidores: importan las funciones de negocio de
  cada `server.py` directamente (más rápidos y deterministas).
- stdio queda documentado como opción de desarrollo mono-proceso.
