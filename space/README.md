---
title: AgentMesh Demo
emoji: 🕸️
colorFrom: indigo
colorTo: purple
sdk: streamlit
sdk_version: "1.40.0"
app_file: app.py
pinned: false
license: mit
---

# AgentMesh — demo pública (modo borrador)

Demo acotada de [AgentMesh](https://github.com/jairosarabia/agentmesh) para
Hugging Face Spaces: muestra el **enrutado del supervisor**, la creación de
**borradores de email** y el flujo de **aprobación humana** — todo **sin envío
real** (sin SMTP, sin servidores MCP): es el "modo borrador" documentado en el
README del proyecto.

La plataforma completa (LangGraph + 4 servidores MCP + HITL con checkpoints +
guardarraíles) se levanta con `make up` desde el repositorio.
