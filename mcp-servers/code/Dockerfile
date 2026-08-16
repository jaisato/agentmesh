# Servidor MCP code — git + analizadores, endurecido en compose
# (cap_drop ALL, read_only, tmpfs, mem_limit; ver compose.yaml)
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 appuser

WORKDIR /app
COPY pyproject.toml server.py ./
RUN pip install --no-cache-dir ".[analyzers]"

USER appuser
EXPOSE 8104
ENV MCP_HOST=0.0.0.0 MCP_PORT=8104 AM_CODE_WORKDIR=/tmp/agentmesh-repos

CMD ["python", "server.py"]
