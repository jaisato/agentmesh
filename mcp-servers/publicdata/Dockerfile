# Servidor MCP publicdata — imagen mínima no-root
FROM python:3.12-slim

RUN useradd --create-home --uid 1000 appuser
WORKDIR /app

COPY pyproject.toml server.py ./
RUN pip install --no-cache-dir .

USER appuser
EXPOSE 8101
ENV MCP_HOST=0.0.0.0 MCP_PORT=8101

CMD ["python", "server.py"]
