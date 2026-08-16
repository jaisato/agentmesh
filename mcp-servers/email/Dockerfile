# Servidor MCP email — imagen mínima no-root
FROM python:3.12-slim

RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data && chown appuser:appuser /data

WORKDIR /app
COPY pyproject.toml server.py ./
RUN pip install --no-cache-dir .

USER appuser
EXPOSE 8103
ENV MCP_HOST=0.0.0.0 MCP_PORT=8103 AM_EMAIL_DB=/data/drafts.sqlite3

CMD ["python", "server.py"]
