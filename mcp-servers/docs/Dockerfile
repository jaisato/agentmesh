# Servidor MCP docs — instala pandoc, imagen no-root
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends pandoc \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 appuser \
    && mkdir -p /data/docs && chown appuser:appuser /data/docs

WORKDIR /app
COPY pyproject.toml server.py ./
RUN pip install --no-cache-dir .

USER appuser
EXPOSE 8102
ENV MCP_HOST=0.0.0.0 MCP_PORT=8102 AM_DOCS_WORKDIR=/data/docs

CMD ["python", "server.py"]
