# ============================================================
# AgentMesh — imagen de la app (API FastAPI + UI Streamlit)
# Multi-stage, usuario no-root. La misma imagen sirve para los
# servicios api y ui del compose (cambia el command).
# ============================================================
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install ".[ui]"

FROM python:3.12-slim

RUN useradd --create-home --uid 1000 appuser \
    && mkdir -p /data /data/docs && chown -R appuser:appuser /data

COPY --from=builder /install /usr/local
WORKDIR /app
COPY --chown=appuser:appuser policies ./policies
COPY --chown=appuser:appuser ui ./ui
COPY --chown=appuser:appuser evals ./evals

USER appuser
EXPOSE 8030 8501
ENV AM_POLICIES_PATH=/app/policies/policies.yaml \
    PYTHONUNBUFFERED=1

CMD ["uvicorn", "agentmesh.api.app:app", "--host", "0.0.0.0", "--port", "8030"]
