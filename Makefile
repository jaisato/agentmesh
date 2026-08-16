# ============================================================
# AgentMesh — atajos de operación
# ============================================================
.PHONY: up down logs test test-mcp lint demo eval-tools eval-attacks install dev-api dev-ui

# Levanta el stack completo (API 8030, UI 8501, MCP 8101-8104, MailHog 8025)
up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

# Instala el paquete en editable con dependencias de desarrollo
install:
	pip install -e ".[dev]"

# Tests de la raíz + los de cada servidor MCP (sin red, sin GPU)
test:
	pytest
	$(MAKE) test-mcp

test-mcp:
	@for s in publicdata docs email code; do \
		echo "== tests mcp-$$s =="; \
		(cd mcp-servers/$$s && pytest) || exit 1; \
	done

lint:
	ruff check .

# Demo local sin Docker: recuerda tener los 4 servidores MCP y Ollama
demo:
	@echo "1) En 4 terminales: python mcp-servers/<srv>/server.py"
	@echo "2) API: uvicorn agentmesh.api.app:app --port 8030"
	@echo "3) UI:  streamlit run ui/app.py"
	@echo "Guion de demo integral: ver README > 'Cómo probarlo'"

dev-api:
	uvicorn agentmesh.api.app:app --port 8030 --reload

dev-ui:
	streamlit run ui/app.py

# Evaluación de selección de tools (LLM configurable; gate >= 0.9)
eval-tools:
	python evals/run_tool_eval.py --min-accuracy 0.9

# Evaluación de ataques (determinista; exige 100 % bloqueado)
eval-attacks:
	python evals/run_attack_eval.py
