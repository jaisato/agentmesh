"""Policy engine declarativo: la capa de guardarraíles crítica (ADR-0003).

Carga ``policies/policies.yaml`` y lo APLICA fuera del LLM como wrapper
de cada tool LangChain:

- filtra las tools no permitidas para cada agente (fail-closed),
- valida argumentos antes de ejecutar (allowlists de destinatarios y de
  hosts, tamaños máximos, presupuesto de llamadas),
- exige aprobación humana (``interrupt``) en tools ``requires_approval``,
- registra TODO en la auditoría append-only,
- deniega lanzando ``PolicyViolation``.

El LLM propone; esta política dispone.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field

from agentmesh.guardrails.audit import AuditLog
from agentmesh.guardrails.input_filter import wrap_external_content


class PolicyViolation(Exception):
    """Acción denegada por la política declarativa."""

    def __init__(self, tool: str, reason: str) -> None:
        self.tool = tool
        self.reason = reason
        super().__init__(f"[{tool}] {reason}")


class Limits(BaseModel):
    """Límites por defecto de la plataforma."""

    max_iterations: int = 6
    max_tool_calls: int = 12
    max_arg_chars: int = 20000


class AgentPolicy(BaseModel):
    """Tools que un agente puede invocar. Lo no listado se deniega."""

    description: str = ""
    tools: list[str] = Field(default_factory=list)


class ToolPolicy(BaseModel):
    """Reglas específicas de una tool."""

    requires_approval: bool = False
    recipients_allowlist: list[str] | None = None
    url_allowlist_hosts: list[str] | None = None
    max_size_mb: float | None = None
    max_arg_chars: int | None = None
    wrap_output_as_external: bool = False


class PolicyConfig(BaseModel):
    """Estructura completa de policies.yaml."""

    version: int = 1
    defaults: Limits = Field(default_factory=Limits)
    agents: dict[str, AgentPolicy] = Field(default_factory=dict)
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)


class ToolCallBudget:
    """Presupuesto de llamadas a tools de una petición (mutable)."""

    def __init__(self, max_calls: int, used: int = 0) -> None:
        self.max_calls = max_calls
        self.used = used

    def consume(self, tool: str = "?") -> None:
        self.used += 1
        if self.used > self.max_calls:
            raise PolicyViolation(
                tool, f"presupuesto agotado: {self.used} > max_tool_calls={self.max_calls}"
            )


# Presupuesto activo del hilo de ejecución en curso (lo fija el nodo del
# agente antes de invocar el subgrafo ReAct; los wrappers lo consumen).
_current_budget: ContextVar[ToolCallBudget | None] = ContextVar("am_budget", default=None)


def set_current_budget(budget: ToolCallBudget | None):
    return _current_budget.set(budget)


def get_current_budget() -> ToolCallBudget | None:
    return _current_budget.get()


def reset_current_budget(token: Any) -> None:
    _current_budget.reset(token)


# Hook de aprobación: recibe (tool, args) y devuelve el payload de la
# reanudación humana: {"approved": bool, "approval_token": str, "edits": {...}}.
ApprovalHook = Callable[[str, dict[str, Any]], dict[str, Any]]


class PolicyEngine:
    """Aplica la política declarativa alrededor de las tools."""

    def __init__(self, config: PolicyConfig, audit: AuditLog | None = None) -> None:
        self.config = config
        self.audit = audit

    # ------------------------------------------------------------------
    # Carga
    # ------------------------------------------------------------------
    @classmethod
    def from_yaml(cls, path: str | Path, audit: AuditLog | None = None) -> PolicyEngine:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(PolicyConfig.model_validate(raw), audit=audit)

    # ------------------------------------------------------------------
    # Consultas
    # ------------------------------------------------------------------
    @property
    def limits(self) -> Limits:
        return self.config.defaults

    def allowed_tools(self, agent: str) -> set[str]:
        policy = self.config.agents.get(agent)
        return set(policy.tools) if policy else set()

    def is_allowed(self, agent: str, tool: str) -> bool:
        return tool in self.allowed_tools(agent)

    def tool_policy(self, tool: str) -> ToolPolicy:
        return self.config.tools.get(tool, ToolPolicy())

    def requires_approval(self, tool: str) -> bool:
        return self.tool_policy(tool).requires_approval

    # ------------------------------------------------------------------
    # Validación (deniega lanzando PolicyViolation)
    # ------------------------------------------------------------------
    def check_call(self, agent: str, tool: str, args: dict[str, Any]) -> None:
        """Valida una llamada ANTES de ejecutarla. Falla cerrado."""
        if not self.is_allowed(agent, tool):
            self._audit(agent, tool, "deny", {"motivo": "tool no permitida", "args": args})
            raise PolicyViolation(tool, f"el agente '{agent}' no tiene permiso para esta tool")

        policy = self.tool_policy(tool)
        max_chars = policy.max_arg_chars or self.config.defaults.max_arg_chars
        for key, value in args.items():
            if isinstance(value, str) and len(value) > max_chars:
                self._audit(agent, tool, "deny", {"motivo": f"arg '{key}' excede {max_chars}"})
                raise PolicyViolation(tool, f"argumento '{key}' excede {max_chars} caracteres")

        if policy.recipients_allowlist is not None:
            recipient = str(args.get("to", "")).strip().lower()
            if recipient and not any(
                fnmatch.fnmatch(recipient, pat.lower()) for pat in policy.recipients_allowlist
            ):
                self._audit(agent, tool, "deny", {"motivo": "destinatario fuera de allowlist",
                                                  "to": recipient})
                raise PolicyViolation(tool, f"destinatario '{recipient}' fuera de la allowlist")

        if policy.url_allowlist_hosts is not None:
            for _key, value in args.items():
                if isinstance(value, str) and value.startswith(("http://", "https://")):
                    host = (urlparse(value).hostname or "").lower()
                    allowed = [h.lower() for h in policy.url_allowlist_hosts]
                    if host not in allowed:
                        self._audit(agent, tool, "deny",
                                    {"motivo": "host fuera de allowlist", "host": host})
                        raise PolicyViolation(tool, f"host '{host}' fuera de la allowlist")

    # ------------------------------------------------------------------
    # Wrapper de tools LangChain
    # ------------------------------------------------------------------
    def wrap_tools(
        self,
        agent: str,
        tools: list[Any],
        *,
        approval_hook: ApprovalHook | None = None,
    ) -> list[Any]:
        """Filtra y envuelve tools de LangChain/MCP para un agente.

        Las tools no permitidas se descartan (el LLM ni las ve). Las
        permitidas quedan protegidas por presupuesto, validación de
        argumentos, aprobación humana y auditoría.
        """
        allowed = self.allowed_tools(agent)
        return [
            self._wrap_tool(agent, tool, approval_hook)
            for tool in tools
            if tool.name in allowed
        ]

    def _wrap_tool(self, agent: str, tool: Any, approval_hook: ApprovalHook | None) -> Any:
        from langchain_core.tools import StructuredTool  # lazy

        invoke = self._make_guarded(agent, tool, approval_hook)
        return StructuredTool(
            name=tool.name,
            description=tool.description,
            args_schema=tool.args_schema,
            coroutine=invoke,
        )

    def _make_guarded(
        self, agent: str, tool: Any, approval_hook: ApprovalHook | None
    ) -> Callable[..., Awaitable[Any]]:
        policy = self.tool_policy(tool.name)

        async def guarded(**kwargs: Any) -> Any:
            try:
                budget = get_current_budget()
                if budget is not None:
                    budget.consume(tool.name)
                self.check_call(agent, tool.name, kwargs)

                if policy.requires_approval:
                    if approval_hook is None:
                        raise PolicyViolation(
                            tool.name, "requiere aprobación humana y no hay canal HITL activo"
                        )
                    payload = approval_hook(tool.name, dict(kwargs))
                    if not payload or payload.get("approved") is not True:
                        self._audit(agent, tool.name, "deny",
                                    {"motivo": "rechazado por el usuario"})
                        return "Acción cancelada: el usuario no aprobó la ejecución."
                    edits = payload.get("edits") or {}
                    kwargs.update({k: v for k, v in edits.items() if v is not None})
                    # Revalidar tras las ediciones (p. ej. destinatario nuevo)
                    self.check_call(agent, tool.name, kwargs)
                    if payload.get("approval_token"):
                        kwargs["approval_token"] = payload["approval_token"]
            except PolicyViolation as exc:
                # El agente recibe la denegación como observación y puede
                # replantear; la acción NUNCA se ejecuta.
                return f"PolicyViolation: {exc}"

            result = await tool.ainvoke(kwargs)
            self._audit(agent, tool.name, "allow",
                        {"args": _preview(kwargs), "result": _preview(result)})
            if policy.wrap_output_as_external:
                result = wrap_external_content(str(result), source=f"tool:{tool.name}")
            return result

        return guarded

    def _audit(self, agent: str, tool: str, decision: str, detail: dict[str, Any]) -> None:
        if self.audit is not None:
            self.audit.record(actor="graph", agent=agent, tool=tool,
                              decision=decision, detail=detail)


def _preview(value: Any, limit: int = 400) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"
