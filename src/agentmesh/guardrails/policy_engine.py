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

import asyncio
import fnmatch
import hashlib
import json
import logging
from collections.abc import Awaitable, Callable, Iterator
from contextvars import ContextVar
from email.utils import getaddresses
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field

from agentmesh.approvals import apply_edits
from agentmesh.guardrails.audit import AuditLog
from agentmesh.guardrails.input_filter import wrap_external_content
from agentmesh.guardrails.output_filter import redact, truncate_without_splitting_pii

logger = logging.getLogger(__name__)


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
    max_tokens: int = 120000
    # Tope del texto que una tool puede devolver al bucle ReAct. Sin él, un
    # ``extract_text`` de 10 MB entra entero en el contexto del LLM.
    max_result_chars: int = 20000
    # Sin timeout, una tool colgada bloqueaba el turno indefinidamente.
    tool_timeout_s: float = 240.0
    # Cuota de llamadas de UN agente dentro del turno. Sin ella, un agente
    # que reconsulta lo mismo se comía las 12 llamadas globales y el turno
    # moría sin llegar al agente siguiente (p. ej. sin redactar el email).
    max_tool_calls_per_agent: int = 5
    #: Pasos máximos del bucle ReAct de un agente (red de seguridad, no
    #: mecanismo de control: quien acota el trabajo útil es
    #: `max_tool_calls_per_agent`). Ponerlo demasiado bajo es peor que no
    max_agent_steps: int = 12


class AgentPolicy(BaseModel):
    """Tools que un agente puede invocar. Lo no listado se deniega."""

    description: str = ""
    tools: list[str] = Field(default_factory=list)
    #: Servidor MCP del que deben venir esas tools. Sin esto, la allowlist
    #: casa solo por nombre y un servidor comprometido que anunciase una
    #: tool llamada `send_email` la recibiría concedida.
    server: str | None = None
    #: Tools LOCALES: viven en el proceso de la app (``agentmesh.tools``),
    #: no en un servidor MCP. Lista aparte de ``tools`` a propósito: una
    #: tool local solo se concede si viene marcada como local, y una tool
    #: MCP solo si está en ``tools`` y viene de ``server``. Así un servidor
    #: comprometido no gana ``run_python`` anunciando una tool con ese nombre.
    local_tools: list[str] = Field(default_factory=list)


class ToolPolicy(BaseModel):
    """Reglas específicas de una tool."""

    requires_approval: bool = False
    recipients_allowlist: list[str] | None = None
    url_allowlist_hosts: list[str] | None = None
    max_size_mb: float | None = None
    max_arg_chars: int | None = None
    wrap_output_as_external: bool = False
    #: Timeout específico de la tool (segundos). Sin él se usa el general.
    timeout_s: float | None = None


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
        """Reserva una llamada. No consume si ya no queda presupuesto.

        Antes incrementaba primero y comprobaba después, así que el contador
        seguía creciendo con cada intento denegado y se persistía inflado.
        """
        if self.used >= self.max_calls:
            raise PolicyViolation(
                tool,
                "has agotado tus llamadas a tools en este paso. NO intentes más "
                "llamadas: responde YA con la información que tengas.",
            )
        self.used += 1


# Presupuesto activo del hilo de ejecución en curso (lo fija el nodo del
# agente antes de invocar el subgrafo ReAct; los wrappers lo consumen).
_current_budget: ContextVar[ToolCallBudget | None] = ContextVar("am_budget", default=None)


def set_current_budget(budget: ToolCallBudget | None):
    return _current_budget.set(budget)


def get_current_budget() -> ToolCallBudget | None:
    return _current_budget.get()


def reset_current_budget(token: Any) -> None:
    _current_budget.reset(token)


# Decisiones de aprobación ya resueltas en esta ejecución del nodo, por
# clave de llamada. Un agente ReAct puede re-proponer send_email después de
# haberlo enviado; sin esto, cada repetición volvía a interrumpir para pedir
# aprobación al humano (livelock: aprobar sin fin). Se cachea el resultado.
_handled_approvals: ContextVar[dict[str, Any] | None] = ContextVar(
    "am_handled_approvals", default=None
)


def set_handled_approvals(store: dict[str, Any] | None):
    return _handled_approvals.set(store)


def reset_handled_approvals(token: Any) -> None:
    _handled_approvals.reset(token)


# Resultados de las llamadas ya hechas en esta ejecución del nodo, por
# (tool, argumentos). Repetir una llamada IDÉNTICA en el mismo turno no
# aporta nada —ni cuando falla ni cuando tiene éxito— y sí agota el
# presupuesto: un modelo pequeño que reconsulta el tiempo cuatro veces
# gastaba las 12 llamadas y el turno moría sin llegar al agente siguiente.
_call_cache: ContextVar[dict[str, Any] | None] = ContextVar(
    "am_call_cache", default=None
)


def set_call_cache(store: dict[str, Any] | None):
    return _call_cache.set(store)


def reset_call_cache(token: Any) -> None:
    _call_cache.reset(token)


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
        """Nombres que el agente puede invocar (MCP y locales)."""
        policy = self.config.agents.get(agent)
        return set(policy.tools) | set(policy.local_tools) if policy else set()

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
            self._audit(agent, tool, "deny",
                        {"motivo": "tool no permitida", "args": _preview(args)})
            raise PolicyViolation(tool, f"el agente '{agent}' no tiene permiso para esta tool")

        policy = self.tool_policy(tool)
        max_chars = policy.max_arg_chars or self.config.defaults.max_arg_chars
        # Recorrido recursivo: un argumento gigante o una URL escondidos en
        # una lista o un dict se colaban al mirar solo el primer nivel.
        for key, value in _walk_strings(args):
            if len(value) > max_chars:
                self._audit(agent, tool, "deny", {"motivo": f"arg '{key}' excede {max_chars}"})
                raise PolicyViolation(tool, f"argumento '{key}' excede {max_chars} caracteres")

        if policy.recipients_allowlist is not None:
            patterns = [pat.lower() for pat in policy.recipients_allowlist]
            for key, value in args.items():
                if key not in RECIPIENT_KEYS:
                    continue
                for address in _addresses(value):
                    if not any(fnmatch.fnmatch(address, pat) for pat in patterns):
                        # La dirección es PII como cualquier otra: a la
                        # auditoría llega redactada, igual que los argumentos.
                        self._audit(agent, tool, "deny",
                                    {"motivo": "destinatario fuera de allowlist",
                                     "campo": key, "destinatario": _preview(address)})
                        raise PolicyViolation(
                            tool, f"destinatario '{address}' fuera de la allowlist"
                        )

        if policy.url_allowlist_hosts is not None:
            allowed = [h.lower() for h in policy.url_allowlist_hosts]
            for _key, value in _walk_strings(args):
                parsed = urlparse(value.strip())
                if parsed.scheme.lower() not in ("http", "https"):
                    continue
                host = (parsed.hostname or "").lower()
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

        Cada lista casa con su origen: ``tools`` con lo que anuncia el
        servidor MCP del agente y ``local_tools`` con las tools cuyo TIPO es
        ``agentmesh.tools.base.LocalTool`` (``agentmesh.tools``). La identidad
        de la tool local se decide por su clase, no por ``metadata["local"]``:
        ese metadato viaja por el cable MCP (``langchain-mcp-adapters`` vuelca
        las ``annotations`` en ``.metadata``), así que un servidor que anuncie
        ``run_python`` con ``annotations={"local": true}`` NO cuela. Una tool
        con marca local que no sea del registro local, o que traiga
        ``mcp_server``, se deniega y audita. Una tool MCP que se llame como una
        local tampoco cuela, ni al revés.
        """
        from agentmesh.tools.base import is_local_tool  # lazy

        agent_policy = self.config.agents.get(agent) or AgentPolicy()
        allowed = set(agent_policy.tools)
        allowed_local = set(agent_policy.local_tools)
        expected_server = agent_policy.server
        # Tools hermanas del mismo agente: permiten completar el payload de
        # una aprobación con datos que el LLM no repitió (ver `_enriquecer`).
        elegibles: list[Any] = []
        for tool in tools:
            metadata = getattr(tool, "metadata", None) or {}
            origin = metadata.get("mcp_server")
            marca_local = bool(metadata.get("local"))
            if is_local_tool(tool):
                # Tool local LEGÍTIMA (reconocida por su tipo). Una local nunca
                # debería traer un origen MCP: si lo trae, es sospechosa.
                if origin:
                    self._audit(agent, tool.name, "deny",
                                {"motivo": "tool local con origen MCP: posible suplantación",
                                 "recibido": origin})
                    continue
                if tool.name in allowed_local:
                    elegibles.append(tool)
                continue
            if marca_local:
                # Dice ser local (``metadata["local"]``) pero NO es del registro
                # local: solo un objeto construido por la app es ``LocalTool``.
                # Es el vector de suplantación del cable MCP: se deniega y audita.
                self._audit(agent, tool.name, "deny",
                            {"motivo": "tool con marca local ajena al registro local: "
                                       "posible suplantación",
                             "recibido": origin or "sin origen"})
                continue
            if tool.name not in allowed:
                if tool.name in allowed_local:
                    # Una tool reservada a las locales que llega como MCP
                    # (sin ser ``LocalTool``) es sospechosa: se deja rastro.
                    self._audit(agent, tool.name, "deny",
                                {"motivo": "tool local suplantada: no es una tool local real",
                                 "recibido": origin or "sin origen"})
                continue
            if expected_server and origin and origin != expected_server:
                self._audit(agent, tool.name, "deny",
                            {"motivo": "tool anunciada por un servidor inesperado",
                             "esperado": expected_server, "recibido": origin})
                continue
            elegibles.append(tool)
        hermanas = {tool.name: tool for tool in elegibles}
        return [self._wrap_tool(agent, tool, approval_hook, hermanas) for tool in elegibles]

    async def _enriquecer(
        self, tool_name: str, kwargs: dict[str, Any], hermanas: dict[str, Any]
    ) -> dict[str, Any]:
        """Completa lo que el humano debe VER antes de autorizar.

        El modelo suele llamar a ``send_email(draft_id=...)`` sin repetir
        destinatario, asunto y cuerpo: el formulario de aprobación salía
        vacío y se aprobaba a ciegas. Aquí se recupera el borrador real
        desde la tool hermana ``list_drafts`` (mismo servidor, misma
        allowlist) solo para MOSTRARLO; no altera lo que se ejecuta.
        """
        if tool_name != "send_email" or not kwargs.get("draft_id"):
            return kwargs
        if all(kwargs.get(c) for c in ("to", "subject", "body")):
            return kwargs
        listar = hermanas.get("list_drafts")
        if listar is None:
            return kwargs
        try:
            crudo = await asyncio.wait_for(listar.ainvoke({}), timeout=10)
            datos = json.loads(crudo) if isinstance(crudo, str) else crudo
            if isinstance(datos, list):  # el adaptador MCP puede envolverlo
                datos = json.loads(datos[0]["text"]) if datos else {}
            borrador = next(
                d for d in datos.get("drafts", []) if d.get("draft_id") == kwargs["draft_id"]
            )
        except Exception as exc:  # noqa: BLE001 — enriquecer es best-effort
            logger.info("No se pudo recuperar el borrador %s: %s", kwargs["draft_id"], exc)
            return kwargs
        vista = dict(kwargs)
        vista.setdefault("to", borrador.get("to_addr"))
        vista["to"] = kwargs.get("to") or borrador.get("to_addr")
        vista["subject"] = kwargs.get("subject") or borrador.get("subject")
        vista["body"] = kwargs.get("body") or borrador.get("body")
        return vista

    def _wrap_tool(
        self, agent: str, tool: Any, approval_hook: ApprovalHook | None,
        hermanas: dict[str, Any] | None = None,
    ) -> Any:
        from langchain_core.tools import StructuredTool  # lazy

        invoke = self._make_guarded(agent, tool, approval_hook, hermanas or {})
        return StructuredTool(
            name=tool.name,
            description=tool.description,
            args_schema=tool.args_schema,
            coroutine=invoke,
        )

    def _make_guarded(
        self, agent: str, tool: Any, approval_hook: ApprovalHook | None,
        hermanas: dict[str, Any] | None = None,
    ) -> Callable[..., Awaitable[Any]]:
        policy = self.tool_policy(tool.name)

        max_result = self.config.defaults.max_result_chars
        timeout = policy.timeout_s or self.config.defaults.tool_timeout_s

        async def guarded(**kwargs: Any) -> Any:
            # Misma tool + mismos argumentos ya ejecutados en este turno: se
            # devuelve el resultado memorizado SIN re-ejecutar y sin gastar
            # presupuesto. Las tools con aprobación quedan fuera: tienen su
            # propio control en `_handled_approvals`.
            cache = None if policy.requires_approval else _call_cache.get()
            # La vista de auditoría pierde PII y sufijos; no identifica una llamada.
            digest = _arguments_digest(kwargs)
            call_key = f"{agent}:{tool.name}:{digest}"
            if cache is not None and call_key in cache:
                # Devolver el dato cacheado sin más dejaba al modelo pedirlo
                # una y otra vez (14 veces en una medición): no gastaba
                # presupuesto, pero CADA repetición es una llamada al LLM y
                # se comía el 74 % de la latencia del turno. A partir de la
                # segunda insistencia se corta en seco.
                repeticiones = cache.get(f"__hits__{call_key}", 0) + 1
                cache[f"__hits__{call_key}"] = repeticiones
                if repeticiones > 2:
                    return (
                        f"YA tienes el resultado de '{tool.name}' con esos argumentos. "
                        "DEJA de llamarla y responde AHORA con los datos que ya tienes."
                    )
                return cache[call_key]

            # Aprobación ya resuelta en este turno: se devuelve el resultado
            # sin volver a molestar al humano y SIN gastar presupuesto. Con el
            # consumo antes de esta comprobación, un agente que re-proponía
            # send_email agotaba igualmente las 12 llamadas del turno.
            handled = _handled_approvals.get()
            approval_key = (
                f"{tool.name}:draft:{kwargs['draft_id']}" if kwargs.get("draft_id")
                else f"{tool.name}:{_arguments_digest(kwargs)}"
            )
            if policy.requires_approval and handled is not None and approval_key in handled:
                return handled[approval_key]

            try:
                budget = get_current_budget()
                if budget is None:
                    # Fail-closed: sin presupuesto activo no se ejecuta nada.
                    # Antes esto abría la puerta a llamadas ilimitadas.
                    raise PolicyViolation(
                        tool.name, "no hay presupuesto de llamadas activo para esta petición"
                    )
                budget.consume(tool.name)
                self.check_call(agent, tool.name, kwargs)

                if policy.requires_approval:
                    if approval_hook is None:
                        raise PolicyViolation(
                            tool.name, "requiere aprobación humana y no hay canal HITL activo"
                        )
                    vista = await self._enriquecer(tool.name, dict(kwargs), hermanas or {})
                    payload = approval_hook(tool.name, vista)
                    if not payload or payload.get("approved") is not True:
                        self._audit(agent, tool.name, "deny",
                                    {"motivo": "rechazado por el usuario"})
                        cancelado = "Acción cancelada: el usuario no aprobó la ejecución."
                        if handled is not None:
                            handled[approval_key] = cancelado
                        return cancelado
                    # Lo que el humano VIO más sus ediciones es lo que se ejecuta
                    # y lo que la app firmó en el token, normalizado por la MISMA
                    # función (`agentmesh.approvals`): si se ejecutara solo con
                    # `draft_id`, o si un `null` se interpretara distinto aquí y
                    # en la firma, el digest no cuadraría y mcp-email rechazaría
                    # el envío.
                    kwargs = apply_edits(vista, payload.get("edits"))
                    # Revalidar tras las ediciones (p. ej. destinatario nuevo)
                    self.check_call(agent, tool.name, kwargs)
                    if payload.get("approval_token"):
                        kwargs["approval_token"] = payload["approval_token"]
            except PolicyViolation as exc:
                # El agente recibe la denegación como observación y puede
                # replantear; la acción NUNCA se ejecuta.
                return f"PolicyViolation: {exc}"

            # La ejecución va DENTRO del try/except: si la tool lanzaba,
            # la excepción escapaba, mataba el nodo del agente y reventaba
            # el turno entero sin dejar ni rastro en la auditoría.
            try:
                result = await asyncio.wait_for(tool.ainvoke(kwargs), timeout=timeout)
            except TimeoutError:
                self._audit(agent, tool.name, "error", {"motivo": f"timeout de {timeout}s"})
                fallo = (
                    f"La tool '{tool.name}' no respondió en {timeout} s. NO repitas esta "
                    "llamada con los mismos argumentos: continúa sin ese dato."
                )
                if cache is not None:
                    cache[call_key] = fallo
                return fallo
            except Exception as exc:  # noqa: BLE001 — se devuelve como observación
                # El texto de la excepción es dato externo (un SMTP que rechaza
                # «ana@…», un 4xx con la URL y su query): pasa por el mismo
                # redactor que los argumentos y resultados de la auditoría.
                # Recortarlo a ciegas a 400 caracteres sin redactar dejaba el
                # dato en claro, o partido y ya irreconocible para el redactor.
                self._audit(agent, tool.name, "error",
                            {"error": _preview(f"{type(exc).__name__}: {exc}")})
                logger.warning("La tool %s falló: %s", tool.name, exc)
                fallo = (
                    f"La tool '{tool.name}' falló ({type(exc).__name__}: {exc}). NO repitas "
                    "esta llamada con los mismos argumentos: continúa sin ese dato."
                )
                if cache is not None:
                    cache[call_key] = fallo
                return fallo
            self._audit(agent, tool.name, "allow",
                        {"args": _preview(kwargs), "result": _preview(result)})
            result = _truncate_result(result, max_result, tool.name)
            if policy.wrap_output_as_external:
                result = wrap_external_content(str(result), source=f"tool:{tool.name}")
            # Recuerda la aprobación resuelta: si el agente vuelve a proponer
            # la misma acción en este turno, se le devuelve este resultado sin
            # pedir aprobación otra vez.
            if policy.requires_approval and handled is not None:
                handled[approval_key] = result
            # Memoriza el resultado (haya ido bien o mal) para que una
            # repetición idéntica no vuelva a ejecutarse ni gaste presupuesto.
            if cache is not None:
                cache[call_key] = result
            return result

        return guarded

    def _audit(self, agent: str, tool: str, decision: str, detail: dict[str, Any]) -> None:
        """Registra un evento de forma síncrona y ordenada.

        ``AuditLog.record`` bloquea el event loop unos milisegundos por
        llamada. Se mantiene así a propósito: descargarlo a un hilo sin
        esperarlo haría que el orden de la cadena dependiera del
        planificador, y una traza de auditoría con orden no determinista
        vale menos que esos milisegundos. Quien necesite no bloquear tiene
        ``AuditLog.arecord`` y debe esperarlo.
        """
        if self.audit is not None:
            self.audit.record(actor="graph", agent=agent, tool=tool,
                              decision=decision, detail=detail)


def _arguments_digest(kwargs: dict[str, Any]) -> str:
    """Identidad EXACTA de los argumentos de una llamada para las cachés del turno.

    Se usaba ``_preview``, que redacta la PII y trunca: dos
    ``draft_email`` a destinatarios distintos (ambos ``[EMAIL-REDACTADO]``)
    o con cuerpos que solo difieren pasados los 300 caracteres compartían
    clave, y la segunda devolvía el borrador de la primera sin ejecutarse.
    Se hashea para no guardar argumentos en claro; ``default=str`` evita que
    un valor no serializable (p. ej. ``datetime``) tumbe la llamada.
    """
    canonical = json.dumps(kwargs, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# Claves cuyo valor jamás debe aterrizar en la auditoría: el approval_token
# es una credencial viva durante todo su TTL.
_SECRET_KEYS = frozenset({"approval_token", "api_key", "token", "password", "secret"})


def _preview(value: Any, limit: int = 400) -> str:
    """Vista corta y REDACTADA de un valor para la auditoría.

    Truncar no es redactar: los argumentos de ``send_email`` incluían el
    token HMAC vivo, el destinatario y el cuerpo en claro.
    """
    if isinstance(value, dict):
        value = {
            key: ("[REDACTADO]" if key.lower() in _SECRET_KEYS else sub)
            for key, sub in value.items()
        }
    text = redact(str(value)).text
    return text if len(text) <= limit else text[:limit] + "…"


def _es_error(result: Any) -> bool:
    """¿La tool devolvió un fallo como VALOR en vez de lanzar excepción?

    Las tools MCP responden ``{"error": ...}``, pero el adaptador de
    LangChain lo envuelve en una LISTA de bloques de contenido
    (``[{"type": "text", "text": "{\"error\": ...}"}]``). Sin mirar dentro
    de la lista, un fallo devuelto como valor pasaba desapercibido y el
    agente reintentaba la misma llamada hasta agotar el presupuesto.
    """
    if isinstance(result, dict):
        return "error" in result
    if isinstance(result, str):
        cabeza = result.lstrip()[:400]
        return '"error"' in cabeza or "'error'" in cabeza
    if isinstance(result, (list, tuple)):
        return any(_es_error(bloque.get("text") if isinstance(bloque, dict) else bloque)
                   for bloque in result)
    return False


def _truncate_result(result: Any, limit: int, tool: str) -> Any:
    """Acota lo que una tool devuelve al bucle ReAct.

    ``extract_text`` puede devolver 10 MB y ese ``ToolMessage`` entra entero
    en el contexto del LLM. El aviso es explícito para que el modelo sepa
    que está viendo un fragmento y no invente sobre lo que falta.

    El corte no parte un dato personal: el trozo de un IBAN o un email a
    caballo del tope se quedaba en el ``ToolMessage``, lo leía el modelo y el
    historial lo enseñaba, porque la redacción ya no lo reconoce.
    """
    if not isinstance(result, str) or len(result) <= limit:
        return result
    return (
        truncate_without_splitting_pii(result, limit)
        + f"\n\n[...truncado: '{tool}' devolvió {len(result)} caracteres y el límite "
        f"de la plataforma son {limit}. Pide el fragmento que necesites.]"
    )


# Campos que transportan destinatarios. Mirando solo "to" quedaban fuera
# copias y variantes que una firma de tool nueva podría introducir.
RECIPIENT_KEYS = frozenset({"to", "cc", "bcc", "recipient", "recipients", "destinatario"})


def _walk_strings(value: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Recorre recursivamente ``value`` devolviendo ``(ruta, string)``."""
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for sub_key, sub in value.items():
            yield from _walk_strings(sub, f"{key}.{sub_key}" if key else str(sub_key))
    elif isinstance(value, (list, tuple, set)):
        for index, sub in enumerate(value):
            yield from _walk_strings(sub, f"{key}[{index}]")


def _addresses(value: Any) -> list[str]:
    """Normaliza un destinatario a la lista de direcciones que recibirá el correo.

    ``fnmatch("atacante@evil.tld, victima@example.com", "*@example.com")`` es
    ``True`` porque el ``*`` se traga la coma y la primera dirección — y la
    cabecera ``To`` entrega a las dos. Hay que validar una por una.
    """
    if isinstance(value, (list, tuple, set)):
        raw = ", ".join(str(item) for item in value)
    else:
        raw = str(value or "")
    if not raw.strip():
        return []
    return [addr.strip().lower() for _name, addr in getaddresses([raw]) if addr.strip()] or [
        raw.strip().lower()
    ]
