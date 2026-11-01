"""Esquemas Pydantic de la API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=32000)
    thread_id: str | None = None


class ApproveRequest(BaseModel):
    approved: bool = True
    edits: dict[str, Any] | None = None


class ResumeRequest(BaseModel):
    answer: str | None = None


class SessionSummary(BaseModel):
    thread_id: str
    running: bool = False


class HistoryMessage(BaseModel):
    role: str
    content: str
    tool: str | None = None


class SessionHistory(BaseModel):
    thread_id: str
    messages: list[HistoryMessage]
    pending_interrupt: dict[str, Any] | None = None
    next_nodes: list[str] = Field(default_factory=list)


class AuditEntry(BaseModel):
    id: int
    ts: str
    actor: str
    agent: str
    tool: str
    decision: str
    detail: str
    prev_hash: str
    hash: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    head_hash: str = Field(
        description=(
            "Hash del último evento verificado. Anclarlo fuera del fichero (junto con "
            "total_entries) y compararlo en verificaciones posteriores es lo que da la "
            "garantía fuerte frente a truncados o reconstrucciones."
        )
    )
    broken_at_id: int | None = Field(
        default=None,
        description=(
            "id del primer eslabón almacenado que no cuadra (hash, prev_hash o id distinto "
            "del esperado). Si faltan eventos intermedios es el id siguiente al hueco; si "
            "falta la cola de la cadena, MAX(id)+1."
        ),
    )
    expected_id: int | None = Field(
        default=None,
        description=(
            "id que la cadena esperaba en el punto de rotura. Difiere de broken_at_id cuando "
            "se han borrado eventos: el hueco empieza en expected_id."
        ),
    )
