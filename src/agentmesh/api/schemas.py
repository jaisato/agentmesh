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
    head_hash: str
    broken_at_id: int | None = None
