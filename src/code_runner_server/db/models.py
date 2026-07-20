"""cloud_dog_db ORM models for code-runner-mcp-server (NF1.1, FR2.2)."""

from __future__ import annotations

from sqlalchemy import Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from cloud_dog_db import PlatformBase, TimestampMixin


class ExecutionRecord(PlatformBase, TimestampMixin):
    """Durable record of a code execution (NF1.1 — execution metadata)."""

    __tablename__ = "code_runner_executions"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    job_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    owner_user_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    language: Mapped[str] = mapped_column(String(32), nullable=False, default="python")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    exit_code: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # FR2.2 / cross-entity Suite C: the profile an execution was chained from (FR1.8).
    generation_profile_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # FR2.1 / cross-entity Suite A: the session this execution belongs to.
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # FR2.3 / cross-entity Suite D: the template this execution was resolved from.
    template_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")


class GenerationProfile(PlatformBase, TimestampMixin):
    """Generation profile — LLM model / temperature / system-prompt set (FR2.2)."""

    __tablename__ = "code_runner_generation_profiles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    # Human-readable description of what this profile is for (platform-wide
    # config-description rollout). Optional, safe empty default — existing
    # profiles without a description keep working.
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    llm_model: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    temperature: Mapped[float] = mapped_column(Float, nullable=False, default=0.2)
    system_prompt: Mapped[str] = mapped_column(Text, nullable=False, default="")


class Session(PlatformBase, TimestampMixin):
    """Execution session — groups executions under an owner (FR2.1)."""

    __tablename__ = "code_runner_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    owner_user_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")


class Template(PlatformBase, TimestampMixin):
    """Code template with named ${PARAM} placeholders (FR2.3)."""

    __tablename__ = "code_runner_templates"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    language: Mapped[str] = mapped_column(String(32), nullable=False, default="python")
    code: Mapped[str] = mapped_column(Text, nullable=False, default="")
