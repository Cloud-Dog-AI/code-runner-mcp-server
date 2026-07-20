"""cloud_dog_db runtime for code-runner-mcp-server (NF1.1).

A single sync engine + session manager, initialised from cloud_dog_config /
environment. SQLite locally (``./database/code_runner.db``), PostgreSQL in preprod
(via ``CLOUD_DOG_DB__*`` / ``CLOUD_DOG__DB__*`` env). Schema is created via the
ORM metadata; no bespoke persistence.
"""

from __future__ import annotations

from dataclasses import dataclass
from os import getenv
from pathlib import Path
from threading import Lock
from typing import Any

from sqlalchemy import Engine, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.engine import make_url

from cloud_dog_db import DatabaseSettings, SyncSessionManager, build_sync_engine
from cloud_dog_logging import get_logger

from .models import ExecutionRecord, GenerationProfile, PlatformBase, Session, Template

logger = get_logger(__name__)

_DEFAULT_SQLITE = "./database/code_runner.db"
_LOCK = Lock()
_RUNTIME: "DatabaseRuntime | None" = None


@dataclass(slots=True)
class DatabaseRuntime:
    settings: DatabaseSettings
    engine: Engine
    session_manager: SyncSessionManager


def _env(*names: str) -> str | None:
    for name in names:
        value = getenv(name, "").strip()
        if value:
            return value
    return None


def _settings_from_env() -> DatabaseSettings:
    url = _env("CLOUD_DOG__DB__URL", "CLOUD_DOG_DB__URL", "CODE_RUNNER_DB_URL")
    if url:
        return DatabaseSettings(url=url)
    payload: dict[str, Any] = {}
    env_map = {
        "dialect": ("CLOUD_DOG_DB__DIALECT", "CLOUD_DOG__DB__DIALECT"),
        "driver": ("CLOUD_DOG_DB__DRIVER", "CLOUD_DOG__DB__DRIVER"),
        "host": ("CLOUD_DOG_DB__HOST", "CLOUD_DOG__DB__HOST"),
        "port": ("CLOUD_DOG_DB__PORT", "CLOUD_DOG__DB__PORT"),
        "username": ("CLOUD_DOG_DB__USERNAME", "CLOUD_DOG__DB__USERNAME"),
        "password": ("CLOUD_DOG_DB__PASSWORD", "CLOUD_DOG__DB__PASSWORD"),
        "database": ("CLOUD_DOG_DB__DATABASE", "CLOUD_DOG__DB__DATABASE"),
    }
    for field, names in env_map.items():
        value = _env(*names)
        if value is not None:
            payload[field] = value
    if not payload:
        payload = {"dialect": "sqlite", "database": _DEFAULT_SQLITE}
    return DatabaseSettings.model_validate(payload)


def _ensure_sqlite_dir(settings: DatabaseSettings) -> None:
    try:
        url = make_url(settings.to_sync_url())
    except Exception:  # noqa: BLE001
        return
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        return
    Path(url.database).parent.mkdir(parents=True, exist_ok=True)


def initialise_database(
    *, settings: DatabaseSettings | None = None, force: bool = False
) -> DatabaseRuntime:
    """Initialise the engine/session manager + create the ORM schema (idempotent)."""
    global _RUNTIME
    with _LOCK:
        if _RUNTIME is not None and not force:
            return _RUNTIME
        settings = settings or _settings_from_env()
        _ensure_sqlite_dir(settings)
        engine = build_sync_engine(settings)
        PlatformBase.metadata.create_all(
            bind=engine,
            tables=[
                ExecutionRecord.__table__,
                GenerationProfile.__table__,
                Session.__table__,
                Template.__table__,
            ],
            checkfirst=True,
        )
        # FR2.2/2.1/2.3 additive migrations: ensure cross-entity FK columns exist on a
        # pre-existing executions table (create_all only creates missing TABLES, not columns).
        # ALTER TABLE ADD COLUMN is supported identically on SQLite and PostgreSQL.
        for col in ("generation_profile_id", "session_id", "template_id"):
            _ensure_column(engine, "code_runner_executions", col, "VARCHAR(64) NOT NULL DEFAULT ''")
        # Platform-wide config-description rollout: ensure the human-readable
        # `description` column exists on a pre-existing generation-profiles table.
        # Additive + guarded by a "column exists" check, so existing profiles are
        # untouched and keep working. TEXT NOT NULL DEFAULT '' on SQLite + PostgreSQL.
        _ensure_column(
            engine, "code_runner_generation_profiles", "description", "TEXT NOT NULL DEFAULT ''"
        )
        _RUNTIME = DatabaseRuntime(
            settings=settings, engine=engine, session_manager=SyncSessionManager(engine)
        )
        logger.info("cloud_dog_db initialised", dialect=str(settings.dialect))
        return _RUNTIME


def _ensure_column(engine: Any, table: str, column: str, ddl_type: str) -> None:
    """Idempotently add a column to an existing table (additive FR2.2 migration)."""
    try:
        inspector = sa_inspect(engine)
        existing = {c["name"] for c in inspector.get_columns(table)}
        if column in existing:
            return
        with engine.begin() as conn:
            conn.execute(text(f'ALTER TABLE {table} ADD COLUMN {column} {ddl_type}'))
        logger.info("cloud_dog_db additive migration applied", table=table, column=column)
    except Exception as exc:  # noqa: BLE001 — never block startup on a best-effort migration
        logger.warning("cloud_dog_db ensure_column skipped", table=table, column=column, error=str(exc))


def get_runtime() -> "DatabaseRuntime | None":
    return _RUNTIME


def database_health() -> dict[str, Any]:
    runtime = _RUNTIME
    if runtime is None:
        return {"status": "not_initialised"}
    try:
        with runtime.session_manager.session() as session:
            session.execute(text("SELECT 1"))
        return {"status": "ok", "dialect": str(runtime.settings.dialect)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": str(exc)}


def shutdown_database() -> None:
    global _RUNTIME
    with _LOCK:
        if _RUNTIME is not None:
            _RUNTIME.engine.dispose()
            _RUNTIME = None
