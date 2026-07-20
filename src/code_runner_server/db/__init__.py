"""cloud_dog_db persistence layer for code-runner-mcp-server (NF1.1, FR2.2).

All durable domain state (execution metadata, generation profiles) is persisted
through the canonical ``cloud_dog_db`` package — SQLite locally, PostgreSQL in
preprod. No bespoke persistence.
"""

from .models import ExecutionRecord, GenerationProfile, PlatformBase, Session, Template
from .runtime import (
    DatabaseRuntime,
    database_health,
    get_runtime,
    initialise_database,
    shutdown_database,
)
from .store import ExecutionStore, GenerationProfileStore, SessionStore, TemplateStore

__all__ = [
    "ExecutionRecord",
    "GenerationProfile",
    "Session",
    "Template",
    "PlatformBase",
    "DatabaseRuntime",
    "database_health",
    "get_runtime",
    "initialise_database",
    "shutdown_database",
    "ExecutionStore",
    "GenerationProfileStore",
    "SessionStore",
    "TemplateStore",
]
