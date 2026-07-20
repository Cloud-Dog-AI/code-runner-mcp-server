"""Repositories for code-runner cloud_dog_db entities (NF1.1, FR2.2)."""

from __future__ import annotations

from typing import Any

from cloud_dog_db import SyncSessionManager

from .models import ExecutionRecord, GenerationProfile, Session, Template


def _execution_to_dict(record: ExecutionRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "request_id": record.request_id,
        "job_id": record.job_id,
        "owner_user_id": record.owner_user_id,
        "language": record.language,
        "status": record.status,
        "exit_code": record.exit_code,
        "duration_ms": record.duration_ms,
        "generation_profile_id": record.generation_profile_id,
        "session_id": record.session_id,
        "template_id": record.template_id,
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


def _session_to_dict(s: Session) -> dict[str, Any]:
    return {
        "id": s.id,
        "name": s.name,
        "owner_user_id": s.owner_user_id,
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }


def _template_to_dict(t: Template) -> dict[str, Any]:
    return {
        "id": t.id,
        "name": t.name,
        "language": t.language,
        "code": t.code,
        "created_at": t.created_at.isoformat() if t.created_at else None,
    }


def _profile_to_dict(profile: GenerationProfile) -> dict[str, Any]:
    return {
        "id": profile.id,
        "name": profile.name,
        "description": getattr(profile, "description", "") or "",
        "llm_model": profile.llm_model,
        "temperature": profile.temperature,
        "system_prompt": profile.system_prompt,
        "created_at": profile.created_at.isoformat() if profile.created_at else None,
    }


class ExecutionStore:
    """Durable execution-metadata store (NF1.1)."""

    def __init__(self, session_manager: SyncSessionManager) -> None:
        self._sessions = session_manager

    def record(
        self,
        *,
        request_id: str = "",
        job_id: str = "",
        owner_user_id: str = "",
        language: str = "python",
        status: str = "unknown",
        exit_code: int = 0,
        duration_ms: int = 0,
        generation_profile_id: str = "",
        session_id: str = "",
        template_id: str = "",
    ) -> int:
        with self._sessions.transaction() as session:
            row = ExecutionRecord(
                request_id=request_id,
                job_id=job_id,
                owner_user_id=owner_user_id,
                language=language,
                status=status,
                exit_code=int(exit_code),
                duration_ms=int(duration_ms),
                generation_profile_id=generation_profile_id or "",
                session_id=session_id or "",
                template_id=template_id or "",
            )
            session.add(row)
            session.flush()
            return int(row.id)

    def _referenced(self, column: Any, value: str) -> bool:
        if not value:
            return False
        with self._sessions.session() as session:
            return session.query(ExecutionRecord.id).filter(column == value).first() is not None

    def is_profile_referenced(self, profile_id: str) -> bool:
        """Suite C: is any execution chained from this generation profile?"""
        return self._referenced(ExecutionRecord.generation_profile_id, profile_id)

    def is_template_referenced(self, template_id: str) -> bool:
        """Suite D: is any execution resolved from this template?"""
        return self._referenced(ExecutionRecord.template_id, template_id)

    def list_for_session(self, session_id: str, *, owner_user_id: str | None = None) -> list[dict[str, Any]]:
        """Suite A: executions under a session; optional owner filter (non-owner sees none)."""
        with self._sessions.session() as session:
            q = session.query(ExecutionRecord).filter(ExecutionRecord.session_id == session_id)
            if owner_user_id is not None:
                q = q.filter(ExecutionRecord.owner_user_id == owner_user_id)
            return [_execution_to_dict(r) for r in q.order_by(ExecutionRecord.id.desc()).all()]

    def list_recent(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._sessions.session() as session:
            rows = (
                session.query(ExecutionRecord)
                .order_by(ExecutionRecord.id.desc())
                .limit(limit)
                .all()
            )
            return [_execution_to_dict(r) for r in rows]

    def count(self) -> int:
        with self._sessions.session() as session:
            return int(session.query(ExecutionRecord).count())


class GenerationProfileStore:
    """CRUD store for generation profiles (FR2.2)."""

    def __init__(self, session_manager: SyncSessionManager) -> None:
        self._sessions = session_manager

    def create(
        self,
        *,
        id: str,
        name: str,
        description: str = "",
        llm_model: str = "",
        temperature: float = 0.2,
        system_prompt: str = "",
    ) -> dict[str, Any]:
        with self._sessions.transaction() as session:
            profile = GenerationProfile(
                id=id,
                name=name,
                description=description or "",
                llm_model=llm_model,
                temperature=float(temperature),
                system_prompt=system_prompt,
            )
            session.add(profile)
            session.flush()
            return _profile_to_dict(profile)

    def get(self, profile_id: str) -> dict[str, Any] | None:
        with self._sessions.session() as session:
            profile = session.get(GenerationProfile, profile_id)
            return _profile_to_dict(profile) if profile is not None else None

    def list(self) -> list[dict[str, Any]]:
        with self._sessions.session() as session:
            rows = session.query(GenerationProfile).order_by(GenerationProfile.name).all()
            return [_profile_to_dict(p) for p in rows]

    def update(self, profile_id: str, **fields: Any) -> dict[str, Any] | None:
        with self._sessions.transaction() as session:
            profile = session.get(GenerationProfile, profile_id)
            if profile is None:
                return None
            for key, value in fields.items():
                if value is not None and hasattr(profile, key) and key not in {"id"}:
                    setattr(profile, key, value)
            session.flush()
            return _profile_to_dict(profile)

    def delete(self, profile_id: str) -> bool:
        with self._sessions.transaction() as session:
            profile = session.get(GenerationProfile, profile_id)
            if profile is None:
                return False
            session.delete(profile)
            return True


class SessionStore:
    """CRUD store for execution sessions (FR2.1)."""

    def __init__(self, session_manager: SyncSessionManager) -> None:
        self._sessions = session_manager

    def create(self, *, id: str, name: str = "", owner_user_id: str = "") -> dict[str, Any]:
        with self._sessions.transaction() as session:
            row = Session(id=id, name=name, owner_user_id=owner_user_id)
            session.add(row)
            session.flush()
            return _session_to_dict(row)

    def get(self, session_id: str) -> dict[str, Any] | None:
        with self._sessions.session() as session:
            row = session.get(Session, session_id)
            return _session_to_dict(row) if row is not None else None

    def list(self, *, owner_user_id: str | None = None) -> list[dict[str, Any]]:
        with self._sessions.session() as session:
            q = session.query(Session)
            if owner_user_id is not None:
                q = q.filter(Session.owner_user_id == owner_user_id)
            return [_session_to_dict(r) for r in q.order_by(Session.id.desc()).all()]

    def delete(self, session_id: str) -> bool:
        with self._sessions.transaction() as session:
            row = session.get(Session, session_id)
            if row is None:
                return False
            session.delete(row)
            return True


class TemplateStore:
    """CRUD store for code templates with ${PARAM} placeholders (FR2.3)."""

    def __init__(self, session_manager: SyncSessionManager) -> None:
        self._sessions = session_manager

    def create(self, *, id: str, name: str, language: str = "python", code: str = "") -> dict[str, Any]:
        with self._sessions.transaction() as session:
            row = Template(id=id, name=name, language=language, code=code)
            session.add(row)
            session.flush()
            return _template_to_dict(row)

    def get(self, template_id: str) -> dict[str, Any] | None:
        with self._sessions.session() as session:
            row = session.get(Template, template_id)
            return _template_to_dict(row) if row is not None else None

    def list(self) -> list[dict[str, Any]]:
        with self._sessions.session() as session:
            return [_template_to_dict(r) for r in session.query(Template).order_by(Template.name).all()]

    def update(self, template_id: str, **fields: Any) -> dict[str, Any] | None:
        with self._sessions.transaction() as session:
            row = session.get(Template, template_id)
            if row is None:
                return None
            for key, value in fields.items():
                if value is not None and hasattr(row, key) and key not in {"id"}:
                    setattr(row, key, value)
            session.flush()
            return _template_to_dict(row)

    def delete(self, template_id: str) -> bool:
        with self._sessions.transaction() as session:
            row = session.get(Template, template_id)
            if row is None:
                return False
            session.delete(row)
            return True

    @staticmethod
    def resolve(code: str, params: dict[str, str]) -> str:
        """Resolve ${PARAM} placeholders (string.Template safe-substitute)."""
        from string import Template as _T
        return _T(code).safe_substitute({k: str(v) for k, v in (params or {}).items()})
