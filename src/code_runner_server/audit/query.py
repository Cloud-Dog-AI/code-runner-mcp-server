"""Query the JSONL sinks configured for :mod:`cloud_dog_logging`.

The platform logging package owns formatting, redaction, rotation, and writes.
It intentionally exposes no read API, so this module is a read-only service
adapter over those configured sinks. It does not create a second store or
configuration path.
"""

from __future__ import annotations

import hashlib
import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from cloud_dog_logging import LogConfig, RedactionEngine, get_audit_logger

from src.config.loader import get_platform_logging_config

_MAX_LIMIT = 200
_MAX_LINE_BYTES = 2_097_152
_REDACTOR = RedactionEngine()


class LogSourceError(RuntimeError):
    """Raised when a configured log source cannot be read safely."""


class AuditEntryNotFound(LookupError):
    """Raised when an audit event id is not present in the active sink."""


@dataclass(frozen=True)
class LogQuery:
    """Validated filters and offset pagination for a log query."""

    limit: int = 100
    offset: int = 0
    cursor: str = ""
    query: str = ""
    event_type: str = ""
    outcome: str = ""
    severity: str = ""
    actor: str = ""
    target: str = ""
    correlation_id: str = ""
    started_at: str = ""
    ended_at: str = ""

    def __post_init__(self) -> None:
        if not 1 <= self.limit <= _MAX_LIMIT:
            raise ValueError(f"limit must be between 1 and {_MAX_LIMIT}")
        if self.offset < 0:
            raise ValueError("offset must be zero or greater")
        if self.cursor and self.offset:
            raise ValueError("offset must be zero when cursor is supplied")
        if self.started_at:
            _parse_timestamp(self.started_at)
        if self.ended_at:
            _parse_timestamp(self.ended_at)


def _configured_paths() -> tuple[Path, Path]:
    try:
        config = LogConfig.from_dict(get_platform_logging_config())
    except Exception as exc:  # noqa: BLE001 - translated to a non-sensitive API error
        raise LogSourceError("Platform log configuration is unavailable") from exc
    if not config.audit_log_file or not config.app_log_file:
        raise LogSourceError("Platform JSONL log sinks are not configured")
    return Path(config.audit_log_file), Path(config.app_log_file)


def _read_jsonl(path: Path, *, source: str) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    if not path.is_file():
        raise LogSourceError(f"Configured {source} log source is not a file")

    records: list[dict[str, Any]] = []
    malformed = 0
    try:
        with path.open("rb") as stream:
            for line_number, raw in enumerate(stream, start=1):
                if not raw.strip():
                    continue
                if len(raw) > _MAX_LINE_BYTES:
                    malformed += 1
                    continue
                try:
                    value = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    malformed += 1
                    continue
                if not isinstance(value, dict):
                    malformed += 1
                    continue
                record = _REDACTOR.redact(value)
                record["event_id"] = _stable_id(source, line_number, record)
                records.append(record)
    except OSError as exc:
        raise LogSourceError(f"Configured {source} log source is unavailable") from exc

    if malformed and not records:
        raise LogSourceError(f"Configured {source} log source contains no valid JSONL entries")
    return records


def _stable_id(source: str, line_number: int, record: dict[str, Any]) -> str:
    existing = record.get("event_id") or record.get("id")
    if isinstance(existing, str) and existing.strip():
        return existing.strip()
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    material = f"{source}\0{line_number}\0{canonical}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:32]


def _parse_timestamp(value: str) -> datetime:
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = f"{candidate[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError("timestamps must use ISO 8601 format") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _sort_key(record: dict[str, Any]) -> tuple[datetime, str]:
    try:
        timestamp = _parse_timestamp(str(record.get("timestamp") or ""))
    except ValueError:
        timestamp = datetime.min.replace(tzinfo=timezone.utc)
    return timestamp, str(record["event_id"])


def _field_text(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(_field_text(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return " ".join(_field_text(item) for item in value)
    return "" if value is None else str(value)


def _query_fingerprint(query: LogQuery) -> str:
    values = (
        query.query, query.event_type, query.outcome, query.severity, query.actor,
        query.target, query.correlation_id, query.started_at, query.ended_at,
    )
    return hashlib.sha256("\0".join(values).encode("utf-8")).hexdigest()[:20]


def _encode_cursor(*, offset: int, anchor_timestamp: str, anchor_id: str, fingerprint: str) -> str:
    payload = json.dumps(
        {"offset": offset, "anchor_timestamp": anchor_timestamp, "anchor_id": anchor_id, "query": fingerprint},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_cursor(value: str, *, fingerprint: str) -> tuple[int, tuple[datetime, str]]:
    try:
        padded = value + "=" * (-len(value) % 4)
        payload = json.loads(urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(payload, dict) or payload.get("query") != fingerprint:
            raise ValueError
        offset = int(payload["offset"])
        anchor = (_parse_timestamp(str(payload["anchor_timestamp"])), str(payload["anchor_id"]))
        if offset < 0 or not anchor[1]:
            raise ValueError
        return offset, anchor
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("cursor is invalid or does not match the active filters") from exc


def _matches(record: dict[str, Any], query: LogQuery) -> bool:
    exact = (
        ("event_type", query.event_type),
        ("outcome", query.outcome),
        ("correlation_id", query.correlation_id),
    )
    for key, expected in exact:
        if expected and str(record.get(key) or "").casefold() != expected.casefold():
            return False

    if query.severity:
        actual_severity = record.get("severity") or record.get("level") or ""
        if str(actual_severity).casefold() != query.severity.casefold():
            return False

    actor = record.get("actor")
    target = record.get("target")
    if query.actor and query.actor.casefold() not in _field_text(actor).casefold():
        return False
    if query.target and query.target.casefold() not in _field_text(target).casefold():
        return False

    try:
        timestamp = _parse_timestamp(str(record.get("timestamp") or ""))
    except ValueError:
        timestamp = datetime.min.replace(tzinfo=timezone.utc)
    if query.started_at and timestamp < _parse_timestamp(query.started_at):
        return False
    if query.ended_at and timestamp > _parse_timestamp(query.ended_at):
        return False

    if query.query:
        haystack = _field_text(record).casefold()
        if query.query.casefold() not in haystack:
            return False
    return True


def _page(records: Iterable[dict[str, Any]], query: LogQuery, *, surface: str) -> dict[str, Any]:
    ordered = sorted((item for item in records if _matches(item, query)), key=_sort_key, reverse=True)
    fingerprint = _query_fingerprint(query)
    if query.cursor:
        start, anchor = _decode_cursor(query.cursor, fingerprint=fingerprint)
        ordered = [item for item in ordered if _sort_key(item) <= anchor]
    else:
        start = query.offset
        anchor = _sort_key(ordered[0]) if ordered else None
    total = len(ordered)
    items = ordered[start : start + query.limit]
    next_offset = start + len(items)
    next_cursor = None
    if next_offset < total and anchor is not None:
        next_cursor = _encode_cursor(
            offset=next_offset,
            anchor_timestamp=anchor[0].isoformat(),
            anchor_id=anchor[1],
            fingerprint=fingerprint,
        )
    return {
        "items": items,
        "count": len(items),
        "total": total,
        "limit": query.limit,
        "offset": start,
        "next_offset": next_offset if next_offset < total else None,
        "next_cursor": next_cursor,
        "surface": surface,
        "source": "platform-configured-jsonl",
    }


def list_audit_events(query: LogQuery) -> dict[str, Any]:
    """Return redacted AU-3 audit events in stable newest-first order."""
    try:
        get_audit_logger().flush()
    except Exception as exc:  # noqa: BLE001 - unhealthy writer means source unavailable
        raise LogSourceError("Platform audit sink could not be flushed") from exc
    audit_path, _ = _configured_paths()
    return _page(_read_jsonl(audit_path, source="audit"), query, surface="audit")


def get_audit_event(event_id: str) -> dict[str, Any]:
    """Return one redacted audit event by its stable id."""
    if not event_id.strip():
        raise AuditEntryNotFound(event_id)
    audit_path, _ = _configured_paths()
    for event in _read_jsonl(audit_path, source="audit"):
        if event["event_id"] == event_id:
            return event
    raise AuditEntryNotFound(event_id)


def list_application_logs(query: LogQuery) -> dict[str, Any]:
    """Return redacted application-log entries in stable newest-first order."""
    _, app_path = _configured_paths()
    return _page(_read_jsonl(app_path, source="application"), query, surface="application")
