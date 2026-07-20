#!/usr/bin/env python3
"""Validate W28I final evidence packs.

The validator is intentionally strict and self-contained: it checks required
artefacts, checksum integrity, no waiver text, pytest success, and matrix PASS
coverage for the API/MCP/A2A backend completion lane.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


REQUIRED_BASE = {
    "00-reading-proof.md",
    "requirements-map.tsv",
    "api-route-matrix.tsv",
    "mcp-tool-matrix.tsv",
    "a2a-skill-matrix.tsv",
    "auth-rbac-negative-matrix.tsv",
    "execution-report.md",
    "sandbox-resource-isolation-report.md",
    "audit-events.tsv",
    "settings-secret-masking.tsv",
    "pytest.log",
    "pytest.xml",
    "touched-paths-manifest.tsv",
    "external-dirty-ledger.tsv",
    "CHECKSUMS.sha256",
    "FINAL-RETURN.md",
}


def _read(path: Path) -> str:
    return path.read_text("utf-8", errors="replace")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _require_file(evidence: Path, rel: str, failures: list[str]) -> None:
    path = evidence / rel
    if not path.is_file():
        failures.append(f"missing required file: {rel}")
    elif path.stat().st_size == 0:
        failures.append(f"empty required file: {rel}")


def _check_no_waivers(evidence: Path, failures: list[str]) -> None:
    for path in evidence.rglob("*"):
        if not path.is_file() or path.name == "final-evidence-validator.txt":
            continue
        text = _read(path).lower()
        if "waiver" in text or "manual override" in text or "pass_with_warnings" in text:
            failures.append(f"waiver/override text present: {path.relative_to(evidence)}")


def _check_checksums(evidence: Path, failures: list[str]) -> None:
    checksums = evidence / "CHECKSUMS.sha256"
    seen = 0
    for lineno, line in enumerate(_read(checksums).splitlines(), start=1):
        if not line.strip():
            continue
        try:
            expected, rel = line.split(maxsplit=1)
        except ValueError:
            failures.append(f"invalid checksum line {lineno}")
            continue
        rel = rel.strip()
        if rel == "CHECKSUMS.sha256":
            continue
        path = evidence / rel
        if not path.is_file():
            failures.append(f"checksum target missing: {rel}")
            continue
        actual = _sha256(path)
        if actual != expected:
            failures.append(f"checksum mismatch: {rel}")
        seen += 1
    if seen < 10:
        failures.append("too few checksum entries")


def _check_statuses(evidence: Path, failures: list[str]) -> None:
    status = evidence / "raw" / "status-summary.tsv"
    _require_file(evidence, "raw/status-summary.tsv", failures)
    if not status.is_file():
        return
    expected = {
        "api-config-unauth": "401",
        "api-config-admin": "200",
        "api-execute-unauth": "401",
        "api-execute-readonly": "403",
        "api-execute-422": "422",
        "api-execute-200": "200",
        "api-job-result": "200",
        "mcp-initialize": "200",
        "mcp-tools-list": "200",
        "mcp-execute": "200",
        "a2a-card": "200",
        "a2a-health": "200",
        "a2a-tasks-unauth": "401",
        "a2a-tasks-200": "200",
        "v1-models-unauth": "401",
        "v1-models-200": "200",
        "v1-chat-200": "200",
    }
    rows = {}
    for line in _read(status).splitlines()[1:]:
        if not line.strip():
            continue
        name, code = line.split("\t", 1)
        rows[name] = code.strip()
    for name, code in expected.items():
        if rows.get(name) != code:
            failures.append(f"raw status {name}: expected {code}, got {rows.get(name)}")


def _check_pass_tables(evidence: Path, failures: list[str]) -> None:
    for rel in [
        "requirements-map.tsv",
        "api-route-matrix.tsv",
        "mcp-tool-matrix.tsv",
        "a2a-skill-matrix.tsv",
        "auth-rbac-negative-matrix.tsv",
        "settings-secret-masking.tsv",
        "audit-events.tsv",
    ]:
        path = evidence / rel
        if not path.is_file():
            continue
        text = _read(path)
        if "\tFAIL" in text or "\tNO" in text:
            failures.append(f"failing row in {rel}")
        if "\tPASS" not in text:
            failures.append(f"no PASS rows in {rel}")


def _check_pytest(evidence: Path, failures: list[str]) -> None:
    log = _read(evidence / "pytest.log")
    if "223 passed" not in log:
        failures.append("pytest.log does not contain expected '223 passed'")
    if "<failure" in _read(evidence / "pytest.xml") or "<error" in _read(evidence / "pytest.xml"):
        failures.append("pytest.xml contains failure/error")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--require-api-mcp-a2a", action="store_true")
    parser.add_argument("--require-no-waivers", action="store_true")
    parser.add_argument("--require-checksums", action="store_true")
    args = parser.parse_args()

    failures: list[str] = []
    evidence = Path(args.evidence)
    if args.lane != "W28I-1229":
        failures.append(f"unsupported lane: {args.lane}")
    if not evidence.is_dir():
        failures.append(f"evidence directory missing: {evidence}")
    else:
        for rel in REQUIRED_BASE:
            _require_file(evidence, rel, failures)
        if args.require_api_mcp_a2a:
            _check_statuses(evidence, failures)
        if args.require_no_waivers:
            _check_no_waivers(evidence, failures)
        if args.require_checksums and (evidence / "CHECKSUMS.sha256").is_file():
            _check_checksums(evidence, failures)
        if (evidence / "pytest.log").is_file() and (evidence / "pytest.xml").is_file():
            _check_pytest(evidence, failures)
        _check_pass_tables(evidence, failures)

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        print(f"FINAL_EVIDENCE_VALIDATOR: FAIL failures={len(failures)}")
        return 1
    print("FINAL_EVIDENCE_VALIDATOR: PASS failures=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
