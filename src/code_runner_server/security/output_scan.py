"""CR-DEF-003 — PS-99 leakage scan + redaction of sandbox OUTPUT.

User code executes arbitrary instructions and can ``print()`` a credential. The captured
``stdout``/``stderr``/``files_out`` are returned to the caller AND persisted (durable job
result + cloud_dog_storage overflow/artefacts). Before either, every output channel is run
through the PS-99 §3 leakage battery; matched credentials are redacted and the result is
flagged. This complements (does not replace) the platform ``cloud_dog_logging`` redactor:
that engine redacts ``key=value`` pairs by KEY name; PS-99 here additionally catches bare
secret VALUES (e.g. a printed Vault token ``hvs.…`` with no key name).

Standard: PS-99 §3 (Mandatory leakage checks), PS-AUDIT-LOG AL-004 (redaction), CSR-010.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from cloud_dog_logging.redaction import RedactionEngine

REDACTED = "***REDACTED***"

# PS-99 §3 high-confidence credential value-shapes — ALWAYS redacted in output.
_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("vault_token", re.compile(r"\bhvs\.[A-Za-z0-9._-]{24,}")),
    ("vault_token_legacy", re.compile(r"(?<![A-Za-z0-9])s\.[A-Za-z0-9]{24,}")),
    ("vault_token_env", re.compile(r"VAULT_TOKEN\s*[=:]\s*\S+", re.IGNORECASE)),
    ("vault_path_expr", re.compile(r"\$\{?vault\.[A-Za-z0-9_.\-]+\}?", re.IGNORECASE)),
    ("github_pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{80,}")),
    ("github_token", re.compile(r"\bgh[opsur]_[A-Za-z0-9]{36,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("private_key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
)

# Basic-auth URL: redact only the credential portion, keep the URL shape.
_BASIC_AUTH_URL = re.compile(r"(https?://)([^:\s/@]+):([^@\s/]+)@")

# PS-99 §3 internal hostnames / IPs — flagged, redacted only when explicitly enabled
# (redacting these from legitimate program output would corrupt benign results).
_INTERNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("internal_host", re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.cloud-dog\.net\b")),
    ("viewdeck_host", re.compile(r"\bserver[0-9]+\.viewdeck\.com\b")),
    ("internal_ip", re.compile(r"\b(?:10\.24\.|10\.26\.|192\.168\.)\d{1,3}\.\d{1,3}\b")),
)

_REDACTION_ENGINE = RedactionEngine()

# The platform RedactionEngine.redact_string() regex (``[\w]+`` then an optional/required
# separator) backtracks O(n^2) on a long run of word characters with no ``=``/``:`` — a
# multi-megabyte data line would hang it (ReDoS). Credential ``key=value`` pairs always live
# on a single, short line, so the key=value pass is applied only to lines up to this length;
# longer lines are bulk data and are passed through unchanged. The linear PS-99 value-shape
# patterns above still run on the FULL text at any size, so a bare printed secret is always
# caught regardless of output size.
_MAX_KEYVALUE_LINE = 4096


def _redact_key_value(text: str) -> "tuple[str, bool]":
    if len(text) <= _MAX_KEYVALUE_LINE and "\n" not in text:
        red = _REDACTION_ENGINE.redact_string(text)
        return red, red != text
    changed = False
    out_lines = []
    for line in text.split("\n"):
        if len(line) <= _MAX_KEYVALUE_LINE:
            red = _REDACTION_ENGINE.redact_string(line)
            if red != line:
                changed = True
            out_lines.append(red)
        else:
            out_lines.append(line)  # bulk data line — skip the backtracking key=value regex
    return "\n".join(out_lines), changed


@dataclass
class ScanResult:
    text: str
    credential_findings: int = 0
    internal_findings: int = 0

    @property
    def redacted(self) -> bool:
        return self.credential_findings > 0


def scan_and_redact(text: str, *, redact_internal: bool = False) -> ScanResult:
    """Scan one text channel; redact credentials (always) + internal refs (optional).

    Returns the redacted text plus finding counts. Pure/idempotent: re-scanning already
    redacted text finds nothing new.
    """
    if not text:
        return ScanResult(text=text or "")

    credential_findings = 0
    out = text

    for _name, pattern in _CREDENTIAL_PATTERNS:
        out, n = pattern.subn(REDACTED, out)
        credential_findings += n

    out, n = _BASIC_AUTH_URL.subn(lambda m: f"{m.group(1)}{REDACTED}@", out)
    credential_findings += n

    # key=value / "key": "value" secrets by KEY name via the platform redactor (ReDoS-safe:
    # only short lines are scanned; long bulk-data lines are passed through).
    out, keyed_changed = _redact_key_value(out)
    if keyed_changed:
        credential_findings += 1

    internal_findings = 0
    for _name, pattern in _INTERNAL_PATTERNS:
        if redact_internal:
            out, n = pattern.subn(REDACTED, out)
        else:
            n = len(pattern.findall(out))
        internal_findings += n

    return ScanResult(text=out, credential_findings=credential_findings, internal_findings=internal_findings)


def redact_output_channels(
    stdout: str,
    stderr: str,
    files_out: list[dict] | None,
    *,
    redact_internal: bool = False,
) -> tuple[str, str, list[dict], int]:
    """Redact stdout/stderr and each text ``files_out`` entry. Returns redacted channels
    plus the total credential findings count across all channels (for the result flag).
    """
    so = scan_and_redact(stdout, redact_internal=redact_internal)
    se = scan_and_redact(stderr, redact_internal=redact_internal)
    total = so.credential_findings + se.credential_findings

    new_files: list[dict] = []
    for spec in files_out or []:
        content = spec.get("content")
        if isinstance(content, str) and content:
            fs = scan_and_redact(content, redact_internal=redact_internal)
            total += fs.credential_findings
            new_spec = dict(spec)
            new_spec["content"] = fs.text
            new_files.append(new_spec)
        else:
            new_files.append(spec)

    return so.text, se.text, new_files, total
