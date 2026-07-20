"""CR-DEF-006 — minimal pre-execution static gate.

A cheap first-line static check run BEFORE a sandbox container is created:

1. **Size cap** (always enforced): reject code larger than the configured limit before
   spending a container spin-up on it.
2. **Escape/host-access pattern scan**: a tight denylist of strings that are never
   legitimate inside the sandbox (Docker socket, host procfs, /etc/shadow, nsenter,
   pivot_root). Flagged by default; denied when ``pre_exec_block_patterns`` is set.
3. **Python AST validity** (flag-only): a parse pass that records syntactically invalid
   submissions without changing behaviour (the sandbox still surfaces the real error).

This is deliberately minimal — the deep controls (seccomp, cap-drop, pids/ulimit, network
isolation) are enforced at the container layer. The gate is the cheap pre-filter.

This is the implemented decision for CR-DEF-006 (a standards-compliant minimal gate),
chosen over recording a design waiver.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

# High-signal host-access / escape indicators — never legitimate inside the sandbox.
_ESCAPE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("docker_socket", re.compile(r"/var/run/docker\.sock|docker\.sock")),
    ("host_procfs", re.compile(r"/proc/1/|/proc/self/root|/proc/sys/kernel")),
    ("host_mount", re.compile(r"(?<![\w./])/host(?:/|\b)")),
    ("sensitive_file", re.compile(r"/etc/shadow|/etc/sudoers|/root/\.ssh")),
    ("namespace_escape", re.compile(r"\bnsenter\b|\bpivot_root\b|\bsetns\s*\(")),
)


@dataclass
class GateResult:
    allowed: bool = True
    reason: str = ""
    flags: list[str] = field(default_factory=list)
    code_bytes: int = 0


def evaluate(code: str, language: str, *, policy) -> GateResult:
    """Evaluate the pre-exec gate. Pure; no side effects."""
    if not getattr(policy, "pre_exec_gate", True):
        return GateResult(allowed=True, reason="gate-disabled")

    code = code or ""
    size = len(code.encode("utf-8", "replace"))
    max_bytes = int(getattr(policy, "max_code_bytes", 1048576))
    if size > max_bytes:
        return GateResult(
            allowed=False,
            reason=f"code size {size}B exceeds pre-exec limit {max_bytes}B",
            code_bytes=size,
        )

    flags: list[str] = []
    for name, pattern in _ESCAPE_PATTERNS:
        if pattern.search(code):
            flags.append(name)

    # Python AST validity — flag-only (do not change run behaviour for syntax errors).
    if language == "python":
        try:
            ast.parse(code)
        except SyntaxError:
            flags.append("python_syntax_error")

    block = bool(getattr(policy, "pre_exec_block_patterns", False))
    escape_flags = [f for f in flags if f != "python_syntax_error"]
    if block and escape_flags:
        return GateResult(
            allowed=False,
            reason="pre-exec escape pattern denied: " + ",".join(escape_flags),
            flags=flags,
            code_bytes=size,
        )
    return GateResult(allowed=True, reason="ok", flags=flags, code_bytes=size)
