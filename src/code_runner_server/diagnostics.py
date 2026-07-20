"""Real process resource metrics for the shared diagnostics panel."""

from __future__ import annotations

import os
import resource
import shutil
import time
from pathlib import Path

_STARTED_AT = time.monotonic()


def _socket_count() -> int:
    descriptors = Path("/proc/self/fd")
    if not descriptors.is_dir():
        return 0
    count = 0
    try:
        for descriptor in descriptors.iterdir():
            try:
                if os.readlink(descriptor).startswith("socket:"):
                    count += 1
            except OSError:
                continue
    except OSError:
        return 0
    return count


def resource_metrics() -> dict[str, float | int]:
    """Return measured process and filesystem resource values."""
    uptime = max(0.0, time.monotonic() - _STARTED_AT)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    cpu_seconds = usage.ru_utime + usage.ru_stime
    disk = shutil.disk_usage(Path.cwd())
    return {
        "uptime": round(uptime, 3),
        "memory_mb": round(usage.ru_maxrss / 1024, 2),
        "cpu_percent": round((cpu_seconds / uptime * 100) if uptime else 0.0, 2),
        "disk_percent": round((disk.used / disk.total * 100) if disk.total else 0.0, 2),
        "active_connections": _socket_count(),
    }
