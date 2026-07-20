"""Fail closed unless commands run from the project-local Python 3.13 venv."""

from __future__ import annotations

import pathlib
import sys


def validate_runtime() -> None:
    root = pathlib.Path(__file__).resolve().parents[1]
    expected = (root / ".venv" / "bin" / "python").absolute()
    actual = pathlib.Path(sys.executable).absolute()
    if sys.version_info[:2] != (3, 13):
        raise SystemExit(
            f"ERROR: Python 3.13 is required; got {sys.version.split()[0]}"
        )
    if actual != expected:
        raise SystemExit(
            f"ERROR: use the project-local interpreter {expected}; got {actual}"
        )
    print(f"RUNTIME_PREFLIGHT_OK python={sys.version.split()[0]} executable={actual}")


if __name__ == "__main__":
    validate_runtime()
