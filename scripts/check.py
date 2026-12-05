"""Lint, format check, type check and tests: the one gate CI and build-runner run.

Usage: uv run scripts/check.py
Needs no key and makes no network call.
"""

import subprocess
import sys

STEPS: list[tuple[str, list[str]]] = [
    ("ruff check", ["ruff", "check", "."]),
    ("ruff format", ["ruff", "format", "--check", "."]),
    ("mypy", ["mypy"]),
    ("pytest", ["pytest", "-q"]),
]


def main() -> int:
    failed: list[str] = []
    for name, argv in STEPS:
        print(f"== {name}", flush=True)
        if subprocess.run(argv, check=False).returncode != 0:
            failed.append(name)
    if failed:
        print(f"FAIL: {', '.join(failed)}")
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
