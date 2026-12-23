#!/usr/bin/env python3
"""Load .env into the environment and start uvicorn.

Robust alternative to ``source .env``: parses ``KEY=value`` lines in Python, so
bash parsing quirks (and the ``command not found`` noise seen in older logs)
cannot break startup, and secret values are never printed.

Usage:
    python start-server.py          # load env + start uvicorn on :8000
    python start-server.py --check  # load env, print OH_ variable NAMES only
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENV_FILE = HERE / ".env"
PYTHON = str(HERE / ".venv" / "bin" / "python")


def load_env(path: Path) -> None:
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("\"", "'"):
            value = value[1:-1]
        if key:
            os.environ[key] = value


def main() -> None:
    load_env(ENV_FILE)
    if "--check" in sys.argv:
        names = sorted(k for k in os.environ if k.startswith("OH_"))
        print("OH_ Variablen nach .env-Load:")
        for n in names:
            print("  ", n)
        return
    os.chdir(HERE)
    os.execv(
        PYTHON,
        [PYTHON, "-m", "uvicorn", "openhandoff.app:app", "--host", "0.0.0.0", "--port", "8000"],
    )


if __name__ == "__main__":
    main()
