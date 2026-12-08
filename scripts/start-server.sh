#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

if [[ -x .venv/Scripts/python.exe ]]; then
    python_bin=.venv/Scripts/python.exe
elif [[ -x .venv/bin/python ]]; then
    python_bin=.venv/bin/python
else
    printf 'Create the virtual environment with python -m venv .venv first.\n' >&2
    exit 1
fi

exec "$python_bin" -m uvicorn app.main:app --host 127.0.0.1 --port "${1:-8767}" --env-file .env
