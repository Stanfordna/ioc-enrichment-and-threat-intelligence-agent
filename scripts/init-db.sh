#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

python_bin=python
if [[ -x .venv/Scripts/python.exe ]]; then
    python_bin=.venv/Scripts/python.exe
elif [[ -x .venv/bin/python ]]; then
    python_bin=.venv/bin/python
fi

"$python_bin" - <<'PYTHON'
import csv
import sqlite3
from contextlib import closing

with open("data/sample_iocs.csv", encoding="utf-8-sig", newline="") as source:
    rows = [(row["indicator"].strip(), row["type"].strip())
            for row in csv.DictReader(source)]

with closing(sqlite3.connect("data/iocs.sqlite3")) as db, db:
    db.execute("""
        CREATE TABLE IF NOT EXISTS indicators (
            id INTEGER PRIMARY KEY,
            indicator TEXT NOT NULL,
            type TEXT NOT NULL,
            UNIQUE (type, indicator)
        )
    """)
    db.executemany("""
        INSERT INTO indicators (indicator, type) VALUES (?, ?)
        ON CONFLICT (type, indicator) DO NOTHING
    """, rows)

print("IOC database ready at data/iocs.sqlite3")
PYTHON
