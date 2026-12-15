"""Print every table of a case database with its row count and first rows.

    python tools/show_db.py cases/DEMO/case.db [rows]
"""

import sqlite3
import sys


def main(path: str, rows: str = "3") -> None:
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    tables = [r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    print(f"{path}  (schema version {con.execute('PRAGMA user_version').fetchone()[0]})")
    for t in tables:
        n = con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        print(f"\n== {t} ({n} rows)")
        for r in con.execute(f"SELECT * FROM {t} LIMIT {int(rows)}"):
            print("  " + " | ".join(f"{k}={str(r[k])[:40]}" for k in r.keys()))


if __name__ == "__main__":
    main(*sys.argv[1:])
