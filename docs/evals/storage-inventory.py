"""Measure three accounting strategies on synthetic SQLite files only."""

import itertools
import json
import platform
import sqlite3
import statistics
import tempfile
from contextlib import closing
from pathlib import Path
from time import perf_counter_ns

ORGS = 10
ROWS = 1000
WRITES = 200
MODES = ("baseline", "scan", "counter")
SIZE = "length(CAST(body AS BLOB))"
INVENTORY = f"SELECT org, sum({SIZE}) FROM item GROUP BY org"


def require(condition):
    if not condition:
        raise RuntimeError("incorrect inventory, write count or journal mode")


def trial(db, path, mode):
    require(db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",))
    db.executescript("""
        PRAGMA synchronous=NORMAL;
        PRAGMA wal_autocheckpoint=0;
        CREATE TABLE item(org INTEGER, id INTEGER, body TEXT NOT NULL,
                          PRIMARY KEY(org, id)) WITHOUT ROWID;
        CREATE TABLE total(org INTEGER PRIMARY KEY, used INTEGER NOT NULL);
    """)
    # UTF-8, including an embedded NUL. SQL character counts would be wrong.
    body = "é\0x" * 256
    seed = len(body.encode()) * ROWS
    expected = dict.fromkeys(range(ORGS), seed)
    with db:
        db.executemany("INSERT INTO item VALUES (?,?,?)",
                       ((org, i, body) for org in expected for i in range(ROWS)))
        db.executemany("INSERT INTO total VALUES (?,?)", expected.items())
    require(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0)
    start = perf_counter_ns()
    observed = dict(db.execute(INVENTORY))
    inventory_ms = (perf_counter_ns() - start) / 1e6
    require(observed == expected)

    def replace(org, key, value, limit):
        with db:
            db.execute("BEGIN IMMEDIATE")
            if mode != "baseline":
                old, = db.execute(f"SELECT {SIZE} FROM item WHERE org=? AND id=?",
                                  (org, key)).fetchone()
                delta = len(value.encode()) - old
                if mode == "scan":
                    used, = db.execute(f"SELECT sum({SIZE}) FROM item WHERE org=?", (org,)).fetchone()
                    if used + delta > limit:
                        raise OverflowError
                else:
                    updated = db.execute(
                        "UPDATE total SET used=used+? WHERE org=? AND used+? BETWEEN 0 AND ?",
                        (delta, org, delta, limit))
                    if updated.rowcount != 1:
                        raise OverflowError
            require(db.execute("UPDATE item SET body=? WHERE org=? AND id=?",
                               (value, org, key)).rowcount == 1)

    elapsed = []
    for i in range(WRITES):
        org, key = i % ORGS, i // ORGS
        value = body[:244] if (org + key) % 2 else body + "z" * 64
        start = perf_counter_ns()
        replace(org, key, value, seed + 256)
        elapsed.append((perf_counter_ns() - start) / 1000)
        expected[org] += len(value.encode()) - len(body.encode())
    wal = path.with_name(path.name + "-wal").stat().st_size
    if mode != "baseline":
        try:
            replace(0, ROWS - 1, body + "!", expected[0])
        except OverflowError:
            pass
        else:
            raise RuntimeError("growth beyond limit succeeded")
    if mode == "counter":
        # A failed payload mutation must also undo the counter increment.
        db.execute("""CREATE TRIGGER abort_write BEFORE UPDATE ON item
                      BEGIN SELECT RAISE(ABORT, 'injected failure'); END""")
        try:
            replace(0, ROWS - 1, body + "!", expected[0] + 1)
        except sqlite3.IntegrityError as err:
            require(str(err) == "injected failure")
        else:
            raise RuntimeError("failed to exercise rollback")
    require(dict(db.execute(INVENTORY)) == expected)
    if mode == "counter":
        require(dict(db.execute("SELECT org, used FROM total")) == expected)
    return {"inventory_ms": inventory_ms, "write_us": statistics.median(elapsed),
            "p95_us": sorted(elapsed)[WRITES * 95 // 100 - 1], "wal_bytes": wal}


def main():
    results = {mode: [] for mode in MODES}
    for order in itertools.permutations(MODES):
        for mode in order:
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "synthetic.db"
                with closing(sqlite3.connect(path)) as db:
                    results[mode].append(trial(db, path, mode))
    medians = {mode: {k: statistics.median(r[k] for r in rows) for k in rows[0]}
               for mode, rows in results.items()}
    print(json.dumps({"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                      "orgs": ORGS, "rows_per_org": ROWS, "writes": WRITES,
                      "medians": medians, "trials": results}, indent=2))


if __name__ == "__main__":
    main()
