"""CI reports: JSON + JUnit XML, plus optional sqlite run history."""
from __future__ import annotations

import json
import sqlite3
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from .runner import RunResult


def write_json(path: Path, summary: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary, indent=2) + "\n")


def write_junit(path: Path, results: list[RunResult], duration: float, replay_dir: str = "") -> None:
    failed = sum(not r.passed for r in results)
    suite = ET.Element("testsuite", name="busharness", tests=str(len(results)),
                       failures=str(failed), errors="0", time=f"{duration:.3f}")
    for r in results:
        case = ET.SubElement(suite, "testcase", classname="busharness.seeds", name=f"seed_{r.seed}")
        if not r.passed:
            f = ET.SubElement(case, "failure", type=r.invariant, message=r.message)
            f.text = (f"invariant={r.invariant} at event {r.index} "
                      f"(shrunk {r.original_length} -> {len(r.minimal_trace)} events)\n"
                      f"minimal trace: {json.dumps(r.minimal_trace)}\n"
                      f"replay: busharness replay {replay_dir or '<artifacts>'}/replay_seed{r.seed}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def record_history(db: Path, results: list[RunResult], meta: dict) -> int:
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    with con:
        con.execute("CREATE TABLE IF NOT EXISTS batches(id INTEGER PRIMARY KEY, ts REAL, meta TEXT)")
        con.execute("CREATE TABLE IF NOT EXISTS runs(batch_id INTEGER, seed INTEGER, passed INTEGER, "
                    "invariant TEXT, original_length INTEGER, minimal_length INTEGER)")
        bid = con.execute("INSERT INTO batches(ts, meta) VALUES(?,?)",
                          (time.time(), json.dumps(meta))).lastrowid
        con.executemany("INSERT INTO runs VALUES(?,?,?,?,?,?)",
                        [(bid, r.seed, int(r.passed), r.invariant, r.original_length,
                          len(r.minimal_trace)) for r in results])
    con.close()
    return bid
