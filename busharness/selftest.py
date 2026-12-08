"""Harness self-test: does it catch every known bug, stay quiet on the clean FSM, and stay deterministic?"""
from __future__ import annotations

from collections import Counter

from .fsm import BUGS
from .runner import run_batch


def selftest(n_seeds: int = 300, n_events: int = 200, target: str | None = None, progress=None) -> dict:
    total_steps, done = len(BUGS) + 2, 0

    def tick():
        nonlocal done
        done += 1
        if progress:
            progress(done, total_steps)

    base, _ = run_batch(range(n_seeds), n_events, target=target)
    tick()
    rows = []
    for bug, desc in BUGS.items():
        res, _ = run_batch(range(n_seeds), n_events, bugs=(bug,), target=target)
        failed = [r for r in res if not r.passed]
        sizes = sorted(len(r.minimal_trace) for r in failed)
        rows.append({"bug": bug, "description": desc, "detected": bool(failed),
                     "detection_rate": round(len(failed) / n_seeds, 3),
                     "first_seed": failed[0].seed if failed else None,
                     "smallest_repro": sizes[0] if sizes else None,
                     "median_repro": sizes[len(sizes) // 2] if sizes else None,
                     "invariants": dict(Counter(r.invariant for r in failed))})
        tick()
    a, _ = run_batch(range(50), n_events, bugs=("accept_stale_seq",), target=target)
    b, _ = run_batch(range(50), n_events, bugs=("accept_stale_seq",), target=target)
    tick()
    baseline_failed = sum(not r.passed for r in base)
    deterministic = a == b
    return {"seeds": n_seeds, "events": n_events,
            "baseline": {"failed": baseline_failed, "ok": baseline_failed == 0},
            "deterministic": deterministic, "bugs": rows,
            "ok": baseline_failed == 0 and deterministic and all(r["detected"] for r in rows)}
