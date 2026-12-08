"""Batch runner: thousands of seeded runs, optionally across worker processes."""
from __future__ import annotations

import hashlib
import json
import os
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field

from . import __version__
from .engine import run_events
from .fsm import FSMConfig
from .generator import generate, resolve_profile
from .invariants import ALLOWED_EDGES
from .minimizer import minimize


@dataclass
class RunResult:
    seed: int
    passed: bool
    n_events: int
    stream_hash: str = ""
    transitions: dict = field(default_factory=dict)
    state_visits: dict = field(default_factory=dict)
    reasons: dict = field(default_factory=dict)
    invariant: str = ""
    message: str = ""
    index: int = -1
    original_length: int = 0
    minimal_trace: list = field(default_factory=list)


def run_seed(seed: int, n_events: int, bugs: tuple, cfg_dict: dict, fault_rate,
             profile: str = "normal", target: str | None = None) -> RunResult:
    cfg = FSMConfig(**cfg_dict)
    events = generate(seed, n_events, fault_rate, profile)
    h = hashlib.sha256("\n".join(json.dumps(e.to_dict(), sort_keys=True) for e in events).encode())
    out = run_events(events, bugs, cfg, target=target)
    res = RunResult(seed, out.violation is None, n_events, h.hexdigest()[:12], dict(out.transitions),
                    dict(out.state_visits), dict(out.reasons))
    if out.violation:
        v = out.violation
        small = minimize(events, v.invariant, v.index, bugs, cfg, target)
        res.invariant, res.message, res.index = v.invariant, v.message, v.index
        res.original_length = v.index + 1
        res.minimal_trace = [e.to_dict() for e in small]
    return res


def _star(args) -> RunResult:
    return run_seed(*args)


def run_batch(seeds, n_events=200, bugs=(), cfg: FSMConfig | None = None, fault_rate=None,
              workers=1, profile="normal", target=None) -> tuple[list[RunResult], float]:
    cfg = cfg or FSMConfig()
    tasks = [(s, n_events, tuple(bugs), cfg.to_dict(), fault_rate, profile, target) for s in seeds]
    t0 = time.perf_counter()
    if workers <= 1:
        results = [_star(t) for t in tasks]
    else:
        with ProcessPoolExecutor(workers) as ex:
            results = list(ex.map(_star, tasks, chunksize=32))
    return results, time.perf_counter() - t0


def run_campaign(seeds=1000, start_seed=0, events=200, profile="normal", fault_rate=None, bugs=(),
                 max_retries=3, workers=1, target=None, progress=None, chunk=0):
    """One batch -> (summary dict, per-seed results). `progress(done, total)` is called per chunk."""
    cfg = FSMConfig(max_retries=max_retries)
    rate, _ = resolve_profile(profile, fault_rate)
    workers = (os.cpu_count() or 1) if workers == 0 else workers
    all_seeds = range(start_seed, start_seed + seeds)
    step = chunk or seeds
    results: list[RunResult] = []
    t0 = time.perf_counter()
    for i in range(0, seeds, step):
        part, _ = run_batch(all_seeds[i:i + step], events, bugs, cfg, fault_rate, workers, profile, target)
        results += part
        if progress:
            progress(len(results), seeds)
    dur = time.perf_counter() - t0
    meta = {"version": __version__, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "start_seed": start_seed, "events_per_run": events, "profile": profile,
            "fault_rate": rate, "bugs": sorted(bugs), "config": cfg.to_dict(),
            "workers": workers, "target": target}
    return summarize(results, dur, meta), results


def summarize(results: list[RunResult], duration: float, meta: dict, max_failures: int = 200) -> dict:
    failed = [r for r in results if not r.passed]
    by_inv = Counter(r.invariant for r in failed)
    visits, reasons, tcounts = Counter(), Counter(), Counter()
    for r in results:
        visits.update(r.state_visits)
        reasons.update(r.reasons)
        tcounts.update(r.transitions)
    covered = sorted(tcounts)
    ratios = [r.original_length / max(1, len(r.minimal_trace)) for r in failed]
    return {
        **meta,
        "total": len(results), "passed": len(results) - len(failed), "failed": len(failed),
        "duration_s": round(duration, 3),
        "runs_per_s": round(len(results) / duration, 1) if duration else None,
        "stream_hash": hashlib.sha256("".join(r.stream_hash for r in results).encode()).hexdigest()[:16],
        "violations_by_invariant": dict(by_inv),
        "state_visits": dict(visits), "outcomes": dict(reasons),
        "transition_counts": dict(tcounts),
        "transition_coverage": {"covered": len(covered), "total": len(ALLOWED_EDGES),
                                "missing": sorted(set(ALLOWED_EDGES) - set(covered))},
        "avg_shrink_ratio": round(sum(ratios) / len(ratios), 1) if ratios else None,
        "failed_seeds": [r.seed for r in failed],
        "failures_truncated": len(failed) > max_failures,
        "failures": [{"seed": r.seed, "invariant": r.invariant, "message": r.message,
                      "original_length": r.original_length, "minimal_length": len(r.minimal_trace),
                      "minimal_trace": r.minimal_trace} for r in failed[:max_failures]],
    }
