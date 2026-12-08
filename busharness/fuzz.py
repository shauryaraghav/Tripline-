"""Coverage-guided fuzzing over event streams, plus the random baseline it is benchmarked against.

Feedback = abstract behaviour features seen so far (state/event/reason edges, retry depth per state,
how close timers get to their thresholds). A mutated stream that reaches any new feature joins the corpus.
Everything is seeded: same (seed, budget, target, bugs) -> same findings.
"""
from __future__ import annotations

import dataclasses
import random
import statistics
import time
from dataclasses import dataclass, field

from .events import (COMMAND, FRAME, FTYPES, LINK_DOWN, LINK_UP, TICK, Event, command, frame, link_down,
                     link_up, tick)
from .fsm import FSMConfig, State
from .generator import generate
from .invariants import InvariantChecker, Violation
from .minimizer import minimize
from .target import load_factory

MAX_LEN = 400
TICK_BASE = (1, 5, 10, 20, 40, 60, 100, 150, 200, 300, 400, 500)
_GAP_BUCKETS = (0, 1, 2, 4, 8, 16, 32, 64, 128)


def _gap_bucket(gap: int) -> int:
    for b in _GAP_BUCKETS:
        if gap <= b:
            return b
    return 999


def _hit_bucket(n: int) -> int:
    return n if n <= 3 else 4 if n < 8 else 8 if n < 16 else 16 if n < 32 else 32


def execute(events, factory, bugs, cfg: FSMConfig):
    """Run one stream. Returns (violation|None, features, index of last executed event, min_gap).

    features: behaviour edges, retry depth, timer-gap buckets, and AFL-style per-stream edge hit-count buckets.
    min_gap: per timed state, the closest any timer got to its threshold (>0), for distance feedback.
    """
    dev, chk, feats = factory(cfg, tuple(bugs)), InvariantChecker(cfg), set()
    hits: dict = {}
    min_gap: dict = {}
    limits = {State.HANDSHAKE: cfg.handshake_timeout_ms, State.FAULT_RECOVERY: cfg.recovery_timeout_ms,
              State.ACTIVE: cfg.watchdog_ms}
    for i, ev in enumerate(events):
        res = dev.step(ev)
        edge = (res.prev.value, f"{ev.kind}:{ev.ftype or ev.cmd}", res.reason, res.new.value)
        feats.add(edge)
        hits[edge] = hits.get(edge, 0) + 1
        feats.add(("retry", dev.state.value, min(dev.retries, cfg.max_retries + 1)))
        if dev.state in limits:
            elapsed = dev.idle_ms if dev.state is State.ACTIVE else dev.timer_ms
            gap = limits[dev.state] - elapsed
            feats.add(("gap", dev.state.value, _gap_bucket(gap)))
            if gap > 0 and gap < min_gap.get(dev.state.value, 1 << 62):
                min_gap[dev.state.value] = gap
        v = chk.check(i, ev, res, dev)
        if v:
            break
    else:
        i = len(events) - 1
        v = None
    feats.update(("hits", e, _hit_bucket(n)) for e, n in hits.items())
    return v, feats, i, min_gap


# ---- mutation -------------------------------------------------------------------------------

def _rand_event(rng: random.Random, seqs: list[int]) -> Event:
    r = rng.random()
    if r < 0.12:
        return link_up()
    if r < 0.18:
        return link_down()
    if r < 0.45:
        return tick(rng.choice(TICK_BASE))
    if r < 0.58:
        return command(rng.choice(("START", "STOP", "RESET")))
    base = rng.choice(seqs) if seqs else rng.randint(0, 1000)
    ev = frame(rng.choice(FTYPES), max(0, base + rng.randint(-2, 3)), rng.randbytes(rng.randint(0, 8)))
    if rng.random() < 0.1:  # stale checksum
        ev = dataclasses.replace(ev, crc=ev.crc ^ (1 << rng.randrange(16)))
    return ev


def _tweak(rng: random.Random, ev: Event) -> Event:
    if ev.kind == TICK:
        return tick(max(1, ev.dt + rng.choice((-20, -5, -2, -1, 1, 2, 5, 20))))
    if ev.kind == FRAME:
        op = rng.randrange(3)
        raw = bytes.fromhex(ev.payload)
        if op == 0:
            return frame(ev.ftype, max(0, ev.seq + rng.choice((-3, -1, 1, 2, 7))), raw)
        if op == 1:
            return frame(rng.choice(FTYPES), ev.seq, raw)
        return frame(ev.ftype, ev.seq, rng.randbytes(rng.randint(0, 8)))
    if ev.kind == COMMAND:
        return command(rng.choice(("START", "STOP", "RESET")))
    return ev


def _repeat_run(rng: random.Random, ev: list[Event]) -> list[Event]:
    """Repeat a short run of events right after itself, giving repeated frames fresh sequence numbers
    (and valid checksums) so the copy is accepted rather than dropped as stale."""
    a = rng.randrange(len(ev))
    b = min(len(ev), a + rng.randint(1, 6))
    top = max([e.seq for e in ev if e.kind == FRAME] or [0])
    copy = []
    for e in ev[a:b]:
        if e.kind == FRAME and e.crc_ok():
            top += 1
            e = frame(e.ftype, top, bytes.fromhex(e.payload))
        copy.append(e)
    return ev[:b] + copy * rng.choice((1, 1, 2, 3)) + ev[b:]


def mutate(rng: random.Random, events: list[Event], donor: list[Event]) -> list[Event]:
    ev = list(events)
    for _ in range(rng.choice((1, 1, 2, 3, 4))):
        n, op = len(ev), rng.randrange(8)
        seqs = [e.seq for e in ev if e.kind == FRAME]
        if op == 0 or n == 0:
            ev.insert(rng.randint(0, n), _rand_event(rng, seqs))
        elif op == 1 and n > 1:
            del ev[rng.randrange(n)]
        elif op == 2 and n > 2:
            a = rng.randrange(n)
            del ev[a:a + rng.randint(1, min(8, n - a))]
        elif op == 3:
            ev = _repeat_run(rng, ev)
        elif op == 4 and n > 1:
            a = rng.randrange(n - 1)
            ev[a], ev[a + 1] = ev[a + 1], ev[a]
        elif op == 5:
            a = rng.randrange(n)
            ev[a] = _tweak(rng, ev[a])
        elif op == 6 and donor:
            ev = ev[:rng.randint(0, n)] + donor[rng.randint(0, len(donor)):]
        else:
            a = rng.randrange(n)
            ev[a:a] = [_rand_event(rng, seqs) for _ in range(rng.randint(2, 6))]
    return ev[:MAX_LEN]


# ---- drivers --------------------------------------------------------------------------------

@dataclass
class Finding:
    invariant: str
    message: str
    exec_no: int
    original_length: int
    minimal_trace: list = field(default_factory=list)


@dataclass
class FuzzReport:
    strategy: str
    execs: int
    seconds: float
    features: int
    corpus: int
    findings: list[Finding]
    first_violation_exec: int | None   # 1-based number of the execution that first violated an invariant

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        return d


def _record(findings, seen, v: Violation, events, idx, exec_no, bugs, cfg, target, minimize_it=True):
    if v.invariant in seen:
        return
    seen.add(v.invariant)
    small = minimize(events, v.invariant, v.index, bugs, cfg, target) if minimize_it else []
    findings.append(Finding(v.invariant, v.message, exec_no, v.index + 1, [e.to_dict() for e in small]))


def run_random(budget: int, bugs=(), cfg=None, target=None, seed=0, n_events=200, profile="normal",
               stop_on_first=False, minimize_findings=True) -> FuzzReport:
    """Baseline: one fresh generator stream per execution (seeds seed, seed+1, ...)."""
    cfg, factory = cfg or FSMConfig(), load_factory(target)
    t0, findings, seen_inv, feats, first = time.perf_counter(), [], set(), set(), None
    n = 0
    for n in range(1, budget + 1):
        events = generate(seed + n - 1, n_events, None, profile)
        v, f, _, _ = execute(events, factory, bugs, cfg)
        feats |= f
        if v:
            first = first or n
            _record(findings, seen_inv, v, events, v.index, n, bugs, cfg, target, minimize_findings)
            if stop_on_first:
                break
    return FuzzReport("random", n, time.perf_counter() - t0, len(feats), 0, findings, first)


def run_guided(budget: int, bugs=(), cfg=None, target=None, seed=0, n_events=200, profile="normal",
               initial=16, stop_on_first=False, minimize_findings=True, progress=None) -> FuzzReport:
    """Coverage-guided mutation fuzzer. The first `initial` executions use generator streams as the seed corpus."""
    cfg, factory = cfg or FSMConfig(), load_factory(target)
    rng = random.Random(seed)
    t0, findings, seen_inv, seen, first = time.perf_counter(), [], set(), set(), None
    corpus: list[list[Event]] = []
    best_gap: dict = {}
    n = 0
    for n in range(1, budget + 1):
        if n <= initial:
            events = generate(seed * 7919 + n - 1, n_events, None, profile)
        else:
            pool = corpus[-24:] if rng.random() < 0.5 else corpus
            events = mutate(rng, rng.choice(pool), rng.choice(corpus))
        v, f, last, gaps = execute(events, factory, bugs, cfg)
        if v:
            first = first or n
            _record(findings, seen_inv, v, events, v.index, n, bugs, cfg, target, minimize_findings)
            if stop_on_first:
                break
        closer = [st for st, g in gaps.items() if g < best_gap.get(st, 1 << 62)]
        if not f <= seen or closer:  # new behaviour, or a timer got closer to a threshold than ever before
            seen |= f
            for st in closer:
                best_gap[st] = gaps[st]
            corpus.append(events[: last + 1])
        if progress and n % 500 == 0:
            progress(n, budget)
    return FuzzReport("guided", n, time.perf_counter() - t0, len(seen), len(corpus), findings, first)


def run_bench(bugs, trials=8, budget=1000, n_events=200, target=None, profile="normal") -> dict:
    """Random vs coverage-guided, same execution budget, per bug. Misses count as `budget` execs."""
    rows = []
    for bug in bugs:
        row = {"bug": bug}
        for strat, fn in (("random", run_random), ("guided", run_guided)):
            execs, secs = [], []
            for t in range(trials):
                r = fn(budget, bugs=(bug,), target=target, seed=1000 * (t + 1), n_events=n_events,
                       profile=profile, stop_on_first=True, minimize_findings=False)
                execs.append(r.first_violation_exec or budget)
                secs.append(r.seconds)
                if r.first_violation_exec is None:
                    execs[-1] = budget
            hits = sum(1 for e in execs if e < budget or False)
            row[strat] = {"found": f"{sum(1 for e in execs if e < budget)}/{trials}",
                          "median_execs": statistics.median(execs),
                          "mean_seconds": round(statistics.mean(secs), 2), "execs": execs}
        rows.append(row)
    return {"trials": trials, "budget": budget, "events": n_events, "profile": profile, "target": target,
            "rows": rows}


def bench_markdown(b: dict) -> str:
    out = [f"Budget {b['budget']} executions x {b['trials']} trials, {b['events']} events/stream, "
           f"profile {b['profile']}. Misses count as the full budget.", "",
           "| bug | random found | random median execs | guided found | guided median execs |",
           "|---|---|---|---|---|"]
    for r in b["rows"]:
        out.append(f"| {r['bug']} | {r['random']['found']} | {r['random']['median_execs']:g} | "
                   f"{r['guided']['found']} | {r['guided']['median_execs']:g} |")
    return "\n".join(out)
