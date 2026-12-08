"""Delta-debugging (ddmin) failure minimizer + value simplification."""
from __future__ import annotations

import dataclasses
from typing import Callable, Sequence

from .engine import run_events
from .events import Event, FRAME, TICK, frame
from .fsm import FSMConfig


def ddmin(items: Sequence, fails: Callable[[Sequence], bool], max_tests: int = 20000) -> list:
    items = list(items)
    n, tests = 2, 0
    while len(items) >= 2:
        size = -(-len(items) // n)
        chunks = [items[i:i + size] for i in range(0, len(items), size)]
        reduced = False
        for c in chunks:  # try each chunk alone
            tests += 1
            if fails(c):
                items, n, reduced = c, 2, True
                break
        if not reduced:
            for i in range(len(chunks)):  # try each complement
                comp = [x for j, c in enumerate(chunks) if j != i for x in c]
                tests += 1
                if comp and fails(comp):
                    items, n, reduced = comp, max(n - 1, 2), True
                    break
        if not reduced:
            if n >= len(items):
                break
            n = min(len(items), n * 2)
        if tests >= max_tests:
            break
    return items


def _variants(e: Event):
    """Simpler versions of one event, simplest first."""
    if e.kind == TICK:
        for d in (1, 10, 50, 100, 150, 200, 250, 300, 400):
            if d < e.dt:
                yield dataclasses.replace(e, dt=d)
    elif e.kind == FRAME and e.payload:
        yield frame(e.ftype, e.seq, b"") if e.crc_ok() else dataclasses.replace(e, payload="")


def simplify(events: Sequence[Event], fails: Callable[[Sequence], bool]) -> list[Event]:
    """Event count is already minimal; shrink the values inside events (tick durations, payloads)."""
    ev = list(events)
    for i in range(len(ev)):
        for cand in _variants(ev[i]):
            trial = ev[:i] + [cand] + ev[i + 1:]
            if fails(trial):
                ev = trial
                break
    return ev


def minimize(events: Sequence[Event], invariant: str, index: int, bugs=(),
             cfg: FSMConfig | None = None, target: str | None = None) -> list[Event]:
    """Shrink to a 1-minimal subsequence that still violates the same invariant, then simplify values."""
    def fails(seq) -> bool:
        v = run_events(seq, bugs, cfg, target=target).violation
        return v is not None and v.invariant == invariant

    prefix = list(events[: index + 1])  # nothing after the failure matters
    return simplify(ddmin(prefix, fails), fails)
