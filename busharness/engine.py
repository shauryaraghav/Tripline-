"""Run an event sequence through the target, checking invariants after every event."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from .events import Event, FRAME, COMMAND
from .fsm import FSMConfig
from .invariants import InvariantChecker, Violation
from .target import load_factory


@dataclass
class Outcome:
    violation: Violation | None
    transitions: Counter = field(default_factory=Counter)
    state_visits: Counter = field(default_factory=Counter)
    reasons: Counter = field(default_factory=Counter)  # FRAME/COMMAND outcomes
    log: list[dict] = field(default_factory=list)      # filled only when trace=True


def run_events(events: Iterable[Event], bugs=(), cfg: FSMConfig | None = None,
               trace: bool = False, target: str | None = None) -> Outcome:
    cfg = cfg or FSMConfig()
    fsm = load_factory(target)(cfg, tuple(bugs))
    chk = InvariantChecker(cfg)
    out = Outcome(None)
    for i, ev in enumerate(events):
        res = fsm.step(ev)
        if res.prev != res.new:
            out.transitions[f"{res.prev.value}->{res.new.value}"] += 1
        out.state_visits[res.new.value] += 1
        if ev.kind in (FRAME, COMMAND):
            out.reasons[res.reason] += 1
        if trace:
            row = {"i": i, "event": ev.to_dict(), "accepted": res.accepted, "reason": res.reason,
                   "prev": res.prev.value, "state": res.new.value, "retries": fsm.retries}
            if ev.kind == FRAME:
                row["crc_ok"] = ev.crc_ok()
            out.log.append(row)
        v = chk.check(i, ev, res, fsm)
        if v:
            out.violation = v
            break
    return out
