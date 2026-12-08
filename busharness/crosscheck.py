"""Differential testing: drive the Python reference model and a target in lockstep and flag any
observable difference (result, state, counters). Catches porting bugs that the invariants alone miss."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .events import Event
from .fsm import DeviceFSM, FSMConfig
from .generator import generate
from .minimizer import ddmin
from .target import load_factory

_U32 = 0xFFFFFFFF


@dataclass(frozen=True)
class Divergence:
    index: int
    event: dict
    field: str
    reference: object
    target: object

    def __str__(self) -> str:
        return (f"event {self.index} {self.event}: {self.field} reference={self.reference!r} "
                f"target={self.target!r}")


def _compare(ref, tgt, a, b):
    """First differing observable between reference (ref, a) and target (tgt, b), or None."""
    for name in ("accepted", "reason", "prev", "new"):
        if getattr(a, name) != getattr(b, name):
            return name, getattr(a, name), getattr(b, name)
    for name in ("state", "last_seq"):
        if getattr(ref, name) != getattr(tgt, name):
            return name, getattr(ref, name), getattr(tgt, name)
    for name in ("retries", "timer_ms", "idle_ms"):  # C counters saturate at u32
        x, y = min(getattr(ref, name), _U32), getattr(tgt, name)
        if x != y:
            return name, x, y
    return None


def find_divergence(events: Sequence[Event], target: str, bugs=(), cfg: FSMConfig | None = None):
    cfg = cfg or FSMConfig()
    ref, tgt = DeviceFSM(cfg, tuple(bugs)), load_factory(target)(cfg, tuple(bugs))
    for i, ev in enumerate(events):
        a, b = ref.step(ev), tgt.step(ev)
        diff = _compare(ref, tgt, a, b)
        if diff:
            return Divergence(i, ev.to_dict(), *diff)
    return None


def crosscheck(target: str, seeds=range(500), n_events=200, profile="normal", bugs=(),
               cfg: FSMConfig | None = None, streams=None):
    """Returns (streams_checked, steps, first_divergence|None, minimal_repro). `streams` overrides generation."""
    cfg = cfg or FSMConfig()
    steps = checked = 0
    for k, item in enumerate(streams if streams is not None else seeds):
        events = item if streams is not None else generate(item, n_events, None, profile)
        d = find_divergence(events, target, bugs, cfg)
        checked += 1
        steps += len(events) if d is None else d.index + 1
        if d:
            def fails(seq):
                x = find_divergence(seq, target, bugs, cfg)
                return x is not None and x.field == d.field
            small = ddmin(list(events[: d.index + 1]), fails)
            return checked, steps, find_divergence(small, target, bugs, cfg), small
    return checked, steps, None, []
