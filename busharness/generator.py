"""Seeded stimulus + fault generator. Same (seed, n, fault_rate, profile) -> identical stream."""
from __future__ import annotations

import dataclasses
import random

from .events import Event, frame, link_down, link_up, tick, command

FAULT_KINDS = ("corrupt", "drop", "reorder", "duplicate", "burst", "delay")
PROFILES = {
    "clean": {"fault_rate": 0.0},
    "normal": {"fault_rate": 0.15},
    "noisy": {"fault_rate": 0.35},
    "hostile": {"fault_rate": 0.6,
                "weights": {"corrupt": 1, "drop": 1, "reorder": 3, "duplicate": 3, "burst": 2, "delay": 3}},
}


def resolve_profile(profile: str = "normal", fault_rate: float | None = None):
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; choose from {sorted(PROFILES)}")
    p = PROFILES[profile]
    rate = p["fault_rate"] if fault_rate is None else float(fault_rate)
    weights = dict.fromkeys(FAULT_KINDS, 1)
    weights.update(p.get("weights", {}))
    return rate, weights


class Generator:
    """Walks an approximate model of the protocol so streams reach deep states,
    then layers faults on top. The model may drift from the real FSM on purpose."""

    WEIGHTS = {
        "down": [("link_up", 8), ("tick", 1), ("telem", 1)],
        "hs": [("ack", 60), ("tick", 25), ("start", 5), ("telem", 5), ("link_down", 5)],
        "idle": [("telem", 50), ("start", 20), ("tick", 15), ("fault", 5), ("link_down", 4),
                 ("ack", 3), ("stop", 3)],
        "active": [("telem", 45), ("tick", 20), ("stop", 8), ("fault", 5), ("link_down", 3),
                   ("long_tick", 12), ("start", 3), ("reset", 4)],
        "fault": [("reset", 25), ("tick", 50), ("telem", 10), ("link_down", 5), ("long_tick", 10)],
    }

    def __init__(self, seed: int, fault_rate: float = 0.15, weights: dict | None = None):
        self.rng = random.Random(seed)
        self.fault_rate = fault_rate
        self.weights = weights or dict.fromkeys(FAULT_KINDS, 1)
        self.phase = "down"
        self.seq = 0

    def _payload(self) -> bytes:
        return self.rng.randbytes(self.rng.randint(0, 8))

    def _next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def _pick(self) -> str:
        if self.phase != "down" and self.rng.random() < 0.02:
            return "link_up"  # spurious link-up while connected
        names, weights = zip(*self.WEIGHTS[self.phase])
        return self.rng.choices(names, weights)[0]

    def _faulty(self, ev: Event) -> list[Event]:
        r = self.rng
        kind = r.choices(FAULT_KINDS, [self.weights[k] for k in FAULT_KINDS])[0]
        if kind == "corrupt":
            return [dataclasses.replace(ev, payload=ev.payload + "ff")]  # crc now stale
        if kind == "drop":
            return []
        if kind == "reorder":
            old = max(0, self.seq - r.randint(1, 3))
            return [frame(ev.ftype, old, bytes.fromhex(ev.payload))]
        if kind == "duplicate":
            return [ev, ev]
        if kind == "burst":
            return [ev] + [frame("TELEM", self._next_seq(), self._payload())
                           for _ in range(r.randint(2, 7))]
        return [tick(r.randint(100, 500)), ev]  # delay

    def next(self) -> list[Event]:
        r, a = self.rng, self._pick()
        if a == "link_up":
            self.phase, self.seq = "hs", r.randint(0, 1000)
            return [link_up()]
        if a == "link_down":
            self.phase = "down"
            return [link_down()]
        if a == "tick":
            return [tick(r.randint(5, 60))]
        if a == "long_tick":
            return [tick(r.randint(100, 400))]
        if a in ("start", "stop", "reset"):
            self.phase = {"start": "active", "stop": "idle", "reset": "idle"}[a]
            return [command(a.upper())]
        ftype = {"ack": "HELLO_ACK", "telem": "TELEM", "fault": "FAULT"}[a]
        ev = frame(ftype, self._next_seq(), self._payload())
        if a == "ack":
            self.phase = "idle"
        elif a == "fault":
            self.phase = "fault"
        if r.random() < self.fault_rate:
            return self._faulty(ev)
        return [ev]

    def run(self, n: int) -> list[Event]:
        out: list[Event] = []
        while len(out) < n:
            out.extend(self.next())
        return out[:n]


def generate(seed: int, n_events: int = 200, fault_rate: float | None = None,
             profile: str = "normal") -> list[Event]:
    rate, weights = resolve_profile(profile, fault_rate)
    return Generator(seed, rate, weights).run(n_events)
