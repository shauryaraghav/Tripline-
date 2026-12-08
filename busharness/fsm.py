"""Device/link state machine under test, with optional injectable bugs."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from enum import Enum

from .events import Event, FRAME, COMMAND, TICK, LINK_UP, LINK_DOWN

BUGS = {
    "accept_bad_crc": "frames with bad checksums are processed instead of dropped",
    "accept_stale_seq": "stale/duplicate sequence IDs are accepted",
    "unbounded_retries": "retry counter never trips the disconnect",
    "bad_transition": "START command accepted during HANDSHAKE (skips IDLE)",
    "ignore_watchdog": "ACTIVE watchdog timeout is never enforced",
}

# "Deep" bugs: only trigger on rare, precise conditions. Excluded from selftest (random streams are not
# expected to find them reliably); used by `busharness bench` to compare random vs coverage-guided fuzzing.
DEEP_BUGS = {
    "hs_timeout_off_by_one": "HANDSHAKE timeout uses '>' instead of '>=' (fails only when timer == timeout exactly)",
    "watchdog_off_by_one": "ACTIVE watchdog uses '>' instead of '>=' (fails only when idle == watchdog exactly)",
    "fault_seq_not_recorded": "3rd+ FAULT frame in one session does not record its sequence number",
}
ALL_BUGS = {**BUGS, **DEEP_BUGS}
FAULT_SEQ_BUG_AT = 8  # the Nth FAULT frame of a session is where fault_seq_not_recorded starts to bite (C: device.h)


class State(str, Enum):
    DISCONNECTED = "DISCONNECTED"
    HANDSHAKE = "HANDSHAKE"
    IDLE = "IDLE"
    ACTIVE = "ACTIVE"
    FAULT_RECOVERY = "FAULT_RECOVERY"


@dataclass(frozen=True)
class FSMConfig:
    max_retries: int = 3
    handshake_timeout_ms: int = 100
    watchdog_ms: int = 250
    recovery_timeout_ms: int = 200

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class StepResult:
    accepted: bool
    reason: str
    prev: State
    new: State


class DeviceFSM:
    def __init__(self, cfg: FSMConfig | None = None, bugs=()):
        self.cfg = cfg or FSMConfig()
        self.bugs = frozenset(bugs)
        unknown = self.bugs - set(ALL_BUGS)
        if unknown:
            raise ValueError(f"unknown bugs: {sorted(unknown)}")
        self.state = State.DISCONNECTED
        self.retries = 0
        self.timer_ms = 0
        self.idle_ms = 0
        self.last_seq: int | None = None
        self.fault_count = 0

    # -- helpers
    def _enter(self, s: State) -> None:
        self.state = s
        self.timer_ms = 0
        self.idle_ms = 0
        self.retries = 0
        if s in (State.DISCONNECTED, State.HANDSHAKE):
            self.last_seq = None
            self.fault_count = 0

    def _retry(self) -> None:
        if self.retries >= self.cfg.max_retries and "unbounded_retries" not in self.bugs:
            self._enter(State.DISCONNECTED)
        else:
            self.retries += 1
            self.timer_ms = 0

    # -- event handlers
    def step(self, ev: Event) -> StepResult:
        prev = self.state
        accepted, reason = True, "ok"
        if ev.kind == LINK_UP:
            if self.state is State.DISCONNECTED:
                self._enter(State.HANDSHAKE)
            else:
                accepted, reason = False, "REJECT_STATE"
        elif ev.kind == LINK_DOWN:
            self._enter(State.DISCONNECTED)
        elif ev.kind == TICK:
            self._tick(ev.dt)
        elif ev.kind == FRAME:
            accepted, reason = self._frame(ev)
        elif ev.kind == COMMAND:
            accepted, reason = self._command(ev)
        else:
            raise ValueError(f"unknown event kind {ev.kind!r}")
        return StepResult(accepted, reason, prev, self.state)

    def _tick(self, dt: int) -> None:
        s = self.state
        if s is State.HANDSHAKE:
            self.timer_ms += dt
            limit = self.cfg.handshake_timeout_ms
            if (self.timer_ms > limit) if "hs_timeout_off_by_one" in self.bugs else (self.timer_ms >= limit):
                self._retry()
        elif s is State.FAULT_RECOVERY:
            self.timer_ms += dt
            if self.timer_ms >= self.cfg.recovery_timeout_ms:
                self._retry()
        elif s is State.ACTIVE:
            self.idle_ms += dt
            limit = self.cfg.watchdog_ms
            hit = (self.idle_ms > limit) if "watchdog_off_by_one" in self.bugs else (self.idle_ms >= limit)
            if hit and "ignore_watchdog" not in self.bugs:
                self._enter(State.FAULT_RECOVERY)

    def _frame(self, ev: Event) -> tuple[bool, str]:
        if not ev.crc_ok() and "accept_bad_crc" not in self.bugs:
            return False, "REJECT_CRC"
        if self.state is State.DISCONNECTED:
            return False, "REJECT_STATE"
        stale = self.last_seq is not None and ev.seq <= self.last_seq
        if stale and "accept_stale_seq" not in self.bugs:
            return False, "REJECT_STALE"
        s = self.state
        if ev.ftype == "HELLO_ACK":
            if s is not State.HANDSHAKE:
                return False, "REJECT_STATE"
            self._enter(State.IDLE)
            self.last_seq = ev.seq
        elif ev.ftype == "TELEM":
            if s not in (State.IDLE, State.ACTIVE):
                return False, "REJECT_STATE"
            self.last_seq = ev.seq
            self.idle_ms = 0
        elif ev.ftype == "FAULT":
            if s not in (State.IDLE, State.ACTIVE):
                return False, "REJECT_STATE"
            self._enter(State.FAULT_RECOVERY)
            self.fault_count += 1
            if not ("fault_seq_not_recorded" in self.bugs and self.fault_count >= FAULT_SEQ_BUG_AT):
                self.last_seq = ev.seq
        else:
            return False, "REJECT_TYPE"
        return True, "ok"

    def _command(self, ev: Event) -> tuple[bool, str]:
        s, c = self.state, ev.cmd
        if c == "START" and s is State.IDLE:
            self._enter(State.ACTIVE)
        elif c == "START" and s is State.HANDSHAKE and "bad_transition" in self.bugs:
            self._enter(State.ACTIVE)
        elif c == "STOP" and s is State.ACTIVE:
            self._enter(State.IDLE)
        elif c == "RESET" and s is State.FAULT_RECOVERY:
            self._enter(State.IDLE)
        else:
            return False, "REJECT_CMD"
        return True, "ok"
