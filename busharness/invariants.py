"""Reference invariant checker. Independent of the FSM's internals: it keeps its
own model of the session sequence number and recomputes checksums itself."""
from __future__ import annotations

from dataclasses import dataclass, asdict

from .events import Event, FRAME
from .fsm import DeviceFSM, FSMConfig, State, StepResult

S = State
ALLOWED = {
    (S.DISCONNECTED, S.HANDSHAKE),
    (S.HANDSHAKE, S.IDLE), (S.HANDSHAKE, S.DISCONNECTED),
    (S.IDLE, S.ACTIVE), (S.IDLE, S.FAULT_RECOVERY), (S.IDLE, S.DISCONNECTED),
    (S.ACTIVE, S.IDLE), (S.ACTIVE, S.FAULT_RECOVERY), (S.ACTIVE, S.DISCONNECTED),
    (S.FAULT_RECOVERY, S.IDLE), (S.FAULT_RECOVERY, S.DISCONNECTED),
} | {(s, s) for s in State}

ALLOWED_EDGES = sorted(f"{a.value}->{b.value}" for a, b in ALLOWED if a != b)

INVARIANTS = (
    "no_bad_frame_accepted", "no_frame_when_disconnected", "no_stale_frame_accepted",
    "valid_transition", "bounded_retries", "monotonic_seq", "timeout_enforced", "watchdog_enforced",
)


@dataclass(frozen=True)
class Violation:
    invariant: str
    index: int
    message: str
    state: str
    event: dict

    def to_dict(self) -> dict:
        return asdict(self)


class InvariantChecker:
    def __init__(self, cfg: FSMConfig):
        self.cfg = cfg
        self.session_last_seq: int | None = None

    def check(self, index: int, ev: Event, res: StepResult, fsm: DeviceFSM) -> Violation | None:
        def v(name: str, msg: str) -> Violation:
            return Violation(name, index, msg, fsm.state.value, ev.to_dict())

        if ev.kind == FRAME and res.accepted:
            if not ev.crc_ok():
                return v("no_bad_frame_accepted", f"frame seq={ev.seq} with bad checksum was accepted")
            if res.prev is State.DISCONNECTED:
                return v("no_frame_when_disconnected", f"frame seq={ev.seq} accepted while DISCONNECTED")
            if self.session_last_seq is not None and ev.seq <= self.session_last_seq:
                return v("no_stale_frame_accepted",
                         f"frame seq={ev.seq} accepted but last accepted seq={self.session_last_seq}")
        if (res.prev, res.new) not in ALLOWED:
            return v("valid_transition", f"illegal transition {res.prev.value}->{res.new.value}")
        if fsm.retries > self.cfg.max_retries:
            return v("bounded_retries", f"retries={fsm.retries} exceeds max {self.cfg.max_retries}")
        if ((fsm.state is S.HANDSHAKE and fsm.timer_ms >= self.cfg.handshake_timeout_ms) or
                (fsm.state is S.FAULT_RECOVERY and fsm.timer_ms >= self.cfg.recovery_timeout_ms)):
            return v("timeout_enforced", f"{fsm.state.value} timer {fsm.timer_ms}ms passed its timeout unhandled")
        if fsm.state is S.ACTIVE and fsm.idle_ms >= self.cfg.watchdog_ms:
            return v("watchdog_enforced", f"ACTIVE idle {fsm.idle_ms}ms >= watchdog {self.cfg.watchdog_ms}ms")
        # update reference model
        if res.new in (S.DISCONNECTED, S.HANDSHAKE):
            self.session_last_seq = None
        if ev.kind == FRAME and res.accepted:
            self.session_last_seq = ev.seq
        if (fsm.last_seq is not None and self.session_last_seq is not None
                and fsm.last_seq < self.session_last_seq):
            return v("monotonic_seq", f"device last_seq={fsm.last_seq} regressed below {self.session_last_seq}")
        return None
