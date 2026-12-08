"""C device-under-test, driven through ctypes.

    busharness run --target busharness.native:NativeDevice

The C sources (device.c/device.h) compile on first use with the system C compiler and are cached by
content hash. To test your own firmware library instead, implement the same ABI (see device.h) and set
BUSHARNESS_NATIVE_LIB=/path/to/lib.so. Set CC to choose the compiler.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ..events import COMMAND, FRAME, LINK_DOWN, LINK_UP, TICK, Event
from ..fsm import ALL_BUGS, FAULT_SEQ_BUG_AT, FSMConfig, State, StepResult

_HERE = Path(__file__).resolve().parent
ABI_VERSION = 1

_KINDS = {LINK_UP: 0, LINK_DOWN: 1, FRAME: 2, COMMAND: 3, TICK: 4}
_STATES = (State.DISCONNECTED, State.HANDSHAKE, State.IDLE, State.ACTIVE, State.FAULT_RECOVERY)
_REASONS = ("ok", "REJECT_STATE", "REJECT_CRC", "REJECT_STALE", "REJECT_TYPE", "REJECT_CMD")
# bit i of the C bug mask; must match the enum in device.h
_BUG_BITS = ("accept_bad_crc", "accept_stale_seq", "unbounded_retries", "bad_transition",
             "ignore_watchdog", "hs_timeout_off_by_one", "watchdog_off_by_one", "fault_seq_not_recorded")
assert set(_BUG_BITS) == set(ALL_BUGS), "native bug table out of sync with fsm.ALL_BUGS"
assert FAULT_SEQ_BUG_AT == 8, "fsm.FAULT_SEQ_BUG_AT must match BH_FAULT_SEQ_BUG_AT in device.h"

_U32_MAX = 0xFFFFFFFF


class _Config(ctypes.Structure):
    _fields_ = [("max_retries", ctypes.c_uint32), ("handshake_timeout_ms", ctypes.c_uint32),
                ("watchdog_ms", ctypes.c_uint32), ("recovery_timeout_ms", ctypes.c_uint32)]


class _Device(ctypes.Structure):
    _fields_ = [("cfg", _Config), ("bugs", ctypes.c_uint32), ("retries", ctypes.c_uint32),
                ("timer_ms", ctypes.c_uint32), ("idle_ms", ctypes.c_uint32),
                ("last_seq", ctypes.c_uint32), ("fault_count", ctypes.c_uint32),
                ("state", ctypes.c_uint8), ("has_last_seq", ctypes.c_uint8)]


class _Event(ctypes.Structure):
    _fields_ = [("seq", ctypes.c_uint32), ("crc", ctypes.c_uint32), ("dt_ms", ctypes.c_uint32),
                ("ftype", ctypes.c_char_p), ("cmd", ctypes.c_char_p), ("payload", ctypes.c_char_p),
                ("payload_len", ctypes.c_uint32), ("kind", ctypes.c_uint8)]


class _Result(ctypes.Structure):
    _fields_ = [("accepted", ctypes.c_uint8), ("reason", ctypes.c_uint8),
                ("prev", ctypes.c_uint8), ("next", ctypes.c_uint8)]


def _suffix() -> str:
    return ".dll" if sys.platform == "win32" else ".dylib" if sys.platform == "darwin" else ".so"


def build(force: bool = False, extra_flags: tuple[str, ...] = ()) -> Path:
    """Compile device.c into a shared library (cached by source hash + flags) and return its path."""
    src, hdr = _HERE / "device.c", _HERE / "device.h"
    flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror", *extra_flags]
    digest = hashlib.sha256(src.read_bytes() + hdr.read_bytes() + " ".join(flags).encode()).hexdigest()[:12]
    cache = Path(os.environ.get("BUSHARNESS_CACHE") or Path(tempfile.gettempdir()) / "busharness-native")
    out = cache / f"libbusdevice-{digest}{_suffix()}"
    if out.exists() and not force:
        return out
    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise RuntimeError("no C compiler found (install gcc/clang, set CC, or set BUSHARNESS_NATIVE_LIB "
                           "to a prebuilt library)")
    cache.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + f".{os.getpid()}.tmp")
    cmd = [cc, *flags, "-shared", *([] if sys.platform == "win32" else ["-fPIC"]), "-o", str(tmp), str(src)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"compiling device.c failed:\n{' '.join(cmd)}\n{proc.stderr}")
    os.replace(tmp, out)
    return out


_lib_cache: ctypes.CDLL | None = None


def _lib() -> ctypes.CDLL:
    global _lib_cache
    if _lib_cache is not None:
        return _lib_cache
    path = os.environ.get("BUSHARNESS_NATIVE_LIB") or str(build())
    lib = ctypes.CDLL(path)
    lib.bh_abi_version.restype = ctypes.c_uint32
    lib.bh_device_size.restype = ctypes.c_size_t
    lib.bh_event_size.restype = ctypes.c_size_t
    lib.bh_init.argtypes = [ctypes.POINTER(_Device), ctypes.POINTER(_Config), ctypes.c_uint32]
    lib.bh_init.restype = None
    lib.bh_step.argtypes = [ctypes.POINTER(_Device), ctypes.POINTER(_Event), ctypes.POINTER(_Result)]
    lib.bh_step.restype = None
    if lib.bh_abi_version() != ABI_VERSION:
        raise RuntimeError(f"{path}: ABI {lib.bh_abi_version()} != expected {ABI_VERSION}")
    if lib.bh_device_size() != ctypes.sizeof(_Device) or lib.bh_event_size() != ctypes.sizeof(_Event):
        raise RuntimeError(f"{path}: struct layout differs from the ctypes mirror (header changed?)")
    _lib_cache = lib
    return lib


class NativeDevice:
    """Same interface as busharness.fsm.DeviceFSM, backed by the C implementation."""

    def __init__(self, cfg: FSMConfig | None = None, bugs=()):
        self.cfg = cfg or FSMConfig()
        self.bugs = frozenset(bugs)
        unknown = self.bugs - set(_BUG_BITS)
        if unknown:
            raise ValueError(f"unknown bugs: {sorted(unknown)}")
        for name in ("max_retries", "handshake_timeout_ms", "watchdog_ms", "recovery_timeout_ms"):
            if not 0 <= getattr(self.cfg, name) <= _U32_MAX:
                raise ValueError(f"{name} out of range for the C device")
        self._lib = _lib()
        mask = sum(1 << i for i, b in enumerate(_BUG_BITS) if b in self.bugs)
        c = self.cfg
        cfg_c = _Config(c.max_retries, c.handshake_timeout_ms, c.watchdog_ms, c.recovery_timeout_ms)
        self._dev = _Device()
        self._ev = _Event()
        self._res = _Result()
        self._lib.bh_init(ctypes.byref(self._dev), ctypes.byref(cfg_c), mask)

    # attributes the invariant checker reads
    @property
    def state(self) -> State:
        return _STATES[self._dev.state]

    @property
    def retries(self) -> int:
        return self._dev.retries

    @property
    def timer_ms(self) -> int:
        return self._dev.timer_ms

    @property
    def idle_ms(self) -> int:
        return self._dev.idle_ms

    @property
    def last_seq(self) -> int | None:
        return self._dev.last_seq if self._dev.has_last_seq else None

    def step(self, ev: Event) -> StepResult:
        kind = _KINDS.get(ev.kind)
        if kind is None:
            raise ValueError(f"unknown event kind {ev.kind!r}")
        if not (0 <= ev.seq <= _U32_MAX and 0 <= ev.crc <= _U32_MAX and 0 <= ev.dt <= _U32_MAX):
            raise ValueError(f"event field outside the C device's u32 range: {ev}")
        payload = bytes.fromhex(ev.payload)
        e = self._ev
        e.kind, e.seq, e.crc, e.dt_ms = kind, ev.seq, ev.crc, ev.dt
        e.ftype, e.cmd = ev.ftype.encode(), ev.cmd.encode()
        e.payload, e.payload_len = payload, len(payload)
        self._lib.bh_step(ctypes.byref(self._dev), ctypes.byref(e), ctypes.byref(self._res))
        r = self._res
        return StepResult(bool(r.accepted), _REASONS[r.reason], _STATES[r.prev], _STATES[r.next])
