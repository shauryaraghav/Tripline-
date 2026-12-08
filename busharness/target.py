"""Pluggable target. A target factory is `factory(cfg: FSMConfig, bugs: tuple) -> obj` where obj has
`step(event) -> StepResult` and the attributes the checker reads: state (State), retries, timer_ms,
idle_ms, last_seq. Select one with `--target package.module:Factory`."""
from __future__ import annotations

import importlib

from .fsm import DeviceFSM


def load_factory(spec: str | None):
    if not spec:
        return DeviceFSM
    mod, sep, attr = spec.partition(":")
    if not sep or not mod or not attr:
        raise ValueError(f"target must look like 'package.module:Factory', got {spec!r}")
    return getattr(importlib.import_module(mod), attr)
