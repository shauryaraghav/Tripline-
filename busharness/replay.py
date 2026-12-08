"""Replay files: seed + config + minimal trace. One command reproduces the failure."""
from __future__ import annotations

import json
from pathlib import Path

from .engine import run_events
from .events import Event
from .fsm import FSMConfig
from .generator import generate

VERSION = 1


def save_replay(path: Path, *, seed: int, n_events: int, fault_rate: float, profile: str = "normal",
                target: str | None = None, bugs, cfg: FSMConfig, violation: dict,
                original_length: int, minimal_trace: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"version": VERSION, "seed": seed, "n_events": n_events, "fault_rate": fault_rate,
            "profile": profile, "target": target, "bugs": sorted(bugs), "config": cfg.to_dict(),
            "invariant": violation["invariant"], "message": violation["message"],
            "original_length": original_length, "minimal_trace": minimal_trace}
    path.write_text(json.dumps(data, indent=2) + "\n")


def load_replay(path: Path) -> dict:
    data = json.loads(Path(path).read_text())
    if data.get("version") != VERSION:
        raise ValueError(f"unsupported replay version {data.get('version')}")
    return data


def replay(data: dict, regenerate: bool = False):
    """Returns (reproduced, outcome). regenerate=True re-derives the full stream from the seed."""
    cfg = FSMConfig(**data["config"])
    if regenerate:
        if data["seed"] < 0:
            raise ValueError("this replay came from `busharness fuzz`: there is no seed stream to regenerate")
        events = generate(data["seed"], data["n_events"], data["fault_rate"], data.get("profile", "normal"))
    else:
        events = [Event.from_dict(d) for d in data["minimal_trace"]]
    out = run_events(events, data["bugs"], cfg, trace=True, target=data.get("target"))
    ok = out.violation is not None and out.violation.invariant == data["invariant"]
    return ok, out
