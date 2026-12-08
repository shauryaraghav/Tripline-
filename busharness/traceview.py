"""Step logs for the dashboard + self-contained static HTML export."""
from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .engine import run_events
from .events import Event
from .fsm import BUGS, FSMConfig, State
from .generator import PROFILES
from .invariants import ALLOWED_EDGES, INVARIANTS
from .generator import generate

STATIC = Path(__file__).parent / "dashboard" / "static" / "index.html"


def meta_info(target: str | None = None) -> dict:
    return {"version": __version__, "bugs": BUGS,
            "profiles": {k: v["fault_rate"] for k, v in PROFILES.items()},
            "invariants": list(INVARIANTS), "edges": ALLOWED_EDGES,
            "states": [s.value for s in State], "target": target}


def trace_for(summary: dict, seed: int, mode: str = "min") -> dict:
    f = next((x for x in summary["failures"] if x["seed"] == seed), None)
    if f is None:
        raise KeyError(f"no stored failure for seed {seed}")
    if mode == "min":
        events = [Event.from_dict(d) for d in f["minimal_trace"]]
    elif mode == "full":
        events = generate(seed, summary["events_per_run"], summary["fault_rate"], summary["profile"])
    else:
        raise ValueError("mode must be 'min' or 'full'")
    out = run_events(events, summary["bugs"], FSMConfig(**summary["config"]), trace=True,
                     target=summary.get("target"))
    return {"seed": seed, "mode": mode, "log": out.log,
            "violation": out.violation.to_dict() if out.violation else None}


def export_html(summary: dict, path: Path, max_logs: int = 40) -> None:
    """One self-contained file: open it in any browser, attach it to a CI run."""
    logs = {str(f["seed"]): trace_for(summary, f["seed"], "min") for f in summary["failures"][:max_logs]}
    payload = json.dumps({"summary": summary, "logs": logs, "meta": meta_info(summary.get("target"))})
    payload = payload.replace("</", "<\\/")
    html = STATIC.read_text(encoding="utf-8").replace("/*__EMBED__*/", f"window.__EMBED__={payload};")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
