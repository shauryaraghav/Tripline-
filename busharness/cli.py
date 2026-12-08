from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .crosscheck import crosscheck
from .fsm import ALL_BUGS, DEEP_BUGS, FSMConfig
from .fuzz import bench_markdown, run_bench, run_guided, run_random
from .generator import PROFILES, generate
from .replay import load_replay, replay, save_replay
from .report import record_history, write_json, write_junit
from .runner import run_campaign
from .selftest import selftest
from .traceview import export_html


def cmd_run(a) -> int:
    summary, results = run_campaign(
        seeds=a.seeds, start_seed=a.start_seed, events=a.events, profile=a.profile,
        fault_rate=a.fault_rate, bugs=tuple(a.inject_bug), max_retries=a.max_retries,
        workers=a.workers, target=a.target)
    out = Path(a.out)
    cfg = FSMConfig(**summary["config"])
    failed = [r for r in results if not r.passed]
    saved = failed[: a.max_replays]
    for r in saved:
        save_replay(out / f"replay_seed{r.seed}.json", seed=r.seed, n_events=a.events,
                    fault_rate=summary["fault_rate"], profile=a.profile, target=a.target,
                    bugs=a.inject_bug, cfg=cfg,
                    violation={"invariant": r.invariant, "message": r.message},
                    original_length=r.original_length, minimal_trace=r.minimal_trace)
    write_json(Path(a.json) if a.json else out / "report.json", summary)
    write_junit(Path(a.junit) if a.junit else out / "junit.xml", results, summary["duration_s"], str(out))
    html = Path(a.html) if a.html else out / "dashboard.html"
    export_html(summary, html)
    if a.db:
        record_history(Path(a.db), results, {k: summary[k] for k in ("profile", "bugs", "fault_rate")})
    cov = summary["transition_coverage"]
    print(f"{summary['total']} runs | {summary['passed']} passed | {summary['failed']} failed | "
          f"{summary['duration_s']:.2f}s ({summary['runs_per_s']}/s) | transition coverage "
          f"{cov['covered']}/{cov['total']} | profile {a.profile}")
    for inv, n in sorted(summary["violations_by_invariant"].items()):
        print(f"  {inv}: {n}")
    for r in saved[:5]:
        print(f"  FAIL seed={r.seed} {r.invariant}: {r.message} "
              f"(shrunk {r.original_length} -> {len(r.minimal_trace)} events)")
        print(f"       replay: python -m busharness replay {out / f'replay_seed{r.seed}.json'}")
    print(f"dashboard: {html}   (live UI: busharness dashboard)")
    return 1 if failed else 0


def cmd_replay(a) -> int:
    data = load_replay(Path(a.file))
    try:
        ok, out = replay(data, regenerate=a.regen)
    except ValueError as e:
        print(e)
        return 2
    rows = out.log if (a.verbose or not a.regen) else out.log[-10:]
    for row in rows:
        print(f"{row['i']:>4} {json.dumps(row['event']):<80} -> {row['state']:<15} "
              f"{'ok' if row['accepted'] else row['reason']}")
    v = out.violation
    if ok:
        print(f"REPRODUCED: {v.invariant} at event {v.index}: {v.message}")
        return 0
    print(f"NOT REPRODUCED (expected {data['invariant']}, got {v.invariant if v else 'no violation'})")
    return 1


def cmd_fuzz(a) -> int:
    fn = run_guided if a.strategy == "guided" else run_random
    cfg = FSMConfig(max_retries=a.max_retries)
    rep = fn(a.budget, bugs=tuple(a.inject_bug), cfg=cfg, target=a.target, seed=a.seed,
             n_events=a.events, profile=a.profile)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for f in rep.findings:
        save_replay(out / f"replay_fuzz_{f.invariant}.json", seed=-1, n_events=a.events, fault_rate=0.0,
                    profile=a.profile, target=a.target, bugs=a.inject_bug, cfg=cfg,
                    violation={"invariant": f.invariant, "message": f.message},
                    original_length=f.original_length, minimal_trace=f.minimal_trace)
    write_json(out / "fuzz_report.json", rep.to_dict())
    print(f"{rep.strategy}: {rep.execs} execs in {rep.seconds:.1f}s | {rep.features} behaviour features | "
          f"corpus {rep.corpus} | first violation at exec {rep.first_violation_exec}")
    for f in rep.findings:
        print(f"  FOUND {f.invariant} at exec {f.exec_no}: {f.message} "
              f"(shrunk {f.original_length} -> {len(f.minimal_trace)} events)")
        print(f"       replay: python -m busharness replay {out / f'replay_fuzz_{f.invariant}.json'}")
    return 1 if rep.findings else 0


def cmd_bench(a) -> int:
    bugs = a.bug or sorted(DEEP_BUGS) + ["unbounded_retries"]
    res = run_bench(bugs, trials=a.trials, budget=a.budget, n_events=a.events, target=a.target,
                    profile=a.profile)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    write_json(out / "bench.json", res)
    md = bench_markdown(res)
    (out / "bench.md").write_text(md + "\n")
    print(md)
    return 0


def cmd_crosscheck(a) -> int:
    n, steps, div, small = crosscheck(a.target, range(a.start_seed, a.start_seed + a.seeds), a.events,
                                      a.profile, tuple(a.inject_bug), FSMConfig(max_retries=a.max_retries))
    if div is None:
        print(f"crosscheck OK: {n} streams, {steps} steps, python reference == {a.target}")
        return 0
    print(f"DIVERGENCE after {n} streams: {div}")
    print("minimal repro:", json.dumps([e.to_dict() for e in small]))
    return 1


def cmd_generate(a) -> int:
    print(json.dumps([e.to_dict() for e in generate(a.seed, a.events, a.fault_rate, a.profile)]))
    return 0


def cmd_report(a) -> int:
    summary = json.loads(Path(a.report).read_text())
    export_html(summary, Path(a.html))
    print(f"wrote {a.html}")
    return 0


def cmd_selftest(a) -> int:
    res = selftest(a.seeds, a.events, a.target)
    print(f"baseline (clean FSM, {res['seeds']} seeds): {'OK' if res['baseline']['ok'] else 'FAILED'}   "
          f"deterministic: {'OK' if res['deterministic'] else 'FAILED'}")
    print(f"{'bug':<20}{'detected':<10}{'rate':<8}{'first seed':<12}{'smallest':<10}{'median'}")
    for r in res["bugs"]:
        print(f"{r['bug']:<20}{'yes' if r['detected'] else 'NO':<10}{r['detection_rate']:<8}"
              f"{str(r['first_seed']):<12}{str(r['smallest_repro']):<10}{r['median_repro']}")
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "selftest.json").write_text(json.dumps(res, indent=2))
    print("SELFTEST", "PASSED" if res["ok"] else "FAILED")
    return 0 if res["ok"] else 1


def cmd_dashboard(a) -> int:
    from .dashboard.server import serve
    serve(a.host, a.port, a.data, a.target, not a.no_browser)
    return 0


def _scenario(argv) -> dict:
    argv = list(sys.argv[1:] if argv is None else argv)
    for i, x in enumerate(argv):
        path = argv[i + 1] if x == "--scenario" and i + 1 < len(argv) else (
            x.split("=", 1)[1] if x.startswith("--scenario=") else None)
        if path:
            return json.loads(Path(path).read_text())
    return {}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="busharness",
                                description="Deterministic bus/telemetry state-machine & invariant test harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run a batch of seeded simulations")
    r.add_argument("--scenario", help="JSON file of default options (CLI flags override)")
    r.add_argument("--seeds", type=int, default=1000)
    r.add_argument("--start-seed", type=int, default=0)
    r.add_argument("--events", type=int, default=200)
    r.add_argument("--profile", choices=sorted(PROFILES), default="normal")
    r.add_argument("--fault-rate", type=float, default=None, help="override the profile's rate")
    r.add_argument("--max-retries", type=int, default=3)
    r.add_argument("--workers", type=int, default=1, help="0 = all cores")
    r.add_argument("--inject-bug", action="append", default=[], choices=sorted(ALL_BUGS))
    r.add_argument("--target", help="package.module:Factory (default: built-in FSM)")
    r.add_argument("--out", default="artifacts")
    r.add_argument("--json")
    r.add_argument("--junit")
    r.add_argument("--html", help="static dashboard path (default: <out>/dashboard.html)")
    r.add_argument("--db")
    r.add_argument("--max-replays", type=int, default=25)
    sc = _scenario(argv)
    unknown = set(sc) - {a.dest for a in r._actions}
    if unknown:
        p.error(f"unknown scenario keys: {sorted(unknown)}")
    r.set_defaults(fn=cmd_run, **sc)

    rp = sub.add_parser("replay", help="replay a saved failure (exit 0 = reproduced)")
    rp.add_argument("file")
    rp.add_argument("--regen", action="store_true", help="regenerate full stream from the seed")
    rp.add_argument("--verbose", action="store_true")
    rp.set_defaults(fn=cmd_replay)

    fz = sub.add_parser("fuzz", help="coverage-guided (or random-baseline) fuzzing; exit 1 if it finds a violation")
    fz.add_argument("--strategy", choices=("guided", "random"), default="guided")
    fz.add_argument("--budget", type=int, default=5000, help="number of executions (streams)")
    fz.add_argument("--seed", type=int, default=0)
    fz.add_argument("--events", type=int, default=200)
    fz.add_argument("--profile", choices=sorted(PROFILES), default="normal")
    fz.add_argument("--max-retries", type=int, default=3)
    fz.add_argument("--inject-bug", action="append", default=[], choices=sorted(ALL_BUGS))
    fz.add_argument("--target")
    fz.add_argument("--out", default="artifacts/fuzz")
    fz.set_defaults(fn=cmd_fuzz)

    bn = sub.add_parser("bench", help="random vs coverage-guided: executions needed to find each injected bug")
    bn.add_argument("--bug", action="append", choices=sorted(ALL_BUGS), help="repeatable (default: deep bugs)")
    bn.add_argument("--trials", type=int, default=8)
    bn.add_argument("--budget", type=int, default=3000)
    bn.add_argument("--events", type=int, default=200)
    bn.add_argument("--profile", choices=sorted(PROFILES), default="normal")
    bn.add_argument("--target")
    bn.add_argument("--out", default="artifacts/bench")
    bn.set_defaults(fn=cmd_bench)

    cc = sub.add_parser("crosscheck", help="lockstep-compare the Python reference with a target (default: C device)")
    cc.add_argument("--target", default="busharness.native:NativeDevice")
    cc.add_argument("--seeds", type=int, default=500)
    cc.add_argument("--start-seed", type=int, default=0)
    cc.add_argument("--events", type=int, default=200)
    cc.add_argument("--profile", choices=sorted(PROFILES), default="hostile")
    cc.add_argument("--max-retries", type=int, default=3)
    cc.add_argument("--inject-bug", action="append", default=[], choices=sorted(ALL_BUGS))
    cc.set_defaults(fn=cmd_crosscheck)

    g = sub.add_parser("generate", help="dump a seeded event stream as JSON")
    g.add_argument("--seed", type=int, required=True)
    g.add_argument("--events", type=int, default=50)
    g.add_argument("--profile", choices=sorted(PROFILES), default="normal")
    g.add_argument("--fault-rate", type=float, default=None)
    g.set_defaults(fn=cmd_generate)

    rr = sub.add_parser("report", help="turn a report.json into a static HTML dashboard")
    rr.add_argument("report")
    rr.add_argument("--html", default="dashboard.html")
    rr.set_defaults(fn=cmd_report)

    st = sub.add_parser("selftest", help="verify the harness catches every known bug (exit 1 if not)")
    st.add_argument("--seeds", type=int, default=300)
    st.add_argument("--events", type=int, default=200)
    st.add_argument("--target")
    st.add_argument("--out", default="artifacts")
    st.set_defaults(fn=cmd_selftest)

    d = sub.add_parser("dashboard", help="live web dashboard: configure, run, inspect, replay")
    d.add_argument("--host", default="127.0.0.1")
    d.add_argument("--port", type=int, default=8765)
    d.add_argument("--data", default="busharness-data")
    d.add_argument("--target")
    d.add_argument("--no-browser", action="store_true")
    d.set_defaults(fn=cmd_dashboard)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
