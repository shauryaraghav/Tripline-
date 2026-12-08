import json
import threading
import time
import urllib.request

import pytest

from busharness.cli import main
from busharness.dashboard.server import make_server, parse_run_params
from busharness.engine import run_events
from busharness.events import Event
from busharness.generator import PROFILES, generate
from busharness.runner import run_batch, run_campaign
from busharness.selftest import selftest
from busharness.traceview import export_html, trace_for


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_clean_fsm_passes_every_profile(profile):
    res, _ = run_batch(range(150), 300, profile=profile)
    assert all(r.passed for r in res), [r.message for r in res if not r.passed][:2]


def test_profiles_change_stream_and_are_deterministic():
    assert generate(5, 200, profile="hostile") == generate(5, 200, profile="hostile")
    assert generate(5, 200, profile="clean") != generate(5, 200, profile="hostile")
    bad = lambda evs: sum(e.kind == "FRAME" and not e.crc_ok() for e in evs)
    assert bad(generate(1, 500, profile="clean")) == 0
    assert bad(generate(1, 500, profile="noisy")) > 0


def test_watchdog_bug_caught_and_value_simplified():
    res, _ = run_batch(range(100), 200, bugs=("ignore_watchdog",))
    failed = [r for r in res if not r.passed]
    assert failed and {r.invariant for r in failed} == {"watchdog_enforced"}
    best = min(failed, key=lambda r: len(r.minimal_trace))
    assert len(best.minimal_trace) == 4
    ticks = [e for e in best.minimal_trace if e["kind"] == "TICK"]
    assert ticks and ticks[-1]["dt"] == 250          # simplified to exactly the watchdog threshold


def test_simplifier_shrinks_tick_values_to_thresholds():
    res, _ = run_batch(range(60), 200, bugs=("unbounded_retries",))
    failed = [r for r in res if not r.passed]
    best = min(failed, key=lambda r: len(r.minimal_trace))
    ticks = [e["dt"] for e in best.minimal_trace if e["kind"] == "TICK"]
    assert ticks and max(ticks) <= 250 and all(d in (1, 10, 50, 100, 150, 200, 250) or d < 100 for d in ticks)


def test_campaign_summary_fields():
    s, results = run_campaign(seeds=40, events=120, bugs=("accept_bad_crc",), chunk=10)
    assert s["total"] == 40 == len(results)
    assert s["failed"] == len(s["failed_seeds"])
    assert sum(s["state_visits"].values()) > 0 and "REJECT_CRC" not in s["outcomes"]  # bug accepts them
    assert s["transition_coverage"]["total"] == 11 and s["stream_hash"]


def test_clean_run_reports_defences_exercised():
    s, _ = run_campaign(seeds=80, events=200, profile="noisy")
    assert s["outcomes"].get("REJECT_CRC", 0) > 0 and s["outcomes"].get("REJECT_STALE", 0) > 0


def test_target_loader_and_custom_target():
    a = run_events(generate(3, 100), target="busharness.fsm:DeviceFSM")
    assert a.violation is None
    with pytest.raises(ValueError):
        run_events([], target="nocolon")


def test_scenario_file_and_html_export(tmp_path):
    sc = tmp_path / "s.json"
    sc.write_text(json.dumps({"seeds": 30, "events": 80, "inject_bug": ["accept_bad_crc"]}))
    out = tmp_path / "o"
    assert main(["run", "--scenario", str(sc), "--out", str(out)]) == 1
    rep = json.loads((out / "report.json").read_text())
    assert rep["total"] == 30 and rep["bugs"] == ["accept_bad_crc"]
    html = (out / "dashboard.html").read_text()
    assert "window.__EMBED__=" in html
    assert main(["report", str(out / "report.json"), "--html", str(tmp_path / "x.html")]) == 0
    bad = tmp_path / "bad.json"
    bad.write_text('{"nonsense": 1}')
    with pytest.raises(SystemExit):
        main(["run", "--scenario", str(bad), "--out", str(out)])


def test_trace_for_modes():
    s, _ = run_campaign(seeds=30, events=150, bugs=("bad_transition",))
    seed = s["failures"][0]["seed"]
    m, f = trace_for(s, seed, "min"), trace_for(s, seed, "full")
    assert m["violation"]["invariant"] == f["violation"]["invariant"] == "valid_transition"
    assert len(m["log"]) <= len(f["log"])


def test_selftest_passes():
    r = selftest(120, 150)
    assert r["ok"] and all(b["detected"] for b in r["bugs"])


def test_param_validation():
    with pytest.raises(ValueError):
        parse_run_params({"seeds": 10**9})
    with pytest.raises(ValueError):
        parse_run_params({"bugs": ["nope"]})
    with pytest.raises(ValueError):
        parse_run_params({"profile": "x"})
    assert parse_run_params({"fault_rate": ""})["fault_rate"] is None


def _req(base, path, method="GET", body=None):
    r = urllib.request.Request(base + path, method=method,
                               data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(r) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if resp.headers["Content-Type"].startswith("application/json") else raw)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_dashboard_api_end_to_end(tmp_path):
    httpd, _ = make_server("127.0.0.1", 0, tmp_path)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        code, page = _req(base, "/")
        assert code == 200 and b"busharness" in page
        code, meta = _req(base, "/api/meta")
        assert code == 200 and "accept_bad_crc" in meta["bugs"] and len(meta["edges"]) == 11
        assert _req(base, "/api/runs") == (200, [])
        assert _req(base, "/api/runs", "POST", {"seeds": 0})[0] == 400
        code, j = _req(base, "/api/runs", "POST", {"seeds": 60, "events": 150, "bugs": ["accept_stale_seq"], "workers": 1})
        assert code == 202
        for _ in range(300):
            code, job = _req(base, "/api/jobs/" + j["job"])
            if job["status"] != "running":
                break
            time.sleep(0.1)
        assert job["status"] == "done", job
        code, runs = _req(base, "/api/runs")
        assert len(runs) == 1 and runs[0]["failed"] > 0
        rid = runs[0]["id"]
        code, summary = _req(base, "/api/runs/" + rid)
        seed = summary["failures"][0]["seed"]
        for mode in ("min", "full"):
            code, tr = _req(base, f"/api/runs/{rid}/trace?seed={seed}&mode={mode}")
            assert code == 200 and tr["violation"]["invariant"] == summary["failures"][0]["invariant"]
        assert _req(base, "/api/runs/../../etc/passwd")[0] == 404
        assert _req(base, "/api/runs/nope")[0] == 404
        assert _req(base, f"/api/runs/{rid}/trace?seed=999999")[0] == 404
        code, j = _req(base, "/api/selftest", "POST", {})
        assert code == 202
        for _ in range(600):
            code, job = _req(base, "/api/jobs/" + j["job"])
            if job["status"] != "running":
                break
            time.sleep(0.1)
        assert job["status"] == "done"
        code, st = _req(base, "/api/selftest")
        assert st["ok"]
        assert _req(base, "/api/runs/" + rid, "DELETE")[0] == 200
        assert _req(base, "/api/runs") == (200, [])
    finally:
        httpd.shutdown()
