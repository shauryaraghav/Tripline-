import json
import shutil

import pytest

from busharness.cli import main
from busharness.crosscheck import crosscheck, find_divergence
from busharness.events import Event, frame, link_up, tick
from busharness.fsm import ALL_BUGS, DEEP_BUGS, BUGS, DeviceFSM, FSMConfig
from busharness.fuzz import execute, mutate, run_guided, run_random
from busharness.generator import generate
from busharness.selftest import selftest

pytestmark = pytest.mark.skipif(not (shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")),
                                reason="needs a C compiler")
NATIVE = "busharness.native:NativeDevice"


def test_native_matches_reference_clean_and_every_bug():
    for bugs in [()] + [(b,) for b in ALL_BUGS]:
        n, steps, div, _ = crosscheck(NATIVE, range(60), 200, "hostile", bugs)
        assert div is None, f"{bugs}: {div}"
        assert n == 60 and steps == 60 * 200


def test_crosscheck_detects_a_planted_difference():
    # planted: reference without the bug vs native with it, via a target factory that forces a bug
    from busharness.native import NativeDevice

    class Buggy(NativeDevice):
        def __init__(self, cfg=None, bugs=()):
            super().__init__(cfg, ("accept_stale_seq",))

    import sys, types
    mod = types.ModuleType("_buggy_native")
    mod.Buggy = Buggy
    sys.modules["_buggy_native"] = mod
    n, _, div, small = crosscheck("_buggy_native:Buggy", range(100), 200, "hostile")
    assert div is not None and len(small) <= 6
    assert find_divergence(small, "_buggy_native:Buggy") is not None


def test_native_selftest_catches_every_bug():
    res = selftest(120, 200, target=NATIVE)
    assert res["ok"], res
    assert {r["bug"] for r in res["bugs"]} == set(BUGS)


def test_native_rejects_unknown_bug_and_out_of_range_events():
    from busharness.native import NativeDevice
    with pytest.raises(ValueError):
        NativeDevice(FSMConfig(), ("nope",))
    d = NativeDevice(FSMConfig())
    with pytest.raises(ValueError):
        d.step(Event("FRAME", ftype="TELEM", seq=2**32))


def test_native_handles_payload_with_nul_bytes_and_empty():
    d, ref = [f(FSMConfig(), ()) for f in (__import__("busharness.native", fromlist=["x"]).NativeDevice, DeviceFSM)]
    for ev in [link_up(), frame("HELLO_ACK", 3, b"\x00\x00\x01\x00"), frame("TELEM", 4, b""),
               frame("TELEM", 5, b"\x00"), tick(10)]:
        assert d.step(ev) == ref.step(ev)


def test_deep_bugs_are_not_in_selftest_set_and_are_caught_eventually():
    assert not set(DEEP_BUGS) & set(BUGS)
    for bug in ("hs_timeout_off_by_one", "watchdog_off_by_one"):
        r = run_random(600, bugs=(bug,), seed=1000, stop_on_first=True, minimize_findings=False)
        assert r.first_violation_exec is not None, bug


def test_guided_fuzzer_deterministic_and_finds_and_shrinks():
    kw = dict(bugs=("accept_bad_crc",), seed=3, stop_on_first=True)
    a, b = run_guided(300, **kw), run_guided(300, **kw)
    assert a.first_violation_exec == b.first_violation_exec is not None
    assert [f.minimal_trace for f in a.findings] == [f.minimal_trace for f in b.findings]
    assert a.findings[0].invariant == "no_bad_frame_accepted" and len(a.findings[0].minimal_trace) <= 4


def test_guided_clean_target_finds_nothing_and_builds_corpus():
    r = run_guided(400, seed=1)
    assert r.findings == [] and r.corpus > 5 and r.features > 40


def test_guided_works_against_the_native_target():
    r = run_guided(300, bugs=("accept_stale_seq",), target=NATIVE, seed=2, stop_on_first=True)
    assert r.first_violation_exec and r.findings[0].invariant == "no_stale_frame_accepted"


def test_mutate_keeps_events_valid_for_both_devices():
    import random
    rng = random.Random(5)
    corpus = generate(1, 120, None, "hostile")
    for _ in range(300):
        corpus = mutate(rng, corpus, generate(rng.randrange(50), 50, None, "normal"))
        assert len(corpus) <= 400
        assert find_divergence(corpus, NATIVE) is None


def test_execute_features_include_edges_retries_gaps_and_hits():
    v, feats, last, gaps = execute(generate(2, 200, None, "normal"), DeviceFSM, (), FSMConfig())
    kinds = {f[0] for f in feats if f[0] in ("retry", "gap", "hits")}
    assert v is None and kinds == {"retry", "gap", "hits"} and last == 199


def test_cli_fuzz_native_writes_replayable_failure(tmp_path):
    out = tmp_path / "fz"
    rc = main(["fuzz", "--budget", "400", "--inject-bug", "accept_bad_crc", "--target", NATIVE,
               "--out", str(out)])
    assert rc == 1
    rp = out / "replay_fuzz_no_bad_frame_accepted.json"
    assert rp.exists() and json.loads((out / "fuzz_report.json").read_text())["findings"]
    assert main(["replay", str(rp)]) == 0           # reproduces from the minimal trace
    assert main(["replay", str(rp), "--regen"]) == 2  # fuzz replays have no seed stream


def test_cli_fuzz_clean_exits_zero(tmp_path):
    assert main(["fuzz", "--budget", "150", "--out", str(tmp_path)]) == 0


def test_cli_crosscheck_ok_and_bench_tiny(tmp_path):
    assert main(["crosscheck", "--seeds", "30"]) == 0
    assert main(["bench", "--bug", "unbounded_retries", "--trials", "2", "--budget", "100",
                 "--out", str(tmp_path)]) == 0
    assert "| unbounded_retries |" in (tmp_path / "bench.md").read_text()
