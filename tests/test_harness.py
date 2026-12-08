import json
import xml.etree.ElementTree as ET

import pytest

from busharness.cli import main
from busharness.engine import run_events
from busharness.events import Event, frame, link_up, tick, checksum
from busharness.fsm import BUGS, State, DeviceFSM
from busharness.generator import generate
from busharness.minimizer import ddmin
from busharness.replay import load_replay, replay
from busharness.runner import run_batch, run_seed
from busharness.fsm import FSMConfig

SEEDS = range(300)


def test_codec_roundtrip_and_crc():
    e = frame("TELEM", 7, b"\x01\x02")
    assert e.crc_ok()
    assert Event.from_dict(json.loads(json.dumps(e.to_dict()))) == e
    assert not Event(**{**e.to_dict(), "payload": "0102ff"}).crc_ok()
    assert checksum(1, "TELEM", b"") != checksum(2, "TELEM", b"")


def test_generator_deterministic_and_seed_sensitive():
    assert generate(42, 300) == generate(42, 300)
    assert generate(42, 300) != generate(43, 300)


def test_generator_produces_all_fault_classes():
    evs = [e for s in range(50) for e in generate(s, 200)]
    assert any(e.kind == "FRAME" and not e.crc_ok() for e in evs)          # corruption
    assert any(e.kind == "TICK" and e.dt >= 100 for e in evs)               # delays
    assert any(e.kind == "LINK_DOWN" for e in evs)                          # disconnects


def test_fsm_happy_path():
    f = DeviceFSM()
    for ev in [link_up(), frame("HELLO_ACK", 1)]:
        f.step(ev)
    assert f.state is State.IDLE


def test_fsm_handshake_timeout_disconnects_after_max_retries():
    f = DeviceFSM()
    f.step(link_up())
    for _ in range(4):
        f.step(tick(100))
    assert f.state is State.DISCONNECTED and f.retries == 0


def test_clean_fsm_holds_all_invariants():
    results, _ = run_batch(SEEDS, 300)
    assert all(r.passed for r in results), [r.message for r in results if not r.passed][:3]


@pytest.mark.parametrize("bug,max_len", [("accept_bad_crc", 3), ("accept_stale_seq", 4),
                                          ("unbounded_retries", 6), ("bad_transition", 3)])
def test_each_injected_bug_is_caught_and_shrunk(bug, max_len):
    results, _ = run_batch(SEEDS, 300, bugs=(bug,))
    failed = [r for r in results if not r.passed]
    assert failed, f"{bug} never detected"
    best = min(len(r.minimal_trace) for r in failed)
    assert best <= max_len
    # every minimized trace must still reproduce the same invariant
    for r in failed[:20]:
        out = run_events([Event.from_dict(d) for d in r.minimal_trace], (bug,))
        assert out.violation and out.violation.invariant == r.invariant


def test_ddmin_is_one_minimal():
    fails = lambda s: 3 in s and 7 in s
    assert sorted(ddmin(list(range(20)), fails)) == [3, 7]


def test_batch_parallel_matches_sequential():
    a, _ = run_batch(range(40), 150, bugs=("accept_stale_seq",), workers=1)
    b, _ = run_batch(range(40), 150, bugs=("accept_stale_seq",), workers=2)
    assert a == b


def test_cli_run_replay_and_reports(tmp_path, capsys):
    out = tmp_path / "art"
    rc = main(["run", "--seeds", "60", "--inject-bug", "accept_bad_crc", "--out", str(out),
               "--db", str(tmp_path / "h.sqlite")])
    assert rc == 1
    reports = json.loads((out / "report.json").read_text())
    assert reports["failed"] > 0 and reports["total"] == 60
    suite = ET.parse(out / "junit.xml").getroot()
    assert int(suite.get("failures")) == reports["failed"]
    rp = sorted(out.glob("replay_seed*.json"))[0]
    assert main(["replay", str(rp)]) == 0                 # minimal trace reproduces
    assert main(["replay", str(rp), "--regen"]) == 0      # full seed regen reproduces
    data = load_replay(rp)
    data["bugs"] = []                                      # fixed build -> no repro
    assert replay(data)[0] is False


def test_cli_clean_run_exit_zero(tmp_path):
    assert main(["run", "--seeds", "50", "--out", str(tmp_path)]) == 0
