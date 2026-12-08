# busharness — deterministic bus/telemetry state-machine & invariant harness

Headless, host-side. No hardware. One integer seed -> one exact event stream -> one exact result.
Results are explored in a **web dashboard** (live or as a single static HTML file).

```
generator(seed, profile) -> events -> target.step() -> InvariantChecker (every event)
                                          |                     |
                                     coverage/stats      violation -> ddmin + simplify -> replay.json
                        batch runner (N workers) -> dashboard (live) | dashboard.html | report.json | junit.xml | sqlite
```

## Quick start
```bash
pip install -e ".[dev]"
pytest -q
busharness dashboard                      # http://localhost:8765  (configure, run, inspect, replay)
busharness run --scenario scenarios/ci.json   # CI mode: exit 1 on violation, writes artifacts/dashboard.html
busharness selftest                       # proves the harness catches every known bug
```
Docker: `docker compose up` (dashboard on :8765, history in `./data`), or
`docker run --rm -p 8765:8765 -v "%cd%\data:/data" busharness`.

## Testing real code: the C device, differential checks, fuzzing
`busharness/native/` is a C11 implementation of the device (no malloc, no globals, saturating timers, ASan/UBSan clean) loaded
through ctypes. It compiles on first use (`cc`/`gcc`/`clang`, cached by source hash).
```bash
busharness run       --target busharness.native:NativeDevice        # invariants against the C code
busharness selftest  --target busharness.native:NativeDevice
busharness crosscheck --seeds 1000                                  # C vs Python reference, every event, every counter
busharness fuzz      --budget 5000 --target busharness.native:NativeDevice   # coverage-guided; exit 1 on violation
busharness bench                                                    # random vs guided: execs to find each bug
make ctest                                                          # C unit tests under ASan+UBSan
```
To test your own firmware, implement the ABI in `busharness/native/device.h` and set `BUSHARNESS_NATIVE_LIB=/path/lib.so`.
`fuzz` mutates event streams (insert/delete/tweak/splice, plus repeating a run with fresh sequence numbers), keeps streams that reach
new behaviour (state/event/reason edges, retry depth, timer-to-threshold distance, edge hit-count buckets), shrinks every finding with
ddmin and writes a replay file. Three "deep" bugs that need exact timings or long histories (`hs_timeout_off_by_one`,
`watchdog_off_by_one`, `fault_seq_not_recorded`) are kept out of `selftest` and used by `bench`.

**Measured result (be skeptical of fuzzing claims, including this repo's):** on this small FSM the protocol-model generator beats the
guided fuzzer. `busharness bench` (8 trials x 3000 execs, median execs to first violation, misses count as 3000):

| bug | random found | random median | guided found | guided median |
|---|---|---|---|---|
| fault_seq_not_recorded | 4/8 | 2972.5 | 0/8 | 3000 |
| hs_timeout_off_by_one | 8/8 | 46.5 | 8/8 | 99.5 |
| watchdog_off_by_one | 8/8 | 33.5 | 8/8 | 157.5 |
| unbounded_retries | 8/8 | 2 | 8/8 | 5 |

Even blind random events (no protocol model) find these bugs in about 1 execution, so this FSM is too small for guidance to pay off.
Guidance is meant for targets with large state spaces and no usable model; point `--target` at one before drawing conclusions.

## Dashboard
KPIs · violations by invariant · defences exercised (CRC/stale/state rejections) · state occupancy ·
state-machine diagram with per-transition counts (red = never taken) · clickable seed heat map ·
failure table · **trace viewer** (step/play through minimal or full stream, state diagram follows,
violation highlighted, download `replay.json`) · run history · harness self-test table.
`dashboard.html` is the same UI as one offline file (CI artifact).

## Features
| | |
|---|---|
| Fault profiles | `clean`, `normal`, `noisy`, `hostile` (+ `--fault-rate` override): corrupt, drop, reorder, duplicate, burst, delay, disconnect |
| Invariants | `no_bad_frame_accepted`, `no_frame_when_disconnected`, `no_stale_frame_accepted`, `valid_transition`, `bounded_retries`, `monotonic_seq`, `timeout_enforced`, `watchdog_enforced` |
| Shrinking | ddmin to a 1-minimal event list, then value simplification (tick durations, payloads) |
| Replay | `busharness replay file.json` (exit 0 = reproduced); `--regen` rebuilds the full stream from the seed |
| Self-test | 5 injectable bugs (`--inject-bug`); detection rate, first seed, repro size; baseline + determinism checks |
| Scenarios | `--scenario file.json` sets defaults for `run` (see `scenarios/`) |
| Pluggable target | `--target pkg.mod:Factory` runs your implementation instead of the built-in FSM |
| Reports | `report.json`, `junit.xml`, `dashboard.html`, optional sqlite history (`--db`) |

## Plug in your own device model
```python
# mypkg/dut.py
from busharness.fsm import StepResult, State, FSMConfig
class MyDevice:
    def __init__(self, cfg: FSMConfig, bugs=()): ...
    # attributes the checker reads: state (State), retries, timer_ms, idle_ms, last_seq
    def step(self, ev) -> StepResult: ...      # ev: busharness.events.Event
```
`busharness run --target mypkg.dut:MyDevice` and `busharness dashboard --target mypkg.dut:MyDevice`.
For a C++ device, wrap it in a ctypes class with the same interface. The checker stays independent of the target.

## Layout
`native/` C device + ctypes wrapper · `crosscheck.py` differential test · `fuzz.py` guided fuzzer/bench · `events.py` codec · `generator.py` stimulus/faults · `fsm.py` reference device + bugs · `invariants.py` checker ·
`engine.py` run loop · `minimizer.py` ddmin · `replay.py` · `runner.py` batch/campaign/stats · `selftest.py` ·
`traceview.py` logs + HTML export · `dashboard/` server + UI · `cli.py` · `report.py`.

The dashboard server binds to localhost by default and never accepts a target module from the browser.
