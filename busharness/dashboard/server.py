"""Zero-dependency dashboard server (stdlib http.server). Binds to localhost by default."""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..fsm import BUGS
from ..generator import PROFILES
from ..runner import run_campaign
from ..selftest import selftest
from ..traceview import STATIC, meta_info, trace_for

ID_RE = re.compile(r"^[0-9a-z\-]+$")


class Store:
    def __init__(self, root: Path):
        self.dir = Path(root) / "runs"
        self.dir.mkdir(parents=True, exist_ok=True)

    def save(self, summary: dict) -> str:
        rid = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
        summary["id"] = rid
        (self.dir / f"{rid}.json").write_text(json.dumps(summary))
        return rid

    def load(self, rid: str) -> dict:
        if not ID_RE.match(rid) or not (self.dir / f"{rid}.json").exists():
            raise KeyError(rid)
        return json.loads((self.dir / f"{rid}.json").read_text())

    def delete(self, rid: str) -> None:
        self.load(rid)
        (self.dir / f"{rid}.json").unlink()

    def list(self) -> list[dict]:
        out = []
        for p in sorted(self.dir.glob("*.json"), reverse=True):
            s = json.loads(p.read_text())
            out.append({k: s.get(k) for k in ("id", "generated_at", "total", "failed", "profile", "bugs",
                                              "duration_s", "events_per_run")})
        return out


def parse_run_params(d: dict) -> dict:
    def num(key, default, lo, hi, cast=int):
        v = d.get(key, default)
        v = cast(v)
        if not lo <= v <= hi:
            raise ValueError(f"{key} must be between {lo} and {hi}")
        return v

    profile = d.get("profile", "normal")
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}")
    bugs = list(d.get("bugs", []))
    bad = [b for b in bugs if b not in BUGS]
    if bad:
        raise ValueError(f"unknown bugs {bad}")
    fr = d.get("fault_rate")
    return {"seeds": num("seeds", 1000, 1, 200000), "start_seed": num("start_seed", 0, 0, 10**9),
            "events": num("events", 200, 5, 5000), "profile": profile,
            "fault_rate": None if fr in (None, "") else num("fault_rate", fr, 0.0, 1.0, float),
            "bugs": bugs, "max_retries": num("max_retries", 3, 1, 10),
            "workers": num("workers", min(os.cpu_count() or 1, 8), 1, 64)}


class App:
    def __init__(self, data_dir, target: str | None = None):
        self.data = Path(data_dir)
        self.store = Store(self.data)
        self.target = target
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()
        self.busy = False
        self.selftest_path = self.data / "selftest.json"

    def start_job(self, kind: str, fn) -> str:
        with self.lock:
            if self.busy:
                raise RuntimeError("a job is already running")
            self.busy = True
        jid = uuid.uuid4().hex[:8]
        job = {"id": jid, "kind": kind, "status": "running", "done": 0, "total": 1}
        self.jobs[jid] = job

        def work():
            status, err = "done", None
            try:
                fn(job)
            except Exception as e:  # surfaced to the UI
                status, err = "error", f"{type(e).__name__}: {e}"
            with self.lock:
                self.busy = False
            job["error"], job["status"] = err, status

        threading.Thread(target=work, daemon=True).start()
        return jid

    def run_job(self, params: dict) -> str:
        def fn(job):
            def prog(d, t):
                job["done"], job["total"] = d, t
            summary, _ = run_campaign(**params, target=self.target, progress=prog,
                                      chunk=max(25, params["seeds"] // 50))
            job["run_id"] = self.store.save(summary)
        return self.start_job("run", fn)

    def selftest_job(self) -> str:
        def fn(job):
            def prog(d, t):
                job["done"], job["total"] = d, t
            res = selftest(300, 200, self.target, prog)
            res["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            self.selftest_path.write_text(json.dumps(res))
        return self.start_job("selftest", fn)


def make_handler(app: App):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj).encode())

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def _route(self, method):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            p = u.path.rstrip("/") or "/"
            try:
                if method == "GET":
                    if p in ("/", "/index.html"):
                        return self._send(200, STATIC.read_bytes(), "text/html; charset=utf-8")
                    if p == "/api/meta":
                        return self._json(meta_info(app.target))
                    if p == "/api/runs":
                        return self._json(app.store.list())
                    m = re.fullmatch(r"/api/runs/([^/]+)", p)
                    if m:
                        return self._json(app.store.load(m[1]))
                    m = re.fullmatch(r"/api/runs/([^/]+)/trace", p)
                    if m:
                        return self._json(trace_for(app.store.load(m[1]), int(q["seed"]), q.get("mode", "min")))
                    m = re.fullmatch(r"/api/jobs/([^/]+)", p)
                    if m:
                        return self._json(app.jobs[m[1]])
                    if p == "/api/selftest":
                        if app.selftest_path.exists():
                            return self._json(json.loads(app.selftest_path.read_text()))
                        return self._json(None)
                elif method == "POST":
                    if p == "/api/runs":
                        return self._json({"job": app.run_job(parse_run_params(self._body()))}, 202)
                    if p == "/api/selftest":
                        return self._json({"job": app.selftest_job()}, 202)
                elif method == "DELETE":
                    m = re.fullmatch(r"/api/runs/([^/]+)", p)
                    if m:
                        app.store.delete(m[1])
                        return self._json({"deleted": m[1]})
                return self._json({"error": "not found"}, 404)
            except (KeyError, FileNotFoundError):
                return self._json({"error": "not found"}, 404)
            except RuntimeError as e:
                return self._json({"error": str(e)}, 409)
            except (ValueError, TypeError, json.JSONDecodeError) as e:
                return self._json({"error": str(e)}, 400)

        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

        def do_DELETE(self):
            self._route("DELETE")

    return H


def make_server(host: str, port: int, data_dir, target: str | None = None):
    app = App(data_dir, target)
    return ThreadingHTTPServer((host, port), make_handler(app)), app


def serve(host="127.0.0.1", port=8765, data_dir="busharness-data", target=None, open_browser=True):
    httpd, _ = make_server(host, port, data_dir, target)
    url = f"http://{'localhost' if host in ('0.0.0.0', '127.0.0.1') else host}:{httpd.server_address[1]}"
    print(f"busharness dashboard: {url}   (data: {Path(data_dir).resolve()})  Ctrl+C to stop")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
