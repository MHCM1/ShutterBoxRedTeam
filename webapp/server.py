"""
Browser-based ShutterBox Red Team console.

A small Flask app that runs the existing attack engine (Playwright, headless)
server-side and streams events to a web dashboard over Server-Sent Events. Same
five views as the desktop GUI — Attack Log, Network, Inspect, Evidence, CVSS —
but openable as a URL, so a whole group can use one deployment.

    pip install -r requirements.txt
    python -m playwright install chromium        # or use the Playwright base image
    python webapp/server.py                       # dev
    gunicorn -w 1 -k gthread --threads 8 -b 0.0.0.0:8000 webapp.server:app   # prod

The engine always runs headless here and adds --no-sandbox in containers
(SBRT_NO_SANDBOX=1). Point the dashboard's Base URL at your Shutterbox instance.
"""
from __future__ import annotations

import json
import queue
import threading
from pathlib import Path

from flask import Flask, Response, request, send_from_directory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from idor_hunter.engine import AttackEngine          # noqa: E402
from idor_hunter.flaws import FLAWS, LAB_USERS, DEFAULT_ATTACKER  # noqa: E402
from idor_hunter.report import results_to_markdown    # noqa: E402

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parent / "evidence"
EVIDENCE.mkdir(exist_ok=True)

app = Flask(__name__, static_folder=None)

# last result per flaw id, for the report (single shared console; fine for a lab)
LAST_RESULTS: dict[str, dict] = {}
LOCK = threading.Lock()


@app.get("/")
def index():
    return send_from_directory(HERE, "index.html")


@app.get("/api/meta")
def meta():
    return {
        "flaws": [{"id": f.id, "name": f.name, "write": f.write,
                   "default_target": f.default_target, "method": f.method,
                   "cvss_vector": f.cvss_vector, "note": f.note}
                  for f in FLAWS.values()],
        "users": LAB_USERS,
        "default_attacker": DEFAULT_ATTACKER,
    }


def _sse(obj: dict) -> str:
    return f"data: {json.dumps(obj)}\n\n"


@app.get("/api/run")
def run():
    base = request.args.get("base", "").strip()
    attacker = request.args.get("attacker", DEFAULT_ATTACKER)
    writes = request.args.get("writes", "0") == "1"
    run_all = request.args.get("all", "0") == "1"
    flaw_id = request.args.get("flaw", "IDOR-4")
    try:
        target = int(request.args.get("target", "0"))
    except ValueError:
        target = 0

    q: queue.Queue = queue.Queue()

    def emit(kind, payload):
        q.put((kind, payload))

    def work():
        eng = AttackEngine(emit, EVIDENCE)
        try:
            if run_all:
                for fid, flaw in FLAWS.items():
                    eng.run(base, fid, flaw.default_target, attacker, True, 0, writes)
            else:
                eng.run(base, flaw_id, target, attacker, True, 0, writes)
        except Exception as e:  # pragma: no cover
            emit("log", {"level": "err", "text": f"Fatal: {e}"})
        emit("finished", None)

    threading.Thread(target=work, daemon=True).start()

    def stream():
        yield _sse({"kind": "log", "payload": {"level": "hdr",
                    "text": "Connected to attack engine."}})
        while True:
            kind, payload = q.get()
            if kind == "verdict" and isinstance(payload, dict):
                with LOCK:
                    LAST_RESULTS[payload.get("flaw_id", "?")] = payload
            yield _sse({"kind": kind, "payload": payload})
            if kind == "finished":
                break

    return Response(stream(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no",
                             "Connection": "keep-alive"})


@app.get("/api/report")
def report():
    with LOCK:
        ordered = [LAST_RESULTS[k] for k in sorted(LAST_RESULTS)]
    if not ordered:
        return Response("No results yet. Run a flaw first.", status=404,
                        mimetype="text/plain")
    md = results_to_markdown(ordered, target=request.args.get("base", ""))
    return Response(md, mimetype="text/markdown",
                    headers={"Content-Disposition":
                             "attachment; filename=shutterbox_findings.md"})


@app.get("/evidence/<path:fn>")
def evidence(fn):
    return send_from_directory(EVIDENCE, fn)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(__import__("os").environ.get("PORT", "8000")),
            threaded=True, debug=False)
