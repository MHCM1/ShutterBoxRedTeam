# ShutterBox Red Team — IDOR Hunter

A dark "attack console" GUI that drives [Shutterbox](https://github.com/dddddevon/shutterbox)
(the owner's own, deliberately vulnerable security lab) through **all six of its IDOR
flaws**, decides OPEN/CLOSED from the API, loots the exposed data, scores each finding
with a live **CVSS v3.1** calculator, and writes a shareable Markdown report.

> **Authorized testing only.** Shutterbox is the owner's own lab and gives explicit
> permission to be security-tested. Point this at nothing else.

## Get a shareable link in ~2 minutes

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/MHCM1/ShutterBoxRedTeam)

Click the button, sign in to Render with GitHub, and **Apply**. Render reads
`render.yaml`, builds the web console, and gives you a public
`https://<name>.onrender.com` URL anyone can paste into a browser. (Free tier sleeps
when idle, so the first visit after a while takes ~30–60s to wake.)

![console](docs/evidence.png)

## How it works

For the selected flaw it replays the tampered, **authenticated** request through the
browser's own session (the exact request a pentester would replay), decides the verdict
from the response, loots the exposed fields, then navigates the SPA to the affected
object to grab a screenshot and the rendered DOM. Results stream into five tabs:

| Tab | What you get |
|---|---|
| Attack Log | step-by-step live log of the exploit |
| Network | every `/api/` call, DevTools-style; the tampered request is flagged with its response body expanded |
| Inspect | the "inspect element" view — raw JSON response, the `You aren't in this conversation` DOM badge, and the rendered `outerHTML` |
| Evidence | OPEN/CLOSED/SKIPPED verdict, looted secrets, captured messages, full-page screenshot |
| CVSS | a live CVSS v3.1 base-score calculator, pre-filled per flaw, editable, with the vector string |

Each run also writes a full-page screenshot and a machine-readable JSON report to `evidence/`.

### Verdict logic

The verdict comes from the API, not the pixels — so it reports correctly against both
`LAB_MODE=vuln` and `LAB_MODE=secure`:

- **OPEN** — the tampered request succeeded and returned/mutated data the attacker
  shouldn't reach (e.g. a 200 thread whose participants don't include you; a 204 delete
  of a post you don't own; `role` becomes `admin`).
- **CLOSED** — `HTTP 401/403/404`; the object-level check is enforced.
- **SKIPPED** — a write/destructive flaw left off by the safety switch (see below).

## Flaws covered (all six, end to end)

| ID | Flaw | Request | Proof of OPEN |
|---|---|---|---|
| IDOR-1 | Premium content bypass | `GET /api/posts/:id` | subscriber-only post returns `locked:false` |
| IDOR-2 | Edit someone else's profile | `PATCH /api/users/:id` | another user's bio is overwritten |
| IDOR-3 | Delete any post | `DELETE /api/posts/:id` | a post you don't own is deleted (204) |
| IDOR-4 | Read other people's DMs | `GET /api/conversations/:id/messages` | messages from a thread you're not in |
| IDOR-5 | Other subscribers' invoices | `GET /api/invoices/:id` | another subscriber's name/address/last4 |
| IDOR-6 | Promote yourself to admin | `PATCH /api/admin/users/:id` | your own account becomes `role:admin` |

IDOR-6 auto-targets your **own** id — you promote yourself.

### Writes are gated

IDOR-2, IDOR-3 and IDOR-6 change data (and IDOR-3 **deletes** a post). They only fire
when the **Allow writes** switch is on; otherwise they're reported **SKIPPED**. Reseed
the lab (`npm run db:seed`) after running the write flaws.

## Two ways to run it

### A) Browser-based console (deploy once, whole group opens a link)

The same console as a web app: a Flask server runs the engine headless server-side
and streams results to a dark dashboard over Server-Sent Events. No per-person Python
setup — everyone just opens the URL.

Local:

```bash
pip install -r webapp/requirements.txt
python -m playwright install chromium
python webapp/server.py            # http://localhost:8000
```

Deploy (either one):

- **Render:** New → Blueprint → point at this repo. `render.yaml` builds `webapp/Dockerfile`.
- **Any Docker host:**
  ```bash
  docker build -f webapp/Dockerfile -t shutterbox-redteam .
  docker run -p 8000:8000 shutterbox-redteam
  ```

The Dockerfile uses Playwright's base image, so Chromium and its OS deps are already
there. The deployed server reaches your target over the open internet; set the
**Base URL** on the dashboard to your Shutterbox instance.

### B) Desktop GUI

Needs Python 3.10+ and a desktop (it opens a native window).

```bash
pip install -r requirements.txt
python -m playwright install chromium
python run.py
```

Either way: set the **Base URL** to your Shutterbox instance (local `http://localhost:5173`
or a deployed lab), then hit **LAUNCH ATTACK** for one flaw or **RUN ALL FLAWS** to sweep
every one.

## Reports

**SAVE REPORT** writes a Markdown findings report (summary table with CVSS scores +
per-finding detail: request, assessment, looted data, response body, screenshot path,
remediation) to `evidence/`. You can also regenerate one from the JSON evidence:

```bash
python -m idor_hunter.report            # newest run per flaw -> evidence/findings_*.md
python -m idor_hunter.report out.md
```

## Layout

```
run.py                 launcher (dependency checks + GUI)
requirements.txt
idor_hunter/
  gui.py               customtkinter attack console (5 tabs, run-all, report)
  engine.py            Playwright probe + verdict + loot + evidence (all flaws)
  cvss.py              CVSS v3.1 base-score calculator (no deps)
  flaws.py             declarative flaw catalog: requests, proofs, CVSS, loot
  report.py            results -> Markdown findings report
  theme.py             colors / fonts
webapp/
  server.py            Flask app: runs the engine headless, streams over SSE
  index.html           the browser console (same 5 views; CVSS calc in JS)
  Dockerfile           Playwright base image + gunicorn
  requirements.txt     flask, gunicorn, playwright
render.yaml            one-click Render blueprint
evidence/              screenshots + JSON reports + findings .md (gitignored)
```

## Advanced / CI

The engine honors three optional env vars for headless or sandboxed hosts (a normal
desktop needs none): `SBRT_CHROMIUM_PATH`, `SBRT_NO_SANDBOX`, `SBRT_PROXY`.
