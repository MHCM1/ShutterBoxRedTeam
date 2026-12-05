# ShutterBox Red Team — IDOR Hunter

A dark "attack console" GUI that drives a real browser through the IDOR flaws in
[Shutterbox](https://github.com/dddddevon/shutterbox) (the owner's own, deliberately
vulnerable security lab), captures the evidence a pentester actually files, and
scores each finding with a live **CVSS v3.1** calculator.

> **Authorized testing only.** Shutterbox is the owner's own lab and gives explicit
> permission to be security-tested. Point this at nothing else.

![console](docs/evidence.png)

## What it does

Given a target conversation id, it:

1. Opens the app in a real Chromium window as the attacker (`eve` by default).
2. Opens **Messages**, notes that the attacker has no threads of their own.
3. Rewrites the object id in the URL and loads a **victim** thread directly.
4. Captures the proof and renders it across five tabs:

| Tab | What you get |
|---|---|
| Attack Log | step-by-step live log of the exploit |
| Network | every `/api/` call, DevTools-style; the tampered request is flagged and its response body expanded |
| Inspect | the "inspect element" view — raw JSON response, the `You aren't in this conversation` DOM badge, and the rendered thread `outerHTML` |
| Evidence | OPEN/CLOSED verdict, the looted secrets (e.g. the door code), captured messages, and a full-page screenshot |
| CVSS | a live CVSS v3.1 base-score calculator, pre-filled per flaw, score + severity + vector, metrics editable |

Each run also writes a full-page screenshot and a machine-readable JSON report to
`evidence/`.

### Verdict logic

The verdict is decided from the API, not the pixels:

- **OPEN** — `HTTP 200` returns messages from a thread whose `participants` do **not**
  include the attacker. Horizontal IDOR confirmed.
- **CLOSED** — `HTTP 401/403/404`. The membership check is enforced (secure mode or patched).

So the tool reports correctly against both `LAB_MODE=vuln` and `LAB_MODE=secure`.

## Install

Needs Python 3.10+ and a desktop (it opens a window).

```bash
pip install -r requirements.txt
python -m playwright install chromium
```

## Run

```bash
python run.py
```

Set the **Base URL** to your Shutterbox instance (local `http://localhost:5173`
or a deployed lab), pick the flaw and target id, and hit **LAUNCH ATTACK**. Leave
**Headless** off to watch the browser drive itself.

## Flaws covered

The engine drives **IDOR-4 (read other people's DMs)** end to end. The catalog in
`idor_hunter/flaws.py` also carries the recipe and a default CVSS vector for the
other Shutterbox flaws (IDOR-1/2/3/5/6), so the CVSS tab scores any of them and the
engine has a clear path to grow into the rest.

Default target is **conversation 2** (ava <-> sam) — it contains a door code, which
the loot patterns extract automatically.

## Layout

```
run.py                 launcher (dependency checks + GUI)
requirements.txt
idor_hunter/
  gui.py               customtkinter attack console (5 tabs)
  engine.py            Playwright automation + network/DOM capture + verdict
  cvss.py              CVSS v3.1 base-score calculator (no deps)
  flaws.py             flaw catalog: paths, targets, default CVSS vectors, loot regexes
  theme.py             colors / fonts
evidence/              screenshots + JSON reports (gitignored)
```

## Advanced / CI

The engine honors three optional env vars for headless or sandboxed hosts (a normal
desktop needs none):

- `SBRT_CHROMIUM_PATH` — path to a specific Chromium binary
- `SBRT_NO_SANDBOX` — add `--no-sandbox`
- `SBRT_PROXY` — route the browser through an HTTP proxy
