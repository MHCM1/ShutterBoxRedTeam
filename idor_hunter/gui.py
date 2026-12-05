"""
ShutterBox Red Team — IDOR Hunter GUI.

A dark 'attack console' built on customtkinter. Drives the engine on a worker
thread and renders: live attack log, a DevTools-style network view, an
inspect-element DOM view, captured evidence (screenshot + looted secrets), and a
live CVSS v3.1 calculator.
"""
from __future__ import annotations

import queue
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

import customtkinter as ctk

from . import __version__, cvss, theme
from .engine import AttackEngine
from .flaws import FLAWS, LAB_USERS, DEFAULT_ATTACKER

EVIDENCE_DIR = Path(__file__).resolve().parent.parent / "evidence"
EVIDENCE_DIR.mkdir(exist_ok=True)

ctk.set_appearance_mode("dark")


def _mono(size: int, weight: str = "normal") -> ctk.CTkFont:
    try:
        return ctk.CTkFont(family=theme.MONO, size=size, weight=weight)
    except Exception:
        return ctk.CTkFont(family=theme.MONO_FALLBACK, size=size, weight=weight)


class ConsoleText(ctk.CTkTextbox):
    """A read-only textbox with colored line tags."""

    def __init__(self, master, **kw):
        super().__init__(master, fg_color=theme.BG, text_color=theme.FG,
                         border_width=0, wrap="word", font=_mono(12), **kw)
        self._raw = self._textbox  # underlying tkinter.Text
        for name, color in {**theme.LOG, "muted": theme.MUTED,
                            "hdr": theme.PURPLE_HI, "target": theme.RED}.items():
            self._raw.tag_configure(name, foreground=color)
        self._raw.tag_configure("bold", foreground=theme.FG)
        self.configure(state="disabled")

    def write(self, text: str, tag: str = "info"):
        self.configure(state="normal")
        self._raw.insert("end", text + "\n", tag)
        self.configure(state="disabled")
        self.see("end")

    def clear(self):
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(f"ShutterBox Red Team — IDOR Hunter v{__version__}")
        self.geometry("1220x780")
        self.minsize(1040, 660)
        self.configure(fg_color=theme.BG)

        self.q: queue.Queue = queue.Queue()
        self.worker: threading.Thread | None = None
        self.engine: AttackEngine | None = None
        self._shot_img = None  # keep a ref so the preview isn't GC'd
        self.results: dict[str, dict] = {}  # latest result per flaw id
        self._abort = False

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_header()
        self._build_sidebar()
        self._build_main()
        self._sync_flaw()  # prime defaults

        self.after(80, self._pump)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ header
    def _build_header(self):
        bar = ctk.CTkFrame(self, fg_color=theme.PANEL, corner_radius=0, height=64)
        bar.grid(row=0, column=0, columnspan=2, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(bar, text="◣ SHUTTERBOX", font=_mono(22, "bold"),
                     text_color=theme.PURPLE_HI).grid(row=0, column=0, padx=(18, 6), pady=14)
        ctk.CTkLabel(bar, text="// RED TEAM", font=_mono(22, "bold"),
                     text_color=theme.RED).grid(row=0, column=1, sticky="w", pady=14)

        self.verdict_chip = ctk.CTkLabel(bar, text="  IDLE  ", font=_mono(14, "bold"),
                                         corner_radius=8, text_color=theme.MUTED,
                                         fg_color=theme.PANEL_2, width=120, height=32)
        self.verdict_chip.grid(row=0, column=2, padx=18)

    # ----------------------------------------------------------------- sidebar
    def _field_label(self, master, text):
        return ctk.CTkLabel(master, text=text, font=_mono(11, "bold"),
                            text_color=theme.MUTED, anchor="w")

    def _build_sidebar(self):
        s = ctk.CTkScrollableFrame(self, fg_color=theme.PANEL, corner_radius=0,
                                   width=320)
        s.grid(row=1, column=0, sticky="nsw")
        s.grid_columnconfigure(0, weight=1)
        r = 0

        ctk.CTkLabel(s, text="TARGET", font=_mono(13, "bold"),
                     text_color=theme.CYAN).grid(row=r, column=0, sticky="w",
                     padx=16, pady=(14, 4)); r += 1

        self._field_label(s, "Base URL").grid(row=r, column=0, sticky="ew", padx=16); r += 1
        self.url_var = ctk.StringVar(value="https://shutterbox-zeta.vercel.app/")
        ctk.CTkEntry(s, textvariable=self.url_var, font=_mono(12),
                     fg_color=theme.PANEL_2, border_color=theme.BORDER).grid(
            row=r, column=0, sticky="ew", padx=16, pady=(0, 10)); r += 1

        self._field_label(s, "Flaw").grid(row=r, column=0, sticky="ew", padx=16); r += 1
        self.flaw_var = ctk.StringVar(value="IDOR-4")
        ctk.CTkOptionMenu(s, variable=self.flaw_var,
                          values=[f"{f.id} · {f.name}" for f in FLAWS.values()],
                          command=self._on_flaw, font=_mono(12),
                          fg_color=theme.PANEL_2, button_color=theme.PURPLE,
                          button_hover_color=theme.PURPLE_HI).grid(
            row=r, column=0, sticky="ew", padx=16, pady=(0, 10)); r += 1

        self._field_label(s, "Attacker (lab user)").grid(row=r, column=0, sticky="ew", padx=16); r += 1
        self.attacker_var = ctk.StringVar(value=DEFAULT_ATTACKER)
        ctk.CTkOptionMenu(s, variable=self.attacker_var, values=LAB_USERS,
                          font=_mono(12), fg_color=theme.PANEL_2,
                          button_color=theme.PURPLE,
                          button_hover_color=theme.PURPLE_HI).grid(
            row=r, column=0, sticky="ew", padx=16, pady=(0, 10)); r += 1

        self._field_label(s, "Target object id").grid(row=r, column=0, sticky="ew", padx=16); r += 1
        self.tid_var = ctk.StringVar(value="2")
        ctk.CTkEntry(s, textvariable=self.tid_var, font=_mono(12),
                     fg_color=theme.PANEL_2, border_color=theme.BORDER).grid(
            row=r, column=0, sticky="ew", padx=16, pady=(0, 12)); r += 1

        ctk.CTkLabel(s, text="BROWSER", font=_mono(13, "bold"),
                     text_color=theme.CYAN).grid(row=r, column=0, sticky="w",
                     padx=16, pady=(6, 4)); r += 1

        self.headless_var = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(s, text="Headless", variable=self.headless_var,
                      font=_mono(12), progress_color=theme.PURPLE,
                      text_color=theme.FG).grid(row=r, column=0, sticky="w",
                      padx=16, pady=(0, 6)); r += 1

        self.writes_var = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(s, text="Allow writes (IDOR-2/3/6)", variable=self.writes_var,
                      font=_mono(12), progress_color=theme.RED,
                      text_color=theme.FG).grid(row=r, column=0, sticky="w",
                      padx=16, pady=(0, 8)); r += 1

        self._field_label(s, "slow_mo (ms)").grid(row=r, column=0, sticky="ew", padx=16); r += 1
        self.slow_var = ctk.IntVar(value=250)
        self.slow_lbl = ctk.CTkLabel(s, text="250 ms", font=_mono(11),
                                     text_color=theme.FG, anchor="e")
        self.slow_lbl.grid(row=r, column=0, sticky="e", padx=16)
        ctk.CTkSlider(s, from_=0, to=1000, number_of_steps=20,
                      variable=self.slow_var, progress_color=theme.PURPLE,
                      button_color=theme.PURPLE_HI,
                      command=lambda v: self.slow_lbl.configure(
                          text=f"{int(float(v))} ms")).grid(
            row=r, column=0, sticky="ew", padx=16, pady=(0, 14)); r += 1

        self.launch_btn = ctk.CTkButton(
            s, text="⚔  LAUNCH ATTACK", font=_mono(14, "bold"), height=44,
            fg_color=theme.RED, hover_color="#dc2626", command=self._launch)
        self.launch_btn.grid(row=r, column=0, sticky="ew", padx=16, pady=(4, 6)); r += 1

        self.runall_btn = ctk.CTkButton(
            s, text="⚔⚔  RUN ALL FLAWS", font=_mono(12, "bold"), height=34,
            fg_color=theme.PURPLE, hover_color=theme.PURPLE_HI,
            command=self._run_all)
        self.runall_btn.grid(row=r, column=0, sticky="ew", padx=16, pady=(0, 6)); r += 1

        self.stop_btn = ctk.CTkButton(
            s, text="■  STOP", font=_mono(12, "bold"), height=32,
            fg_color=theme.PANEL_2, hover_color=theme.BORDER,
            text_color=theme.MUTED, command=self._stop, state="disabled")
        self.stop_btn.grid(row=r, column=0, sticky="ew", padx=16, pady=(0, 6)); r += 1

        self.report_btn = ctk.CTkButton(
            s, text="📄  SAVE REPORT", font=_mono(12, "bold"), height=32,
            fg_color=theme.PANEL_2, hover_color=theme.BORDER,
            text_color=theme.CYAN, command=self._save_report)
        self.report_btn.grid(row=r, column=0, sticky="ew", padx=16, pady=(0, 10)); r += 1

        self.status_lbl = ctk.CTkLabel(s, text="Ready.", font=_mono(11),
                                       text_color=theme.MUTED, wraplength=280,
                                       justify="left")
        self.status_lbl.grid(row=r, column=0, sticky="ew", padx=16, pady=(0, 10)); r += 1

        ctk.CTkButton(s, text="📁 Open evidence folder", font=_mono(11),
                      fg_color=theme.PANEL_2, hover_color=theme.BORDER,
                      text_color=theme.MUTED, height=28,
                      command=self._open_evidence).grid(
            row=r, column=0, sticky="ew", padx=16, pady=(0, 6)); r += 1

        ctk.CTkLabel(s, text="Authorized testing only.\nShutterbox is the owner's\nown lab.",
                     font=_mono(10), text_color=theme.BORDER, justify="left").grid(
            row=r, column=0, sticky="w", padx=16, pady=(6, 12))

    # -------------------------------------------------------------------- main
    def _build_main(self):
        self.tabs = ctk.CTkTabview(
            self, fg_color=theme.PANEL, segmented_button_fg_color=theme.PANEL_2,
            segmented_button_selected_color=theme.PURPLE,
            segmented_button_selected_hover_color=theme.PURPLE_HI,
            text_color=theme.FG, corner_radius=10)
        self.tabs.grid(row=1, column=1, sticky="nsew", padx=12, pady=12)

        for name in ("⚔ Attack Log", "🌐 Network", "🔍 Inspect",
                     "📸 Evidence", "🎯 CVSS"):
            self.tabs.add(name)
            self.tabs.tab(name).grid_columnconfigure(0, weight=1)
            self.tabs.tab(name).grid_rowconfigure(0, weight=1)

        self.log_view = ConsoleText(self.tabs.tab("⚔ Attack Log"))
        self.log_view.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

        self.net_view = ConsoleText(self.tabs.tab("🌐 Network"))
        self.net_view.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

        self.inspect_view = ConsoleText(self.tabs.tab("🔍 Inspect"))
        self.inspect_view.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

        self._build_evidence_tab()
        self._build_cvss_tab()

        self.log_view.write("ShutterBox Red Team — IDOR Hunter ready.", "hdr")
        self.log_view.write("Configure the target on the left and launch.", "muted")

    def _build_evidence_tab(self):
        t = self.tabs.tab("📸 Evidence")
        t.grid_rowconfigure(1, weight=1)
        t.grid_columnconfigure(0, weight=1)
        t.grid_columnconfigure(1, weight=1)

        self.verdict_banner = ctk.CTkLabel(
            t, text="No run yet.", font=_mono(13, "bold"), anchor="w",
            fg_color=theme.PANEL_2, corner_radius=8, justify="left",
            wraplength=1040, text_color=theme.MUTED, height=56)
        self.verdict_banner.grid(row=0, column=0, columnspan=2, sticky="ew",
                                 padx=6, pady=6)

        loot_box = ctk.CTkFrame(t, fg_color=theme.BG, corner_radius=8)
        loot_box.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        loot_box.grid_rowconfigure(1, weight=1)
        loot_box.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(loot_box, text="💰 LOOT / EXFILTRATED DATA", font=_mono(12, "bold"),
                     text_color=theme.AMBER, anchor="w").grid(
            row=0, column=0, sticky="ew", padx=10, pady=(8, 2))
        self.loot_view = ConsoleText(loot_box)
        self.loot_view.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))

        shot_box = ctk.CTkFrame(t, fg_color=theme.BG, corner_radius=8)
        shot_box.grid(row=1, column=1, sticky="nsew", padx=6, pady=6)
        shot_box.grid_rowconfigure(1, weight=1)
        shot_box.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(shot_box, text="📸 SCREENSHOT", font=_mono(12, "bold"),
                     text_color=theme.CYAN, anchor="w").grid(
            row=0, column=0, sticky="ew", padx=10, pady=(8, 2))
        self.shot_label = ctk.CTkLabel(shot_box, text="(screenshot appears here)",
                                       font=_mono(11), text_color=theme.MUTED)
        self.shot_label.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))

    def _build_cvss_tab(self):
        t = self.tabs.tab("🎯 CVSS")
        t.grid_rowconfigure(0, weight=1)
        t.grid_columnconfigure(0, weight=0)
        t.grid_columnconfigure(1, weight=1)

        # left: score badge + vector
        left = ctk.CTkFrame(t, fg_color=theme.BG, corner_radius=10, width=260)
        left.grid(row=0, column=0, sticky="nsw", padx=8, pady=8)
        ctk.CTkLabel(left, text="CVSS v3.1 BASE", font=_mono(12, "bold"),
                     text_color=theme.MUTED).pack(padx=20, pady=(18, 6))
        self.score_frame = ctk.CTkFrame(left, fg_color=theme.PANEL_2,
                                        corner_radius=14, width=200, height=120)
        self.score_frame.pack(padx=20, pady=6)
        self.score_frame.pack_propagate(False)
        self.score_lbl = ctk.CTkLabel(self.score_frame, text="—",
                                      font=_mono(44, "bold"), text_color=theme.FG)
        self.score_lbl.pack(pady=(16, 0))
        self.sev_lbl = ctk.CTkLabel(self.score_frame, text="", font=_mono(14, "bold"),
                                    text_color=theme.MUTED)
        self.sev_lbl.pack()
        self.vector_lbl = ctk.CTkLabel(left, text="", font=_mono(11),
                                       text_color=theme.CYAN, wraplength=220,
                                       justify="center")
        self.vector_lbl.pack(padx=16, pady=(12, 6))
        ctk.CTkButton(left, text="Copy vector", font=_mono(11), height=28,
                      fg_color=theme.PANEL_2, hover_color=theme.BORDER,
                      command=self._copy_vector).pack(padx=20, pady=(0, 16))

        # right: metric selectors
        right = ctk.CTkScrollableFrame(t, fg_color=theme.BG, corner_radius=10)
        right.grid(row=0, column=1, sticky="nsew", padx=8, pady=8)
        right.grid_columnconfigure(1, weight=1)
        self.metric_vars: dict[str, ctk.StringVar] = {}
        for i, m in enumerate(cvss.METRIC_ORDER):
            ctk.CTkLabel(right, text=cvss.METRIC_LABELS[m], font=_mono(12),
                         text_color=theme.FG, anchor="w").grid(
                row=i, column=0, sticky="w", padx=(12, 10), pady=7)
            options = list(cvss.METRIC_NAMES[m].keys())
            labels = [f"{k} · {cvss.METRIC_NAMES[m][k]}" for k in options]
            var = ctk.StringVar()
            self.metric_vars[m] = var
            ctk.CTkOptionMenu(right, variable=var, values=labels,
                              command=lambda *_: self._recompute_cvss(),
                              font=_mono(11), fg_color=theme.PANEL_2,
                              button_color=theme.PURPLE,
                              button_hover_color=theme.PURPLE_HI, width=220).grid(
                row=i, column=1, sticky="ew", padx=12, pady=7)

    # --------------------------------------------------------------- behaviors
    def _current_flaw_id(self) -> str:
        return self.flaw_var.get().split(" · ")[0]

    def _on_flaw(self, _value):
        self._sync_flaw()

    def _sync_flaw(self):
        flaw = FLAWS[self._current_flaw_id()]
        self.tid_var.set(str(flaw.default_target))
        self._set_cvss_from_vector(flaw.cvss_vector)

    def _set_cvss_from_vector(self, vector: str):
        m = cvss.Metrics.from_vector(vector)
        for key in cvss.METRIC_ORDER:
            val = getattr(m, key)
            self.metric_vars[key].set(f"{val} · {cvss.METRIC_NAMES[key][val]}")
        self._recompute_cvss()

    def _metrics_from_ui(self) -> cvss.Metrics:
        vals = {m: self.metric_vars[m].get().split(" · ")[0]
                for m in cvss.METRIC_ORDER}
        return cvss.Metrics(**vals)

    def _recompute_cvss(self):
        m = self._metrics_from_ui()
        score = m.base_score()
        sev = m.severity()
        color = theme.SEVERITY[sev]
        self.score_lbl.configure(text=f"{score:.1f}", text_color=color)
        self.sev_lbl.configure(text=sev.upper(), text_color=color)
        self.score_frame.configure(border_width=2, border_color=color)
        self.vector_lbl.configure(text=m.vector())

    def _copy_vector(self):
        self.clipboard_clear()
        self.clipboard_append(self._metrics_from_ui().vector())
        self.status_lbl.configure(text="CVSS vector copied to clipboard.")

    def _open_evidence(self):
        try:
            if sys.platform == "darwin":
                subprocess.run(["open", str(EVIDENCE_DIR)])
            elif sys.platform.startswith("win"):
                subprocess.run(["explorer", str(EVIDENCE_DIR)])
            else:
                subprocess.run(["xdg-open", str(EVIDENCE_DIR)])
        except Exception:
            webbrowser.open(EVIDENCE_DIR.as_uri())

    def _set_verdict_chip(self, state: str, text: str | None = None):
        bg, fg = theme.VERDICT.get(state, theme.VERDICT["IDLE"])
        self.verdict_chip.configure(text=f"  {text or state}  ",
                                    fg_color=bg, text_color=fg)

    # ------------------------------------------------------------- run control
    def _busy(self) -> bool:
        return bool(self.worker and self.worker.is_alive())

    def _begin_run(self, label: str):
        self.log_view.clear(); self.net_view.clear()
        self.inspect_view.clear(); self.loot_view.clear()
        self.shot_label.configure(image=None, text="(running…)")
        self._shot_img = None
        self._abort = False
        self.launch_btn.configure(state="disabled")
        self.runall_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self._set_verdict_chip("RUNNING")
        self.status_lbl.configure(text=label)
        self.tabs.set("⚔ Attack Log")
        self.engine = AttackEngine(self._emit, EVIDENCE_DIR)

    def _common_args(self):
        return (self.url_var.get(), self.attacker_var.get(),
                self.headless_var.get(), int(self.slow_var.get()),
                self.writes_var.get())

    def _launch(self):
        if self._busy():
            return
        try:
            target_id = int(self.tid_var.get().strip())
        except ValueError:
            self.status_lbl.configure(text="Target id must be a number.")
            return
        self._begin_run("Attack running…")
        url, attacker, headless, slow, writes = self._common_args()
        self.worker = threading.Thread(
            target=self._run_single,
            args=(url, self._current_flaw_id(), target_id, attacker, headless, slow, writes),
            daemon=True)
        self.worker.start()

    def _run_all(self):
        if self._busy():
            return
        self._begin_run("Running all flaws…")
        self.worker = threading.Thread(target=self._run_batch,
                                       args=self._common_args(), daemon=True)
        self.worker.start()

    def _run_single(self, url, flaw_id, target_id, attacker, headless, slow, writes):
        try:
            self.engine.run(url, flaw_id, target_id, attacker, headless, slow, writes)
        except Exception as e:
            self._emit("log", {"level": "err", "text": f"Fatal: {e}"})
        self._emit("finished", None)

    def _run_batch(self, url, attacker, headless, slow, writes):
        for fid, flaw in FLAWS.items():
            if self._abort:
                self._emit("log", {"level": "warn", "text": "Batch stopped."})
                break
            try:
                self.engine.run(url, fid, flaw.default_target, attacker, headless, slow, writes)
            except Exception as e:
                self._emit("log", {"level": "err", "text": f"{fid} fatal: {e}"})
        self._emit("finished", None)

    def _stop(self):
        self._abort = True
        if self.engine:
            self.engine.stop()
        self.status_lbl.configure(text="Stop requested…")

    def _save_report(self):
        from .report import results_to_markdown
        if not self.results:
            self.status_lbl.configure(text="No results yet — run a flaw first.")
            return
        ordered = [self.results[k] for k in sorted(self.results)]
        md = results_to_markdown(ordered, target=self.url_var.get())
        import datetime as _dt
        out = EVIDENCE_DIR / f"findings_{_dt.datetime.now():%Y%m%d_%H%M%S}.md"
        try:
            out.write_text(md)
            self.status_lbl.configure(text=f"Report saved: {out.name}")
            self.log_view.write(f"Report written: {out}", "good")
        except Exception as e:
            self.status_lbl.configure(text=f"Report failed: {e}")

    def _emit(self, kind: str, payload):
        self.q.put((kind, payload))

    # thread-safe UI pump
    def _pump(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                self._handle(kind, payload)
        except queue.Empty:
            pass
        self.after(80, self._pump)

    def _handle(self, kind: str, payload):
        if kind == "log":
            self.log_view.write(payload["text"], payload.get("level", "info"))
        elif kind == "network":
            self._add_network(payload)
        elif kind == "verdict":
            self.results[payload.get("flaw_id", "?")] = payload
            self._show_verdict(payload)
        elif kind == "done":
            pass  # per-flaw; buttons stay until the whole run finishes
        elif kind == "finished":
            self.launch_btn.configure(state="normal")
            self.runall_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
            opens = sum(1 for r in self.results.values() if r.get("verdict") == "OPEN")
            self.status_lbl.configure(
                text=f"Done. {len(self.results)} flaw(s) tested, {opens} OPEN. "
                     "Save report for the write-up.")

    def _add_network(self, item: dict):
        tag = "target" if item.get("is_target") else "muted"
        mark = "►" if item.get("is_target") else " "
        self.net_view.write(
            f"{mark} {item['status']}  {item['method']:4}  {item['url']}", tag)
        if item.get("is_target") and item.get("body"):
            self.net_view.write("    ┌─ response body "
                                "─────────────────────────────", "hdr")
            for line in item["body"].splitlines() or [item["body"]]:
                self.net_view.write("    │ " + line, "good")
            self.net_view.write("    └" + "─" * 40, "hdr")

    def _show_verdict(self, res: dict):
        verdict = res.get("verdict", "UNKNOWN")
        self._set_verdict_chip(verdict)
        bg, fg = theme.VERDICT.get(verdict, theme.VERDICT["UNKNOWN"])

        head = {"OPEN": "🟥 VULNERABLE — IDOR CONFIRMED",
                "CLOSED": "🟩 SECURE — access control enforced",
                "UNKNOWN": "🟧 INCONCLUSIVE",
                "SKIPPED": "⚪ SKIPPED — enable 'Allow writes' to run this",
                "ERROR": "🟧 ERROR"}.get(verdict, verdict)
        fid = res.get("flaw_id", "")
        head = f"[{fid}] {head}"
        banner = (f"{head}\n{res.get('reason','')}\n"
                  f"HTTP {res.get('http_status')} · {res.get('api_url','')}")
        self.verdict_banner.configure(text=banner, text_color=fg, fg_color=bg)

        # loot panel
        self.loot_view.clear()
        if res.get("loot"):
            self.loot_view.write("── secrets matched by loot patterns ──", "hdr")
            for s in res["loot"]:
                self.loot_view.write("  ⚑ " + s, "attack")
            self.loot_view.write("")
        parts = res.get("participants") or []
        if parts:
            self.loot_view.write(f"thread participants: {', '.join(parts)}", "muted")
        self.loot_view.write(f"acting as: {res.get('attacker','?')} "
                             f"(id {res.get('attacker_id')})\n", "muted")
        msgs = res.get("messages") or []
        if msgs:
            self.loot_view.write("── captured messages ──", "hdr")
            for m in msgs:
                self.loot_view.write(f"  {m['from']}: {m['body']}", "good")
        elif verdict == "CLOSED":
            self.loot_view.write("No data returned — the server refused the "
                                 "request. Nothing to exfiltrate.", "good")

        # inspect-element view
        self.inspect_view.clear()
        self.inspect_view.write("── GET " + res.get("api_url", "") +
                                " ──", "hdr")
        self.inspect_view.write(f"HTTP {res.get('http_status')}", "muted")
        self.inspect_view.write("\n── raw JSON response (Network → Response) ──",
                                "hdr")
        self.inspect_view.write(res.get("raw_response") or "(empty)", "good")
        if res.get("badge_text"):
            self.inspect_view.write("\n── DOM badge ──", "hdr")
            self.inspect_view.write("  " + res["badge_text"], "target")
        self.inspect_view.write("\n── rendered thread DOM (Elements) ──", "hdr")
        self.inspect_view.write(res.get("thread_dom") or "(none)", "info")

        self._load_screenshot(res.get("screenshot"))
        # reflect the flaw's scored vector
        if res.get("cvss_vector"):
            self._set_cvss_from_vector(res["cvss_vector"])

        self.status_lbl.configure(
            text=f"Done: {verdict}. Evidence in /evidence.")
        self.tabs.set("📸 Evidence")

    def _load_screenshot(self, path: str | None):
        if not path or not Path(path).exists():
            self.shot_label.configure(text="(no screenshot)", image=None)
            return
        try:
            from PIL import Image
            img = Image.open(path)
            w, h = img.size
            maxw, maxh = 460, 560
            scale = min(maxw / w, maxh / h, 1.0)
            size = (int(w * scale), int(h * scale))
            self._shot_img = ctk.CTkImage(light_image=img, dark_image=img, size=size)
            self.shot_label.configure(image=self._shot_img, text="")
        except Exception:
            self.shot_label.configure(
                image=None,
                text=f"Saved:\n{path}\n\n(preview needs Pillow's ImageTk)")

    def _on_close(self):
        if self.engine:
            self.engine.stop()
        self.destroy()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
