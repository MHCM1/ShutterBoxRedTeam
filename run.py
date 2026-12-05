#!/usr/bin/env python3
"""
ShutterBox Red Team — IDOR Hunter launcher.

Usage:
    python run.py

First run only:
    pip install -r requirements.txt
    python -m playwright install chromium
"""
import sys


def _die(msg: str) -> "None":
    print("\n" + "=" * 64)
    print(msg)
    print("=" * 64 + "\n")
    sys.exit(1)


def main():
    try:
        import customtkinter  # noqa: F401
    except ImportError:
        _die("customtkinter is not installed.\n"
             "  pip install -r requirements.txt")
    try:
        import playwright  # noqa: F401
    except ImportError:
        _die("playwright is not installed.\n"
             "  pip install -r requirements.txt\n"
             "  python -m playwright install chromium")

    from idor_hunter.gui import main as gui_main
    gui_main()


if __name__ == "__main__":
    main()
