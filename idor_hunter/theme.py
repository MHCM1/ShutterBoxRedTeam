"""Colors and fonts for the dark 'red team console' look."""

# backdrop
BG        = "#0a0b0f"   # near-black
PANEL     = "#12141c"   # cards / panels
PANEL_2   = "#191c27"   # raised inputs
BORDER    = "#262a3a"

# text
FG        = "#e6e8f0"
MUTED     = "#8b90a6"

# accents (shutterbox purple + hacker green + alert red)
PURPLE    = "#a855f7"
PURPLE_HI = "#c084fc"
GREEN     = "#22c55e"
CYAN      = "#38bdf8"
AMBER     = "#f59e0b"
RED       = "#ef4444"

# verdict chips
VERDICT = {
    "OPEN":    ("#1a0f12", RED),
    "CLOSED":  ("#0d1a12", GREEN),
    "UNKNOWN": ("#1a160d", AMBER),
    "SKIPPED": (PANEL_2, MUTED),
    "ERROR":   ("#1a160d", AMBER),
    "IDLE":    (PANEL_2, MUTED),
    "RUNNING": ("#0d1620", CYAN),
}

# severity -> color (CVSS bands)
SEVERITY = {
    "None":     MUTED,
    "Low":      GREEN,
    "Medium":   AMBER,
    "High":     "#fb923c",
    "Critical": RED,
}

# log levels -> color
LOG = {
    "info":   FG,
    "good":   GREEN,
    "warn":   AMBER,
    "err":    RED,
    "attack": PURPLE_HI,
}

MONO = "JetBrains Mono"          # falls back gracefully if absent
MONO_FALLBACK = "Consolas"
