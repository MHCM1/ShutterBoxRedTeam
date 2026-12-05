"""
CVSS v3.1 base-score calculator.

Pure-Python implementation of the FIRST.org CVSS v3.1 base-metric equations
(https://www.first.org/cvss/v3.1/specification-document). No dependencies, so
the GUI can score a finding live as the metrics change.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

# --- metric weights, straight from the spec --------------------------------

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}          # Attack Vector
AC = {"L": 0.77, "H": 0.44}                                 # Attack Complexity
UI = {"N": 0.85, "R": 0.62}                                 # User Interaction
CIA = {"H": 0.56, "L": 0.22, "N": 0.00}                     # Conf / Integ / Avail
# Privileges Required depends on Scope (changed scope rewards the harder cases)
PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}

METRIC_NAMES = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S": {"U": "Unchanged", "C": "Changed"},
    "C": {"H": "High", "L": "Low", "N": "None"},
    "I": {"H": "High", "L": "Low", "N": "None"},
    "A": {"H": "High", "L": "Low", "N": "None"},
}
# ordered for building dropdowns
METRIC_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
METRIC_LABELS = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "S": "Scope",
    "C": "Confidentiality",
    "I": "Integrity",
    "A": "Availability",
}


def _roundup(x: float) -> float:
    """CVSS 3.1 'roundup': round up to one decimal place, integer-safe."""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def severity(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


@dataclass
class Metrics:
    AV: str = "N"
    AC: str = "L"
    PR: str = "N"
    UI: str = "N"
    S: str = "U"
    C: str = "H"
    I: str = "N"
    A: str = "N"

    def vector(self) -> str:
        return "CVSS:3.1/" + "/".join(f"{m}:{getattr(self, m)}" for m in METRIC_ORDER)

    def base_score(self) -> float:
        iss = 1 - (1 - CIA[self.C]) * (1 - CIA[self.I]) * (1 - CIA[self.A])
        if self.S == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * AV[self.AV] * AC[self.AC] * PR[self.S][self.PR] * UI[self.UI]
        if impact <= 0:
            return 0.0
        if self.S == "U":
            return _roundup(min(impact + expl, 10.0))
        return _roundup(min(1.08 * (impact + expl), 10.0))

    def severity(self) -> str:
        return severity(self.base_score())

    @classmethod
    def from_vector(cls, vector: str) -> "Metrics":
        parts = dict(
            p.split(":", 1) for p in vector.split("/") if ":" in p and not p.startswith("CVSS")
        )
        return cls(**{k: parts[k] for k in METRIC_ORDER if k in parts})


if __name__ == "__main__":
    m = Metrics.from_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    print(m.vector(), "->", m.base_score(), m.severity())
