"""CVSS v3.1 base score calculator for valid base metric vectors."""
import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}

def roundup(value: float) -> float:
    return math.ceil(value * 10 - 1e-10) / 10

def calculate_cvss(vector: str) -> float:
    parts = {}
    for item in vector.replace("CVSS:3.1/", "").split("/"):
        if ":" in item:
            k, v = item.split(":", 1)
            parts[k] = v
    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    if any(k not in parts for k in required):
        raise ValueError("Vector must include AV, AC, PR, UI, S, C, I and A.")
    if parts["AV"] not in AV or parts["AC"] not in AC or parts["UI"] not in UI:
        raise ValueError("Invalid AV, AC or UI metric.")
    if parts["S"] not in ("U", "C") or any(parts[k] not in CIA for k in ("C","I","A")):
        raise ValueError("Invalid scope or CIA metric.")
    pr_map = PR_U if parts["S"] == "U" else PR_C
    if parts["PR"] not in pr_map:
        raise ValueError("Invalid PR metric.")
    exploitability = 8.22 * AV[parts["AV"]] * AC[parts["AC"]] * pr_map[parts["PR"]] * UI[parts["UI"]]
    impact = 1 - ((1-CIA[parts["C"]]) * (1-CIA[parts["I"]]) * (1-CIA[parts["A"]]))
    if impact <= 0:
        return 0.0
    if parts["S"] == "U":
        impact_sub = 6.42 * impact
    else:
        impact_sub = 7.52 * (impact - 0.029) - 3.25 * ((impact - 0.02) ** 15)
    if impact_sub <= 0:
        return 0.0
    if parts["S"] == "U":
        base = min(impact_sub + exploitability, 10)
    else:
        base = min(1.08 * (impact_sub + exploitability), 10)
    return roundup(base)

def severity_for(score: float) -> str:
    if score == 0: return "None"
    if score < 4: return "Low"
    if score < 7: return "Medium"
    if score < 9: return "High"
    return "Critical"
