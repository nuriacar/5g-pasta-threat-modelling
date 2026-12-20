#!/usr/bin/env python3
"""Perturbation analysis of the OWASP severity classification.

The script is a Monte Carlo perturbation analysis. It is not a bootstrap:
nothing is resampled from observed data. It does not model how experts
actually disagree; it only shows how far the published classes move when
the 240 sub-factor scores are disturbed in three stylised ways.

Severity is read from the overall severity matrix of the OWASP Risk
Rating Methodology. Likelihood and Impact are each banded (LOW below 3,
MEDIUM from 3 to below 6, HIGH from 6 to 9) and combined:

    HIGH x HIGH                  CRITICAL
    HIGH x MEDIUM (either way)   HIGH
    MEDIUM x MEDIUM              MEDIUM
    HIGH x LOW (either way)      MEDIUM
    MEDIUM x LOW (either way)    LOW
    LOW x LOW                    NOTE

Three analyses are reported.

1. Uniform shift: all 16 sub-factors of every threat moved by the same
   amount, from -3 to +3, with the class of each threat under each shift.
2. Independent perturbation: every sub-factor score moved independently,
   under two models, {-1, +1} and {-1, 0, +1}, each with equal
   probability, clamped to the 0--9 scale.
3. Correlated scenario: the eight Likelihood sub-factors of the SA group
   raised together by 0.5, 1.0, 1.5 and 2.0, as would happen if attacker
   tooling for SA surfaces matured.

Usage:
    python3 owasp_perturbation.py            # N = 100000
    python3 owasp_perturbation.py 10000
"""

import csv
import os
import random
import sys

# OWASP sub-factor scores and threat identifiers. They are read from the
# scores file shipped with this artefact, so the script is self-contained.
# Each row of owasp_scoring.csv is a threat identifier followed by the 22
# values indexed above (four raw TAF, TAF aggregate, four raw VF, VF
# aggregate, Likelihood, four raw TI, TI aggregate, four raw BI, BI
# aggregate, Impact). The aggregates are recomputed from the raw columns
# below, so the stored aggregates are read but not used for classification.
def _load_owasp(path):
    ids, table = [], {}
    with open(path, newline="") as fh:
        reader = csv.reader(fh)
        next(reader)  # header
        for row in reader:
            if not row:
                continue
            ids.append(row[0])
            table[row[0]] = tuple(float(x) for x in row[1:])
    return ids, table


VULN_IDS, OWASP = _load_owasp(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "owasp_scoring.csv"))

# Raw sub-factor column indices within the OWASP tuples
# (0-3 TAF, 4 TAF agg, 5-8 VF, 9 VF agg, 10 Likelihood,
#  11-14 TI, 15 TI agg, 16-19 BI, 20 BI agg, 21 Impact)
TAF_COLS = (0, 1, 2, 3)
VF_COLS = (5, 6, 7, 8)
TI_COLS = (11, 12, 13, 14)
BI_COLS = (16, 17, 18, 19)
LIK_COLS = TAF_COLS + VF_COLS
RAW_COLS = TAF_COLS + VF_COLS + TI_COLS + BI_COLS

# Mode groups follow the paper's counting convention: the NSA group holds
# the three NSA-mode threats, the SA group holds the eleven SA-mode
# threats plus the cross-mode threat V-T14.
NSA = ("V-T01", "V-T02", "V-T03")
SA = tuple(t for t in VULN_IDS if t not in NSA)
SEED = 20261009

MATRIX = {
    ("H", "H"): "CRITICAL",
    ("H", "M"): "HIGH", ("M", "H"): "HIGH",
    ("M", "M"): "MEDIUM", ("H", "L"): "MEDIUM", ("L", "H"): "MEDIUM",
    ("M", "L"): "LOW", ("L", "M"): "LOW",
    ("L", "L"): "NOTE",
}


RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NOTE": 0}


def band(x):
    if x >= 6.0:
        return "H"
    if x >= 3.0:
        return "M"
    return "L"


def severity(lik, imp):
    return MATRIX[(band(lik), band(imp))]


def aggregates(row):
    taf = sum(row[c] for c in TAF_COLS) / 4.0
    vf = sum(row[c] for c in VF_COLS) / 4.0
    ti = sum(row[c] for c in TI_COLS) / 4.0
    bi = sum(row[c] for c in BI_COLS) / 4.0
    return (taf + vf) / 2.0, (ti + bi) / 2.0


def classify(scores):
    return {tid: severity(*aggregates(scores[tid])) for tid in VULN_IDS}


def shifted(delta, cols=RAW_COLS, group=VULN_IDS, clamp=True):
    out = {}
    for tid in VULN_IDS:
        row = list(OWASP[tid])
        if tid in group:
            for c in cols:
                v = row[c] + delta
                row[c] = min(9, max(0, v)) if clamp else v
        out[tid] = tuple(row)
    return out


def counts(c, group):
    labels = [c[t] for t in group]
    return {k: labels.count(k)
            for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NOTE")}


def uniform_shift():
    print("1. Uniform shift of all 16 sub-factors")
    print(f"{'scenario':<10} {'group':<4} CRIT HIGH MED  LOW  NOTE")
    for delta in range(-3, 4):
        name = "baseline" if delta == 0 else f"{delta:+d}"
        c = classify(shifted(delta))
        for gname, group in (("NSA", NSA), ("SA", SA)):
            k = counts(c, group)
            print(f"{name:<10} {gname:<4} {k['CRITICAL']:<4} {k['HIGH']:<4} "
                  f"{k['MEDIUM']:<4} {k['LOW']:<4} {k['NOTE']}")
    print()
    print("   Class of each threat under each shift (-3 .. +3)")
    table = {d: classify(shifted(d)) for d in range(-3, 4)}
    for t in VULN_IDS:
        print(f"   {t}  " + "  ".join(f"{table[d][t]:<8}" for d in range(-3, 4)))
    for d in range(-3, 4):
        best = max(RANK[v] for v in table[d].values())
        legacy = [t for t in NSA if RANK[table[d][t]] == best]
        print(f"   shift {d:+d}: highest occupied class held by NSA threats {legacy}")


def independent(n, steps, label):
    rng = random.Random(SEED)
    base = classify(OWASP)
    stat = {"nsa_ge1_critical": 0, "sa_zero_critical": 0,
            "joint": 0, "all_15_classes_unchanged": 0,
            "nsa_in_top_class": 0, "nsa_alone_in_top_class": 0}
    lo, hi = 99, -1
    for _ in range(n):
        s = {}
        for tid in VULN_IDS:
            row = list(OWASP[tid])
            for col in RAW_COLS:
                row[col] = min(9, max(0, row[col] + rng.choice(steps)))
            s[tid] = row
        c = classify(s)
        nsa = [c[t] for t in NSA]
        sa = [c[t] for t in SA]
        a = "CRITICAL" in nsa
        b = "CRITICAL" not in sa
        stat["nsa_ge1_critical"] += a
        stat["sa_zero_critical"] += b
        stat["joint"] += a and b
        stat["all_15_classes_unchanged"] += c == base
        best = max(RANK[v] for v in c.values())
        nsa_top = any(RANK[v] == best for v in nsa)
        stat["nsa_in_top_class"] += nsa_top
        stat["nsa_alone_in_top_class"] += (
            nsa_top and not any(RANK[v] == best for v in sa))
        lo, hi = min(lo, sa.count("HIGH")), max(hi, sa.count("HIGH"))
    print(f"2. Independent perturbation, steps {label}, N = {n}")
    for k, v in stat.items():
        print(f"   {k:<26} {100.0 * v / n:5.1f}%")
    print(f"   sa_high_count_range        {lo}..{hi}")


def correlated():
    print("3. SA Likelihood sub-factors raised together")
    for delta in (0.5, 1.0, 1.5, 2.0):
        c = classify(shifted(delta, cols=LIK_COLS, group=SA, clamp=True))
        crit = [t for t in SA if c[t] == "CRITICAL"]
        print(f"   +{delta:<4} SA CRITICAL = {len(crit)} {crit}")


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
    base = classify(OWASP)
    print("baseline:", base)
    assert [base[t] for t in NSA].count("CRITICAL") == 2
    sa = [base[t] for t in SA]
    assert "CRITICAL" not in sa and sa.count("HIGH") == 6
    uniform_shift()
    independent(n, (-1, 1), "{-1, +1}")
    independent(n, (-1, 0, 1), "{-1, 0, +1}")
    correlated()


if __name__ == "__main__":
    main()
