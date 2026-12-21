#!/usr/bin/env python3
"""Sensitivity of the severity classes to the weight of business impact.

The paper computes Impact as the mean of Technical Impact (TI) and
Business Impact (BI). The OWASP Risk Rating Methodology itself says to
use the business impact where good business information exists and the
technical impact otherwise. This script therefore recomputes

    Impact(w) = (1 - w) * TI + w * BI

for w = 0, 0.25, 0.5, 0.75 and 1, for the authors' scores and for the
mean of the four independent raters, and reports what changes.

Five analyses are reported.

1. Class of each threat under each weight, authors and panel, and the
   weight at which each author Impact reaches 6.0.
2. Author and panel means of TI and BI per threat, and their differences.
3. Rank agreement between the authors and the panel mean (Spearman rho
   and Kendall tau-b) for Likelihood, Impact, TI and BI.
4. Group means of Likelihood and Impact with the cross-mode threat T14
   counted on the SA side, left out, and counted on the NSA side.
5. Order of the threats under the uniform shift of all 16 sub-factors:
   inversions and new ties relative to the published order, which arise
   because scores are clamped to the 0--9 scale.

Only the standard library is used.

Usage:
    python3 owasp_impact_weight.py
"""

import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
WEIGHTS = (0.0, 0.25, 0.5, 0.75, 1.0)

TAF = ("skill_level", "motive", "opportunity", "size")
VF = ("ease_of_discovery", "ease_of_exploit", "awareness", "intrusion_detection")
TI = ("loss_confidentiality", "loss_integrity", "loss_availability",
      "loss_accountability")
BI = ("financial_damage", "reputation_damage", "non_compliance",
      "privacy_violation")
GROUPS = {"taf": TAF, "vf": VF, "ti": TI, "bi": BI}

NSA = ("T01", "T02", "T03")
CROSS = ("T14",)


def band(x):
    return "LOW" if x < 3 else ("MEDIUM" if x < 6 else "HIGH")


def severity(lik, imp):
    pair = {band(lik), band(imp)}
    if pair == {"HIGH"}:
        return "CRITICAL"
    if pair == {"HIGH", "MEDIUM"}:
        return "HIGH"
    if pair == {"MEDIUM"} or pair == {"HIGH", "LOW"}:
        return "MEDIUM"
    if pair == {"MEDIUM", "LOW"}:
        return "LOW"
    return "NOTE"


def mean(xs):
    xs = list(xs)
    return sum(xs) / len(xs)


def load_authors():
    """Raw author sub-factor scores: {threat: {group: [four scores]}}."""
    out = {}
    with open(os.path.join(HERE, "owasp_scoring.csv"), newline="") as fh:
        for row in csv.DictReader(fh):
            out[row["threat_id"]] = {
                g: [float(row[c]) for c in cols] for g, cols in GROUPS.items()}
    return out


def load_panel():
    """Rater scores before controls: {expert: {threat: {group: [scores]}}}."""
    out = {}
    path = os.path.join(HERE, "threat-model", "panel_scores.csv")
    with open(path, newline="") as fh:
        for row in csv.DictReader(fh):
            (out.setdefault(row["expert"], {})
                .setdefault(row["threat"], {})
                .setdefault(row["group"], [])
                .append(float(row["pre"])))
    return out


def aggregates(groups):
    """(Likelihood, TI, BI) from the four group lists of one threat."""
    lik = (mean(groups["taf"]) + mean(groups["vf"])) / 2
    return lik, mean(groups["ti"]), mean(groups["bi"])


def rank(xs):
    """Average ranks, 1 = smallest."""
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    ranks = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return ranks


def pearson(a, b):
    ma, mb = mean(a), mean(b)
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    den = (sum((x - ma) ** 2 for x in a) * sum((y - mb) ** 2 for y in b)) ** 0.5
    return num / den


def spearman(a, b):
    return pearson(rank(a), rank(b))


def kendall_tau_b(a, b):
    conc = disc = ta = tb = 0
    n = len(a)
    for i in range(n):
        for j in range(i + 1, n):
            da, db = a[i] - a[j], b[i] - b[j]
            if da == 0 and db == 0:
                continue
            if da == 0:
                ta += 1
            elif db == 0:
                tb += 1
            elif da * db > 0:
                conc += 1
            else:
                disc += 1
    return (conc - disc) / (((conc + disc + ta) * (conc + disc + tb)) ** 0.5)


def counts(classes):
    return {k: sum(1 for c in classes if c == k)
            for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NOTE")}


def main():
    authors = load_authors()
    panel = load_panel()
    ids = sorted(authors)
    experts = sorted(panel)

    a = {t: aggregates(authors[t]) for t in ids}
    per_expert = {e: {t: aggregates(panel[e][t]) for t in ids} for e in experts}
    p = {t: tuple(mean(per_expert[e][t][k] for e in experts) for k in range(3))
         for t in ids}

    # 1. Classes under each weight ------------------------------------
    print("1. Severity class by weight of business impact")
    rows = []
    for label, src in (("authors", a), ("panel", p)):
        print(f"   {label}")
        print("   w(BI)  CRIT HIGH MED  LOW")
        table = {}
        for w in WEIGHTS:
            cls = {t: severity(src[t][0], (1 - w) * src[t][1] + w * src[t][2])
                   for t in ids}
            table[w] = cls
            k = counts(cls.values())
            print(f"   {w:<6} {k['CRITICAL']:<4} {k['HIGH']:<4} "
                  f"{k['MEDIUM']:<4} {k['LOW']:<4}")
        for t in ids:
            lik, ti, bi = src[t]
            rows.append([label, t, f"{lik:.3f}", f"{ti:.3f}", f"{bi:.3f}"]
                        + [f"{(1 - w) * ti + w * bi:.3f}" for w in WEIGHTS]
                        + [table[w][t] for w in WEIGHTS])
        if label == "authors":
            base = table[0.5]
            assert [base[t] for t in NSA].count("CRITICAL") == 2
            assert counts(base.values()) == {
                "CRITICAL": 2, "HIGH": 6, "MEDIUM": 7, "LOW": 0, "NOTE": 0}
            assert counts(table[0.0].values())["CRITICAL"] == 0
        else:
            assert all(counts(table[w].values())["CRITICAL"] == 0
                       for w in WEIGHTS)
        print()

    print("   Weight of business impact at which the author Impact reaches 6.0")
    for t in ids:
        lik, ti, bi = a[t]
        if (ti < 6) != (bi < 6):
            w = (6 - ti) / (bi - ti)
            side = "at or above" if bi > ti else "at or below"
            print(f"   {t}  Likelihood {lik:.3f}  TI {ti:.2f}  BI {bi:.2f}  "
                  f"Impact is HIGH {side} w = {w:.3f}")
    print()

    out = os.path.join(HERE, "threat-model", "impact_weight_sensitivity.csv")
    with open(out, "w", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["scorer", "threat", "likelihood", "technical_impact",
                     "business_impact"]
                    + [f"impact_w{int(w * 100):03d}" for w in WEIGHTS]
                    + [f"class_w{int(w * 100):03d}" for w in WEIGHTS])
        wr.writerows(rows)

    # 2. TI and BI, authors against panel -----------------------------
    print("2. Technical and business impact, authors and panel mean")
    print("   threat  TI auth  TI panel  diff   BI auth  BI panel  diff")
    for t in ids:
        print(f"   {t}     {a[t][1]:5.2f}    {p[t][1]:5.2f}   {a[t][1] - p[t][1]:+5.2f}"
              f"    {a[t][2]:5.2f}    {p[t][2]:5.2f}   {a[t][2] - p[t][2]:+5.2f}")
    d_ti = mean(a[t][1] - p[t][1] for t in ids)
    d_bi = mean(a[t][2] - p[t][2] for t in ids)
    print(f"   mean    {mean(a[t][1] for t in ids):5.2f}    "
          f"{mean(p[t][1] for t in ids):5.2f}   {d_ti:+5.2f}    "
          f"{mean(a[t][2] for t in ids):5.2f}    "
          f"{mean(p[t][2] for t in ids):5.2f}   {d_bi:+5.2f}")
    print(f"   threats with BI above TI: authors "
          f"{sum(1 for t in ids if a[t][2] > a[t][1])} of {len(ids)}, panel "
          f"{sum(1 for t in ids if p[t][2] > p[t][1])} of {len(ids)}")
    for e in experts:
        print(f"   {e}  mean TI {mean(per_expert[e][t][1] for t in ids):.2f}  "
              f"mean BI {mean(per_expert[e][t][2] for t in ids):.2f}  "
              f"BI above TI in "
              f"{sum(1 for t in ids if per_expert[e][t][2] > per_expert[e][t][1])}"
              f" of {len(ids)}")
    print()

    # 3. Rank agreement ------------------------------------------------
    print("3. Rank agreement, authors against panel mean (n = 15)")
    print("   quantity     Spearman  Kendall tau-b  Pearson")
    series = (
        ("Likelihood", [a[t][0] for t in ids], [p[t][0] for t in ids]),
        ("Impact", [(a[t][1] + a[t][2]) / 2 for t in ids],
         [(p[t][1] + p[t][2]) / 2 for t in ids]),
        ("TI", [a[t][1] for t in ids], [p[t][1] for t in ids]),
        ("BI", [a[t][2] for t in ids], [p[t][2] for t in ids]),
    )
    for name, x, y in series:
        print(f"   {name:<12} {spearman(x, y):6.2f}    {kendall_tau_b(x, y):6.2f}"
              f"         {pearson(x, y):6.2f}")
    print()

    # 4. Grouping of T14 ----------------------------------------------
    print("4. Group means with T14 on the SA side, left out, on the NSA side")
    sa = [t for t in ids if t not in NSA and t not in CROSS]
    for label, src in (("authors", a), ("panel", p)):
        def m(group, k):
            if k == 0:
                return mean(src[t][0] for t in group)
            return mean((src[t][1] + src[t][2]) / 2 for t in group)
        print(f"   {label}")
        for name, g1, g2 in (
                ("T14 with SA", list(NSA), sa + list(CROSS)),
                ("T14 left out", list(NSA), sa),
                ("T14 with NSA", list(NSA) + list(CROSS), sa)):
            print(f"   {name:<13} Likelihood {m(g1, 0):.2f} / {m(g2, 0):.2f} "
                  f"(gap {m(g1, 0) - m(g2, 0):+.2f})   "
                  f"Impact {m(g1, 1):.2f} / {m(g2, 1):.2f}")
    print()

    # 5. Order under the uniform shift --------------------------------
    print("5. Order of the threats under the uniform shift (authors)")
    print("   shift  clamped  Likelihood inv/ties  Impact inv/ties")
    base_l = [a[t][0] for t in ids]
    base_i = [(a[t][1] + a[t][2]) / 2 for t in ids]

    def changes(base, new):
        inv = ties = 0
        for i in range(len(base)):
            for j in range(i + 1, len(base)):
                if base[i] == base[j]:
                    continue
                d0, d1 = base[i] - base[j], new[i] - new[j]
                if abs(d1) < 1e-9:
                    ties += 1
                elif d0 * d1 < 0:
                    inv += 1
        return inv, ties

    for d in range(-3, 4):
        clamped = 0
        new_l, new_i = [], []
        for t in ids:
            g = {}
            for name, vals in authors[t].items():
                moved = [v + d for v in vals]
                clamped += sum(1 for v in moved if v < 0 or v > 9)
                g[name] = [min(9.0, max(0.0, v)) for v in moved]
            lik, ti, bi = aggregates(g)
            new_l.append(lik)
            new_i.append((ti + bi) / 2)
        li, lt = changes(base_l, new_l)
        ii, it = changes(base_i, new_i)
        print(f"   {d:+d}     {clamped:<7}  {li} / {lt:<16}  {ii} / {it}")
        if d <= 0:
            assert (li, lt, ii, it) == (0, 0, 0, 0)
        assert li == 0


if __name__ == "__main__":
    main()
