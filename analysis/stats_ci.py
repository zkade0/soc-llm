#!/usr/bin/env python3
"""Error bars for every headline number (V8-PLAN.md R5). Stdlib only.
  boot_ci(xs)            percentile bootstrap CI of a mean (recall over planted instances = mean of 0/1 hits)
  wilson(k, n)           Wilson score interval for a proportion (exact-ish when n is small or k is 0 or n)
  auc(pos, neg)          ROC AUC (Mann-Whitney)
  boot_auc_ci(pos, neg)  bootstrap CI of an AUC (positives and negatives resampled separately)
  delong(y, a, b)        paired DeLong test: AUC(a) vs AUC(b) scored on the same items -> (auc_a, auc_b, z, p)
  python3 stats_ci.py    self-check"""
import math, random


def boot_ci(xs, stat=None, n=2000, alpha=0.05, seed=0):
    xs = list(xs)
    if not xs:
        return (float("nan"),) * 3
    stat = stat or (lambda v: sum(v) / len(v))
    r = random.Random(seed)
    bs = sorted(stat([xs[r.randrange(len(xs))] for _ in xs]) for _ in range(n))
    return stat(xs), bs[int(alpha / 2 * n)], bs[min(n - 1, int((1 - alpha / 2) * n))]


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def auc(pos, neg):
    if not pos or not neg:
        return float("nan")
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    rank, i, rs = {}, 0, 0.0  # average ranks for ties
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]:
            j += 1
        for k in range(i, j):
            if allv[k][1]:
                rs += (i + j + 1) / 2
        i = j
    return (rs - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def boot_auc_ci(pos, neg, n=1000, alpha=0.05, seed=0):
    r = random.Random(seed)
    bs = sorted(auc([pos[r.randrange(len(pos))] for _ in pos], [neg[r.randrange(len(neg))] for _ in neg]) for _ in range(n))
    return auc(pos, neg), bs[int(alpha / 2 * n)], bs[min(n - 1, int((1 - alpha / 2) * n))]


def _midrank(x):
    order = sorted(range(len(x)), key=lambda i: x[i])
    r, i = [0.0] * len(x), 0
    while i < len(order):
        j = i
        while j < len(order) and x[order[j]] == x[order[i]]:
            j += 1
        for k in range(i, j):
            r[order[k]] = (i + j + 1) / 2
        i = j
    return r


def delong(y, a, b):
    """DeLong, DeLong & Clarke-Pearson (1988), fast midrank form (Sun & Xu 2014). Two-sided p from the normal."""
    pos = [i for i, v in enumerate(y) if v]
    neg = [i for i, v in enumerate(y) if not v]
    m, n = len(pos), len(neg)
    if m < 2 or n < 2:
        return float("nan"), float("nan"), float("nan"), float("nan")
    v10, v01, aucs = [], [], []
    for s in (a, b):
        tx, ty, tz = _midrank([s[i] for i in pos]), _midrank([s[i] for i in neg]), _midrank([s[i] for i in pos + neg])
        aucs.append(sum(tz[:m]) / (m * n) - (m + 1) / (2 * n))
        v10.append([(tz[k] - tx[k]) / n for k in range(m)])
        v01.append([1 - (tz[m + k] - ty[k]) / m for k in range(n)])
    cov = lambda u, v: sum((p - sum(u) / len(u)) * (q - sum(v) / len(v)) for p, q in zip(u, v)) / (len(u) - 1)
    var = (cov(v10[0], v10[0]) + cov(v10[1], v10[1]) - 2 * cov(v10[0], v10[1])) / m \
        + (cov(v01[0], v01[0]) + cov(v01[1], v01[1]) - 2 * cov(v01[0], v01[1])) / n
    if var <= 0:
        return aucs[0], aucs[1], 0.0, 1.0
    z = (aucs[0] - aucs[1]) / math.sqrt(var)
    return aucs[0], aucs[1], z, math.erfc(abs(z) / math.sqrt(2))


def fmt(t, pct=True):
    m, lo, hi = t
    if m != m:
        return "n/a"
    return f"{m:.0%} [{lo:.0%}-{hi:.0%}]" if pct else f"{m:.3f} [{lo:.3f}-{hi:.3f}]"


if __name__ == "__main__":
    m, lo, hi = boot_ci([1] * 80 + [0] * 20)
    assert abs(m - 0.8) < 1e-9 and 0.70 < lo < 0.8 < hi < 0.9, (m, lo, hi)
    p, lo, hi = wilson(0, 10)
    assert p == 0 and lo == 0 and 0.2 < hi < 0.35
    assert auc([3, 4], [1, 2]) == 1.0 and auc([1, 2], [3, 4]) == 0.0 and auc([1], [1]) == 0.5
    a, lo, hi = boot_auc_ci([0.9, 0.8, 0.7, 0.4], [0.5, 0.3, 0.2, 0.1])
    assert abs(a - 0.9375) < 1e-9 and lo <= a <= hi
    r = random.Random(5)
    y = [1] * 60 + [0] * 140
    good = [r.gauss(1.5 * v, 1) for v in y]
    bad = [r.gauss(0.3 * v, 1) for v in y]
    aa, ab, z, p = delong(y, good, bad)
    assert abs(aa - auc([g for g, v in zip(good, y) if v], [g for g, v in zip(good, y) if not v])) < 1e-9
    assert aa > ab and p < 0.001, (aa, ab, z, p)
    assert delong(y, good, good)[3] == 1.0
    print("stats_ci self-check ok")
