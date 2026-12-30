#!/usr/bin/env python3
"""Digital-twin fidelity checker for live vs. lab RTT and qtype distributions.

Implements the convergence metrics from docs/labs/emulation.md (Section 6.1,
arXiv:2606.24853) using pure Python standard library (zero external deps):
  - Exact 1D 1-Wasserstein (Earth Mover's) distance W1 (ms)
  - Two-sample Kolmogorov-Smirnov statistic D_{n,m} and critical values
  - Median bias |median(F_lab) - median(F_live)| (ms)
  - Jensen-Shannon divergence (JSD, bits in [0, 1]) for RTT histograms and qtypes
  - Overall fidelity verdict: "high", "moderate", or "low"

Accepted input JSON formats (for both --live and --lab):
  1. Object: {"rtts_ms": [12.1, 13.4, ...], "qtypes": {"A": 80, "AAAA": 20}}
     (also accepts keys "rtt_ms" and "qtype_counts")
  2. List of probe records: [{"rtt_ms": 12.1, "qtype": "A"}, ...]

Usage:
  python3 labs/fabric/scripts/check-twin.py --live live.json --lab lab.json
  python3 labs/fabric/scripts/check-twin.py --live live.json --lab lab.json --bins 20 --fail-below moderate
"""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import statistics
import sys
from typing import Any


# Asymptotic KS critical factors c(alpha) from emulation.md Section 6.1.
KS_C_005 = 1.358
KS_C_001 = 1.628
MIN_RECOMMENDED_SAMPLES = 100
VERDICT_ORDER = {"low": 0, "moderate": 1, "high": 2}


def parse_sample_payload(payload: Any) -> tuple[list[float], dict[str, int]]:
    """Extract (rtts_ms, qtype_counts) from a JSON-decoded payload."""
    rtts: list[float] = []
    qtypes: dict[str, int] = {}

    if isinstance(payload, dict):
        raw_rtts = payload.get("rtts_ms")
        if raw_rtts is None:
            raw_rtts = payload.get("rtt_ms")
        if isinstance(raw_rtts, list):
            for val in raw_rtts:
                if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                    if val < 0.0:
                        raise ValueError(f"Negative RTT sample encountered: {val}")
                    rtts.append(float(val))
        raw_qtypes = payload.get("qtypes")
        if raw_qtypes is None:
            raw_qtypes = payload.get("qtype_counts")
        if isinstance(raw_qtypes, dict):
            for k, v in raw_qtypes.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
                    qtypes[str(k).upper()] = int(v)
        # Allow nested list of probes under "samples" or "probes"
        if not rtts and not qtypes:
            for key in ("samples", "probes"):
                if isinstance(payload.get(key), list):
                    return parse_sample_payload(payload[key])
    elif isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            val = item.get("rtt_ms")
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
                if val < 0.0:
                    raise ValueError(f"Negative RTT sample encountered: {val}")
                rtts.append(float(val))
            qt = item.get("qtype")
            if isinstance(qt, str) and qt.strip():
                key = qt.strip().upper()
                qtypes[key] = qtypes.get(key, 0) + 1
    else:
        raise ValueError("Unsupported JSON payload structure; expected object or list.")

    return rtts, qtypes


def wasserstein_1d_exact(xs: list[float], ys: list[float]) -> float:
    """Compute exact 1D 1-Wasserstein distance between two empirical samples."""
    if not xs or not ys:
        raise ValueError("Both RTT sample lists must be non-empty.")

    sx = sorted(xs)
    sy = sorted(ys)
    nx = len(sx)
    ny = len(sy)

    # Sweep sorted event points; integrate |F_x(t) - F_y(t)| over constant intervals.
    i = 0
    j = 0
    prev_t: float | None = None
    area = 0.0

    while i < nx or j < ny:
        if i < nx and (j >= ny or sx[i] <= sy[j]):
            t = sx[i]
        else:
            t = sy[j]

        if prev_t is not None and t > prev_t:
            fx = i / nx
            fy = j / ny
            area += abs(fx - fy) * (t - prev_t)

        while i < nx and sx[i] == t:
            i += 1
        while j < ny and sy[j] == t:
            j += 1
        prev_t = t

    return area


def ks_two_sample(xs: list[float], ys: list[float]) -> dict[str, Any]:
    """Compute two-sample Kolmogorov-Smirnov statistic D_{n,m} and thresholds."""
    if not xs or not ys:
        raise ValueError("Both RTT sample lists must be non-empty.")

    sx = sorted(xs)
    sy = sorted(ys)
    nx = len(sx)
    ny = len(sy)

    i = 0
    j = 0
    max_diff = 0.0

    while i < nx or j < ny:
        if i < nx and (j >= ny or sx[i] <= sy[j]):
            t = sx[i]
        else:
            t = sy[j]

        while i < nx and sx[i] == t:
            i += 1
        while j < ny and sy[j] == t:
            j += 1

        diff = abs((i / nx) - (j / ny))
        if diff > max_diff:
            max_diff = diff

    scale = math.sqrt((nx + ny) / (nx * ny))
    crit_005 = KS_C_005 * scale
    crit_001 = KS_C_001 * scale

    return {
        "d_stat": round(max_diff, 6),
        "critical_005": round(crit_005, 6),
        "critical_001": round(crit_001, 6),
        "reject_005": max_diff > crit_005,
        "reject_001": max_diff > crit_001,
    }


def _kl_bits(p: list[float], m: list[float]) -> float:
    total = 0.0
    for pi, mi in zip(p, m):
        if pi > 0.0 and mi > 0.0:
            total += pi * math.log2(pi / mi)
    return total


def jensen_shannon_bits(p: list[float], q: list[float]) -> float:
    """Compute symmetric Jensen-Shannon divergence in bits, bounded in [0, 1]."""
    sp = sum(p)
    sq = sum(q)
    if sp <= 0.0 or sq <= 0.0:
        raise ValueError("Probability vectors must have positive total mass.")
    pn = [v / sp for v in p]
    qn = [v / sq for v in q]
    m = [0.5 * (pi + qi) for pi, qi in zip(pn, qn)]
    jsd = 0.5 * _kl_bits(pn, m) + 0.5 * _kl_bits(qn, m)
    return max(0.0, min(1.0, jsd))


def rtt_histogram_jsd(xs: list[float], ys: list[float], bins: int | None = None) -> tuple[float, int]:
    """Compute JSD (bits) over shared equal-width histogram bins for two RTT lists."""
    lo = min(min(xs), min(ys))
    hi = max(max(xs), max(ys))
    if hi <= lo:
        return 0.0, 1

    if bins is None:
        n_total = len(xs) + len(ys)
        bins = max(5, min(50, int(round(math.sqrt(n_total)))))
    bins = max(1, int(bins))

    width = (hi - lo) / bins
    hx = [0.0] * bins
    hy = [0.0] * bins

    for val in xs:
        idx = int((val - lo) / width)
        if idx >= bins:
            idx = bins - 1
        hx[idx] += 1.0
    for val in ys:
        idx = int((val - lo) / width)
        if idx >= bins:
            idx = bins - 1
        hy[idx] += 1.0

    return jensen_shannon_bits(hx, hy), bins


def qtype_jsd(live_qtypes: dict[str, int], lab_qtypes: dict[str, int]) -> float | None:
    """Compute categorical JSD (bits) between live and lab query-type histograms."""
    if not live_qtypes or not lab_qtypes:
        return None
    keys = sorted(set(live_qtypes) | set(lab_qtypes))
    p = [float(live_qtypes.get(k, 0)) for k in keys]
    q = [float(lab_qtypes.get(k, 0)) for k in keys]
    if sum(p) <= 0.0 or sum(q) <= 0.0:
        return None
    return jensen_shannon_bits(p, q)


def classify_verdict(
    median_bias_ms: float,
    w1_ms: float,
    live_median_ms: float,
    rtt_jsd_bits: float,
    qt_jsd_bits: float | None,
) -> tuple[str, dict[str, Any]]:
    """Assign high / moderate / low twin-fidelity verdict using emulation.md Section 6.1."""
    high_w1_limit = max(3.0, 0.10 * live_median_ms)
    mod_w1_limit = max(8.0, 0.25 * live_median_ms)

    qt_ok_high = (qt_jsd_bits is None) or (qt_jsd_bits <= 0.05)
    qt_ok_mod = (qt_jsd_bits is None) or (qt_jsd_bits <= 0.20)

    if (
        median_bias_ms <= 2.0
        and w1_ms <= high_w1_limit
        and rtt_jsd_bits <= 0.15
        and qt_ok_high
    ):
        verdict = "high"
    elif (
        median_bias_ms <= 5.0
        and w1_ms <= mod_w1_limit
        and rtt_jsd_bits <= 0.35
        and qt_ok_mod
    ):
        verdict = "moderate"
    else:
        verdict = "low"

    thresholds = {
        "high_median_bias_ms": 2.0,
        "high_w1_limit_ms": round(high_w1_limit, 4),
        "high_rtt_jsd_bits": 0.15,
        "high_qtype_jsd_bits": 0.05,
        "moderate_median_bias_ms": 5.0,
        "moderate_w1_limit_ms": round(mod_w1_limit, 4),
        "moderate_rtt_jsd_bits": 0.35,
        "moderate_qtype_jsd_bits": 0.20,
    }
    return verdict, thresholds


def compare_twin(
    live_rtts: list[float],
    lab_rtts: list[float],
    live_qtypes: dict[str, int] | None = None,
    lab_qtypes: dict[str, int] | None = None,
    bins: int | None = None,
) -> dict[str, Any]:
    """Compare live and lab RTT/qtype samples and return fidelity report."""
    w1 = wasserstein_1d_exact(live_rtts, lab_rtts)
    ks = ks_two_sample(live_rtts, lab_rtts)
    live_med = float(statistics.median(live_rtts))
    lab_med = float(statistics.median(lab_rtts))
    signed_bias = lab_med - live_med
    median_bias = abs(signed_bias)
    jsd_rtt, used_bins = rtt_histogram_jsd(live_rtts, lab_rtts, bins=bins)
    jsd_qt = qtype_jsd(live_qtypes or {}, lab_qtypes or {})

    verdict, thresholds = classify_verdict(
        median_bias_ms=median_bias,
        w1_ms=w1,
        live_median_ms=live_med,
        rtt_jsd_bits=jsd_rtt,
        qt_jsd_bits=jsd_qt,
    )

    n_live = len(live_rtts)
    n_lab = len(lab_rtts)
    low_sample = n_live < MIN_RECOMMENDED_SAMPLES or n_lab < MIN_RECOMMENDED_SAMPLES

    return {
        "n_live": n_live,
        "n_lab": n_lab,
        "live_median_ms": round(live_med, 6),
        "lab_median_ms": round(lab_med, 6),
        "median_bias_ms": round(median_bias, 6),
        "signed_median_bias_ms": round(signed_bias, 6),
        "wasserstein_1d_ms": round(w1, 6),
        "ks": ks,
        "jsd_rtt_bits": round(jsd_rtt, 6),
        "jsd_rtt_bins": used_bins,
        "jsd_qtype_bits": round(jsd_qt, 6) if jsd_qt is not None else None,
        "low_sample_warning": low_sample,
        "verdict": verdict,
        "thresholds": thresholds,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Measure digital-twin fidelity between live and lab RTT/qtype JSON files."
    )
    ap.add_argument("--live", required=True, help="Path to live/reference RTT/qtype JSON file")
    ap.add_argument("--lab", required=True, help="Path to lab/emulated RTT/qtype JSON file")
    ap.add_argument("--bins", type=int, default=None, help="Shared RTT histogram bin count for JSD")
    ap.add_argument(
        "--fail-below",
        choices=("moderate", "high"),
        default=None,
        help="Exit with status 1 if verdict falls below this level",
    )
    args = ap.parse_args(argv)

    live_payload = json.loads(pathlib.Path(args.live).read_text(encoding="utf-8"))
    lab_payload = json.loads(pathlib.Path(args.lab).read_text(encoding="utf-8"))

    live_rtts, live_qtypes = parse_sample_payload(live_payload)
    lab_rtts, lab_qtypes = parse_sample_payload(lab_payload)

    report = compare_twin(live_rtts, lab_rtts, live_qtypes, lab_qtypes, bins=args.bins)
    print(json.dumps(report, indent=2))

    if args.fail_below is not None:
        if VERDICT_ORDER[report["verdict"]] < VERDICT_ORDER[args.fail_below]:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
