#!/usr/bin/env python3
"""M/M/1/K + Token-Bucket sizing calculator for Nokia SR Linux cpm-filter policers.

Mirrors WhiteDNS C++ FabricMath::analyze_policer() so lab operators can size
distributed-policer rates and burst limits from measured DNS/BGP packet rates.

Usage:
  python3 labs/fabric/scripts/policer-calc.py --lambda-pps 350 --mu-pps 500 --queue-k 32 --burst 200 --window 1.0
"""

from __future__ import annotations

import argparse
import json
import math


def analyze(lambda_pps: float, mu_pps: float, queue_k: int, burst: float, window: float) -> dict:
    lam = max(0.0, lambda_pps)
    mu = max(mu_pps, 1e-9)
    K = max(0, int(queue_k))
    rho = lam / mu
    envelope = max(0.0, burst) + lam * max(0.0, window)

    if abs(rho - 1.0) < 1e-9:
        p0 = 1.0 / (K + 1.0)
        drop_prob = p0
        mean_q = K * 0.5
    elif rho < 1.0:
        rk = rho ** (K + 1.0)
        p0 = (1.0 - rho) / (1.0 - rk)
        drop_prob = p0 * (rho ** K)
        num = rho * (1.0 - (K + 1.0) * (rho ** K) + K * rk)
        den = (1.0 - rho) * (1.0 - rk)
        mean_q = (num / den) if den > 0.0 else 0.0
    else:
        inv = 1.0 / rho
        ik = inv ** (K + 1.0)
        drop_prob = (1.0 - inv) / (1.0 - ik)
        p0 = drop_prob * (inv ** K)
        mean_free = 0.0
        pj = drop_prob
        for j in range(K + 1):
            mean_free += j * pj
            pj *= inv
        mean_q = max(0.0, K - mean_free)

    eff = lam * (1.0 - drop_prob)
    sojourn = (mean_q / eff) if eff > 1e-12 else 0.0
    mm1_wait = (1.0 / (mu - lam)) if rho < 1.0 else None
    burst_rate = (max(0.0, burst) / window) if window > 0.0 else 0.0
    rec_pps = max(lam / 0.70, lam + 0.25 * burst_rate)

    return {
        "rho": round(rho, 6),
        "p0": round(p0, 6),
        "drop_prob": round(drop_prob, 6),
        "effective_pps": round(eff, 3),
        "mean_queue_len": round(mean_q, 4),
        "mean_sojourn_ms": round(sojourn * 1000.0, 4),
        "mm1_wait_ms": round(mm1_wait * 1000.0, 4) if mm1_wait is not None else None,
        "bucket_envelope_pkts": round(envelope, 2),
        "recommended_policer_pps": math.ceil(rec_pps),
        "overloaded": rho >= 1.0,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Size SR Linux cpm-filter distributed-policer limits.")
    ap.add_argument("--lambda-pps", type=float, required=True, help="Measured arrival rate (packets/s)")
    ap.add_argument("--mu-pps", type=float, required=True, help="Configured policer / service rate (packets/s)")
    ap.add_argument("--queue-k", type=int, default=32, help="Finite buffer size K (packets)")
    ap.add_argument("--burst", type=float, default=100.0, help="Token-bucket burst b (packets)")
    ap.add_argument("--window", type=float, default=1.0, help="Observation window T (seconds)")
    args = ap.parse_args()
    print(json.dumps(analyze(args.lambda_pps, args.mu_pps, args.queue_k, args.burst, args.window), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
