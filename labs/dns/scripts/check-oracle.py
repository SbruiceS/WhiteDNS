#!/usr/bin/env python3
"""Differential DNS resolver oracle, EDNS0 >1232B, and bailiwick AD=1 checker.

Implements offline regression checks derived from docs/labs/emulation.md using
pure Python standard library (zero external deps):
  1. Differential resolver oracle (arXiv:2310.03202): normalizes response
     tuples (rcode, ad, aa, sorted_answers) across resolvers so benign TTL or
     answer-order differences are ignored while semantic mismatches are clustered.
  2. Paired DNSSEC validator rule (arXiv:2405.19851): checks the 4-clause
     predicate over paired valid (good.whitedns.lab) and bogus
     (broken.whitedns.lab) probes with CD=0 and CD=1.
  3. EDNS0 >1232B check (arXiv:1205.4011): flags IP-fragmented UDP replies,
     un-truncated UDP payloads exceeding the EDNS0 buffer limit, and failed TCP
     retries after TC=1.
  4. Bailiwick AD=1 check (arXiv:2512.11431): flags AD=1 responses whose owner
     or answer RRset escapes the authoritative signer zone or sets the
     cross-zone wildcard indicator.

Usage:
  python3 labs/dns/scripts/check-oracle.py --input labs/dns/fixtures/dnssec-paired.json
  python3 labs/dns/scripts/check-oracle.py --input batch.json --edns-limit 1232 --fail-on-issues
"""

from __future__ import annotations

import argparse
import json
import pathlib
from typing import Any


DEFAULT_EDNS_LIMIT = 1232
DEFAULT_GOOD_ZONE = "good.whitedns.lab"
DEFAULT_BROKEN_ZONE = "broken.whitedns.lab"


def normalize_name(name: str) -> str:
    """Normalize a DNS domain name to lowercase without trailing dot."""
    return name.strip().rstrip(".").lower()


def in_bailiwick(owner: str, zone: str) -> bool:
    """Return True iff owner is equal to or a subdomain of zone."""
    o = normalize_name(owner)
    z = normalize_name(zone)
    if not o or not z:
        return False
    return o == z or o.endswith("." + z)


def normalize_answers(answers: Any) -> tuple[str, ...]:
    """Normalize answer RRsets into a sorted tuple independent of TTL/order."""
    if not answers:
        return ()
    norm: list[str] = []
    for rr in answers:
        if isinstance(rr, str):
            norm.append(rr.strip().lower())
        elif isinstance(rr, dict):
            owner = normalize_name(str(rr.get("owner", "")))
            rtype = str(rr.get("type", "")).strip().upper()
            rdata = str(rr.get("rdata", "")).strip().lower()
            norm.append(f"{owner}|{rtype}|{rdata}")
        else:
            norm.append(str(rr).strip().lower())
    return tuple(sorted(norm))


def normalized_tuple(resp: dict[str, Any]) -> tuple[str, int, int, tuple[str, ...]]:
    """Return (rcode, AD, AA, sorted_answers) ignoring TTL and ordering."""
    rcode = str(resp.get("rcode", "")).strip().upper()
    ad = 1 if resp.get("ad") else 0
    aa = 1 if resp.get("aa") else 0
    answers = normalize_answers(resp.get("answers", []))
    return (rcode, ad, aa, answers)


def _check_bailiwick_record(resp: dict[str, Any]) -> dict[str, Any] | None:
    """Return a violation dict if AD=1 escapes authoritative bailiwick."""
    if not resp.get("ad"):
        return None

    qname = normalize_name(str(resp.get("qname", "")))
    zone = normalize_name(str(resp.get("bailiwick_zone", resp.get("signer_zone", ""))))
    reasons: list[str] = []

    if zone and not in_bailiwick(qname, zone):
        reasons.append(f"qname {qname!r} outside bailiwick {zone!r}")

    if resp.get("wildcard_cross_zone"):
        reasons.append("cross-zone wildcard synthesis with AD=1")

    if zone:
        for rr in resp.get("answers", []):
            if isinstance(rr, dict) and rr.get("owner"):
                rr_owner = normalize_name(str(rr["owner"]))
                if not in_bailiwick(rr_owner, zone):
                    reasons.append(f"answer owner {rr_owner!r} outside bailiwick {zone!r}")

    if not reasons:
        return None

    return {
        "case_id": resp.get("case_id"),
        "resolver": resp.get("resolver"),
        "resolver_ip": resp.get("resolver_ip"),
        "qname": qname,
        "qtype": str(resp.get("qtype", "")).upper(),
        "bailiwick_zone": zone,
        "reasons": reasons,
    }


def _check_edns0_record(resp: dict[str, Any], edns_limit: int) -> dict[str, Any] | None:
    """Return a violation dict if response breaches EDNS0 >1232B safety."""
    transport = str(resp.get("transport", "udp")).strip().lower()
    resp_bytes = int(resp.get("response_bytes", 0) or 0)
    tc = bool(resp.get("tc", False))
    fragmented = bool(resp.get("fragmented", False))
    edns_size = resp.get("edns_udp_size")
    tcp_retry_ok = resp.get("tcp_retry_ok")

    reasons: list[str] = []
    if fragmented:
        reasons.append("IP-fragmented UDP DNS response observed")
    if transport == "udp" and resp_bytes > edns_limit and not tc:
        reasons.append(
            f"UDP response {resp_bytes}B exceeds EDNS0 limit {edns_limit}B without TC=1"
        )
    if tc and tcp_retry_ok is False:
        reasons.append("TC=1 set but TCP retry failed")
    if isinstance(edns_size, int) and edns_size > edns_limit and resp_bytes > edns_limit and not tc:
        reasons.append(f"advertised edns_udp_size {edns_size}B > {edns_limit}B")

    if not reasons:
        return None

    return {
        "case_id": resp.get("case_id"),
        "resolver": resp.get("resolver"),
        "resolver_ip": resp.get("resolver_ip"),
        "qname": normalize_name(str(resp.get("qname", ""))),
        "qtype": str(resp.get("qtype", "")).upper(),
        "response_bytes": resp_bytes,
        "edns_udp_size": edns_size,
        "tc": tc,
        "fragmented": fragmented,
        "reasons": reasons,
    }


def _classify_validators(
    responses: list[dict[str, Any]],
    good_zone: str,
    broken_zone: str,
) -> dict[str, dict[str, Any]]:
    """Evaluate arXiv:2405.19851 4-clause strict-validator predicate per resolver."""
    gz = normalize_name(good_zone)
    bz = normalize_name(broken_zone)

    by_resolver: dict[str, dict[str, dict[str, Any]]] = {}
    for resp in responses:
        rname = str(resp.get("resolver", "unknown"))
        qname = normalize_name(str(resp.get("qname", "")))
        cd = 1 if resp.get("cd") else 0
        slot = by_resolver.setdefault(rname, {})
        if qname == gz and cd == 0:
            slot.setdefault("good_cd0", resp)
        elif qname == bz and cd == 0:
            slot.setdefault("broken_cd0", resp)
        elif qname == bz and cd == 1:
            slot.setdefault("broken_cd1", resp)

    results: dict[str, dict[str, Any]] = {}
    for rname in sorted(by_resolver):
        slot = by_resolver[rname]
        g0 = slot.get("good_cd0")
        b0 = slot.get("broken_cd0")
        b1 = slot.get("broken_cd1")

        if not (g0 and b0 and b1):
            results[rname] = {
                "classification": "inconclusive",
                "missing_probes": [
                    k for k, v in (("good_cd0", g0), ("broken_cd0", b0), ("broken_cd1", b1)) if not v
                ],
                "clauses": None,
            }
            continue

        c_good_noerror = str(g0.get("rcode", "")).upper() == "NOERROR"
        c_good_ad = bool(g0.get("ad", False))
        c_broken_servfail = str(b0.get("rcode", "")).upper() == "SERVFAIL"
        c_broken_cd1_noerror = str(b1.get("rcode", "")).upper() == "NOERROR"

        all_pass = c_good_noerror and c_good_ad and c_broken_servfail and c_broken_cd1_noerror
        if all_pass:
            cls = "strict_validator"
        elif c_good_ad or c_broken_servfail:
            cls = "partial_or_do_only"
        else:
            cls = "non_validator"

        results[rname] = {
            "classification": cls,
            "missing_probes": [],
            "clauses": {
                "good_cd0_noerror": c_good_noerror,
                "good_cd0_ad1": c_good_ad,
                "broken_cd0_servfail": c_broken_servfail,
                "broken_cd1_noerror": c_broken_cd1_noerror,
            },
        }
    return results


def _run_differential_oracle(responses: list[dict[str, Any]]) -> dict[str, Any]:
    """Group responses by (qname, qtype, cd) and detect normalized tuple diffs."""
    groups: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for resp in responses:
        # Skip explicitly isolated EDNS0 framing-only cases from semantic rcode grouping
        # unless multiple resolvers answered the same (qname, qtype, cd).
        key = (
            normalize_name(str(resp.get("qname", ""))),
            str(resp.get("qtype", "")).strip().upper(),
            1 if resp.get("cd") else 0,
        )
        groups.setdefault(key, []).append(resp)

    discrepancies: list[dict[str, Any]] = []
    clusters: dict[str, int] = {}

    for (qname, qtype, cd), items in sorted(groups.items()):
        if len(items) < 2:
            continue
        tuple_map: dict[tuple[str, int, int, tuple[str, ...]], list[str]] = {}
        has_bailiwick_diff = False
        zones_seen: set[str] = set()
        for item in items:
            nt = normalized_tuple(item)
            rname = str(item.get("resolver", "unknown"))
            tuple_map.setdefault(nt, []).append(rname)
            zone = normalize_name(str(item.get("bailiwick_zone", item.get("signer_zone", ""))))
            if zone:
                zones_seen.add(zone)
        if len(zones_seen) > 1 or any(item.get("wildcard_cross_zone") for item in items):
            has_bailiwick_diff = True

        if len(tuple_map) > 1:
            rcodes = sorted({t[0] for t in tuple_map})
            if len(rcodes) > 1:
                resp_class = "rcode_mismatch"
            elif len({t[3] for t in tuple_map}) > 1:
                resp_class = "answer_mismatch"
            else:
                resp_class = "flag_mismatch"
            cluster_key = f"{resp_class}|bailiwick_diff={int(has_bailiwick_diff)}"
            clusters[cluster_key] = clusters.get(cluster_key, 0) + 1

            discrepancies.append(
                {
                    "qname": qname,
                    "qtype": qtype,
                    "cd": cd,
                    "response_class": resp_class,
                    "bailiwick_diff": has_bailiwick_diff,
                    "cluster_key": cluster_key,
                    "variants": [
                        {
                            "rcode": t[0],
                            "ad": t[1],
                            "aa": t[2],
                            "answers": list(t[3]),
                            "resolvers": sorted(resolvers),
                        }
                        for t, resolvers in sorted(tuple_map.items())
                    ],
                }
            )

    return {
        "groups_evaluated": sum(1 for items in groups.values() if len(items) >= 2),
        "discrepancy_count": len(discrepancies),
        "clusters": clusters,
        "discrepancies": discrepancies,
    }


def evaluate_batch(
    payload: dict[str, Any],
    edns_limit: int = DEFAULT_EDNS_LIMIT,
) -> dict[str, Any]:
    """Run all four offline DNS oracle & safety checks on a JSON batch."""
    responses = payload.get("responses")
    if not isinstance(responses, list):
        raise ValueError("Input JSON must contain a 'responses' list.")

    good_zone = str(payload.get("good_zone", DEFAULT_GOOD_ZONE))
    broken_zone = str(payload.get("broken_zone", DEFAULT_BROKEN_ZONE))

    oracle = _run_differential_oracle(responses)
    validators = _classify_validators(responses, good_zone, broken_zone)

    bailiwick_violations: list[dict[str, Any]] = []
    ad1_checked = 0
    edns_violations: list[dict[str, Any]] = []
    oversized_checked = 0
    safe_tc_tcp_retries = 0

    for resp in responses:
        if resp.get("ad"):
            ad1_checked += 1
        bv = _check_bailiwick_record(resp)
        if bv is not None:
            bailiwick_violations.append(bv)

        resp_bytes = int(resp.get("response_bytes", 0) or 0)
        if resp_bytes > edns_limit or resp.get("fragmented"):
            oversized_checked += 1
            ev = _check_edns0_record(resp, edns_limit)
            if ev is not None:
                edns_violations.append(ev)
            elif bool(resp.get("tc")) and bool(resp.get("tcp_retry_ok")):
                safe_tc_tcp_retries += 1

    has_violations = bool(edns_violations or bailiwick_violations)

    return {
        "batch_id": payload.get("batch_id"),
        "edns_limit_bytes": edns_limit,
        "response_count": len(responses),
        "oracle": oracle,
        "validators": validators,
        "edns0": {
            "oversized_checked": oversized_checked,
            "safe_tc_tcp_retries": safe_tc_tcp_retries,
            "violation_count": len(edns_violations),
            "violations": edns_violations,
        },
        "bailiwick": {
            "ad1_checked": ad1_checked,
            "violation_count": len(bailiwick_violations),
            "violations": bailiwick_violations,
        },
        "summary": {
            "oracle_discrepancies": oracle["discrepancy_count"],
            "strict_validators": sorted(
                r for r, info in validators.items() if info["classification"] == "strict_validator"
            ),
            "edns0_violations": len(edns_violations),
            "bailiwick_violations": len(bailiwick_violations),
            "has_safety_violations": has_violations,
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Run differential resolver oracle, EDNS0 >1232B, and bailiwick AD=1 checks."
    )
    ap.add_argument("--input", required=True, help="Path to DNS response batch JSON file")
    ap.add_argument(
        "--edns-limit",
        type=int,
        default=DEFAULT_EDNS_LIMIT,
        help=f"Maximum un-truncated UDP DNS response size in bytes (default: {DEFAULT_EDNS_LIMIT})",
    )
    ap.add_argument(
        "--fail-on-issues",
        action="store_true",
        help="Exit with status 1 if any EDNS0 or bailiwick AD=1 violation is found",
    )
    args = ap.parse_args(argv)

    payload = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8"))
    report = evaluate_batch(payload, edns_limit=args.edns_limit)
    print(json.dumps(report, indent=2))

    if args.fail_on_issues and report["summary"]["has_safety_violations"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
