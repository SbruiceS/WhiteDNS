#!/usr/bin/env python3
"""Formal IPv4 ACL / SR Linux cpm-filter shadowing and conflict verifier.

Implements exact CIDR [start, end] interval containment, protocol matching,
and port-range intersection checks to catch unreachable or conflicting rules
before pushing policies via JSON-RPC or gNMI.

Usage:
  python3 labs/soar/acl_check.py --rules rules.json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AclRule:
    rule_id: int
    src_cidr: str
    dst_cidr: str
    proto: str = "any"
    dst_port_lo: int = 0
    dst_port_hi: int = 65535
    action: str = "drop"


def _parse_cidr(raw: str) -> tuple[int, int]:
    net = ipaddress.IPv4Network(raw, strict=False)
    return int(net.network_address), int(net.broadcast_address)


def _contains(a_lo: int, a_hi: int, b_lo: int, b_hi: int) -> bool:
    return a_lo <= b_lo and a_hi >= b_hi


def _overlaps(a_lo: int, a_hi: int, b_lo: int, b_hi: int) -> bool:
    return a_lo <= b_hi and b_lo <= a_hi


def _proto_contains(a: str, b: str) -> bool:
    return a in ("", "any") or a == b


def _proto_overlaps(a: str, b: str) -> bool:
    return a in ("", "any") or b in ("", "any") or a == b


def verify_rules(rules: Iterable[AclRule]) -> list[dict]:
    """Return all shadowing, redundancy, conflict, and invalid-CIDR issues."""
    parsed = []
    issues: list[dict] = []

    for r in rules:
        proto = (r.proto or "any").strip().lower()
        action = (r.action or "").strip().lower()
        try:
            s_lo, s_hi = _parse_cidr(r.src_cidr)
            d_lo, d_hi = _parse_cidr(r.dst_cidr)
            if not (0 <= r.dst_port_lo <= r.dst_port_hi <= 65535):
                raise ValueError("invalid port range")
            if action not in ("accept", "drop"):
                raise ValueError(f"unsupported action: {action}")
        except ValueError as exc:
            issues.append({
                "earlier_id": r.rule_id,
                "later_id": r.rule_id,
                "kind": "invalid_rule",
                "detail": str(exc),
            })
            parsed.append(None)
            continue
        parsed.append((r, s_lo, s_hi, d_lo, d_hi, proto, action))

    for i in range(len(parsed)):
        cur = parsed[i]
        if cur is None:
            continue
        lr, ls_lo, ls_hi, ld_lo, ld_hi, l_proto, l_act = cur
        for j in range(i):
            prev = parsed[j]
            if prev is None:
                continue
            er, es_lo, es_hi, ed_lo, ed_hi, e_proto, e_act = prev
            e_covers_l = (
                _contains(es_lo, es_hi, ls_lo, ls_hi)
                and _contains(ed_lo, ed_hi, ld_lo, ld_hi)
                and _proto_contains(e_proto, l_proto)
                and _contains(er.dst_port_lo, er.dst_port_hi, lr.dst_port_lo, lr.dst_port_hi)
            )
            if e_covers_l:
                kind = "shadowed" if e_act != l_act else "redundant"
                issues.append({
                    "earlier_id": er.rule_id,
                    "later_id": lr.rule_id,
                    "kind": kind,
                    "detail": f"rule {lr.rule_id} ({l_act}) covered by earlier rule {er.rule_id} ({e_act})",
                })
                continue
            overlap = (
                _overlaps(es_lo, es_hi, ls_lo, ls_hi)
                and _overlaps(ed_lo, ed_hi, ld_lo, ld_hi)
                and _proto_overlaps(e_proto, l_proto)
                and _overlaps(er.dst_port_lo, er.dst_port_hi, lr.dst_port_lo, lr.dst_port_hi)
            )
            l_covers_e = (
                _contains(ls_lo, ls_hi, es_lo, es_hi)
                and _contains(ld_lo, ld_hi, ed_lo, ed_hi)
                and _proto_contains(l_proto, e_proto)
                and _contains(lr.dst_port_lo, lr.dst_port_hi, er.dst_port_lo, er.dst_port_hi)
            )
            if overlap and not l_covers_e and e_act != l_act:
                issues.append({
                    "earlier_id": er.rule_id,
                    "later_id": lr.rule_id,
                    "kind": "correlated_conflict",
                    "detail": f"rules {er.rule_id} ({e_act}) and {lr.rule_id} ({l_act}) overlap with opposite actions",
                })
    return issues


def load_rules(path: Path) -> list[AclRule]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("rules", [])
    return [
        AclRule(
            rule_id=int(item["id"]),
            src_cidr=str(item["src_cidr"]),
            dst_cidr=str(item["dst_cidr"]),
            proto=str(item.get("proto", "any")),
            dst_port_lo=int(item.get("dst_port_lo", 0)),
            dst_port_hi=int(item.get("dst_port_hi", 65535)),
            action=str(item.get("action", "drop")),
        )
        for item in raw
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify IPv4 ACL / SR Linux cpm-filter rules.")
    ap.add_argument("--rules", required=True, help="JSON file containing ACL rules")
    ap.add_argument("--fail-on-shadow", action="store_true", help="Exit 1 if any issue is found")
    args = ap.parse_args()
    issues = verify_rules(load_rules(Path(args.rules)))
    print(json.dumps({"issue_count": len(issues), "issues": issues}, indent=2))
    return 1 if (args.fail_on_shadow and issues) else 0


if __name__ == "__main__":
    raise SystemExit(main())
