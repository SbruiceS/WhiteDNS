#!/usr/bin/env python3
"""WhiteDNS Phase 3: Closed-Loop Active Defense SOAR Controller.

Pure Python 3 standard-library controller (zero external dependencies) that
ingests WhiteDNS findings (`poison`, `audit`, `grc_workpaper_v2`,
`tunnel-scan`), STIX 2.1 indicator bundles, or generic alert lists, applies
strict epistemic and safety gates, and generates/applies:

  1. BIND RPZ zone snippets (NXDOMAIN / rpz-ip)
  2. Unbound `local-zone` `always_nxdomain` snippets
  3. Nokia SR Linux JSON-RPC 2.0 `set` and rollback `delete` payloads
  4. Shell-escaped `gnmic set` dry-run scripts

Credentials for live Nokia SR Linux JSON-RPC calls are read exclusively from
environment variables (`SRL_USERNAME` and `SRL_PASSWORD`). Dry-run is the
default; `--apply` is required to write live enforcement files or push JSON-RPC.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import dataclasses
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shlex
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:  # Windows fallback
    fcntl = None  # type: ignore[assignment]

GENESIS_DIGEST = "0" * 64
DEFAULT_MAX_TTL_SEC = 3600
DEFAULT_MIN_PREFIX_LEN = 16
DEFAULT_RPZ_ZONE = "rpz.whitedns.lab"
DEFAULT_SRL_ACL_NAME = "whitedns-soar-block"
DEFAULT_SRL_SEQ_START = 100
MAX_HTTP_RESPONSE_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_INPUT_FILE_BYTES = 10 * 1024 * 1024    # 10 MiB
MAX_ERROR_BODY_CHARS = 512

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
FORBIDDEN_CHARS_RE = re.compile(r"[\s;/\\|&`$'\"><\x00-\x1f\x7f*]")
SAFE_COMMENT_RE = re.compile(r"[^A-Za-z0-9_.:/@+=-]+")
EVIDENCE_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
RFC1918_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
STIX_DOMAIN_RE = re.compile(r"\[\s*domain-name:value\s*=\s*'([^']+)'\s*\]", re.IGNORECASE)
STIX_IPV4_RE = re.compile(r"\[\s*ipv4-addr:value\s*=\s*'([^']+)'\s*\]", re.IGNORECASE)
UNSAFE_NON_ACTIONABLE_STAGES = {
    "inconclusive",
    "anomaly",
    "observation",
    "timeout",
    "error",
    "pass",
    "info",
    "single_gate",
    "unknown",
}
SAFE_ACL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")


@dataclasses.dataclass
class PolicyConfig:
    policy_name: str = "whitedns-soar-default"
    require_3_gates: bool = True
    max_ttl_sec: int = DEFAULT_MAX_TTL_SEC
    min_prefix_len: int = DEFAULT_MIN_PREFIX_LEN
    rpz_zone: str = DEFAULT_RPZ_ZONE
    srl_endpoint: str = "https://172.31.254.10/jsonrpc"
    srl_acl_name: str = DEFAULT_SRL_ACL_NAME
    srl_sequence_start: int = DEFAULT_SRL_SEQ_START
    srl_include_cpm_filter: bool = True
    allowlist_domains: list[str] = dataclasses.field(default_factory=list)
    protected_cidrs: list[str] = dataclasses.field(default_factory=list)
    suppressions: list[dict[str, Any]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class NormalizedFinding:
    finding_id: str
    source_type: str
    domain: str | None
    ipv4: str | None
    stage: str | None
    confirmed: bool
    gates_passed: int | None
    outcome: str | None
    ttl_sec: int | None
    reason: str
    source_audit_digest: str
    suppression: dict[str, Any] | None
    is_stix: bool = False
    x_whitedns_confirmed: bool = False
    raw: dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class DecisionRecord:
    finding_id: str
    source_type: str
    decision: str
    reason: str
    domain: str | None
    ipv4: str | None
    ttl_sec: int
    expires_utc: str
    source_audit_digest: str
    sequence_id: int | None = None
    suppression_expired: bool = False


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def format_utc(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def sanitize_display(value: str | None, max_len: int = 128) -> str | None:
    if value is None:
        return None
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(value))
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "...(truncated)"
    return cleaned


def sanitize_comment(value: Any, max_len: int = 128) -> str:
    """Allowlist-sanitize comment tokens interpolated into BIND RPZ / Unbound configs.

    Strips CR/LF, control characters, quotes, whitespace, and config delimiters
    so untrusted finding metadata can never inject DNS records or directives.
    """
    raw = "" if value is None else str(value)
    cleaned = SAFE_COMMENT_RE.sub("_", raw).strip("_")
    if not cleaned:
        cleaned = "unknown"
    return cleaned[:max_len]


def validate_evidence_sha256(digest: str, *, strict: bool = False) -> bool:
    """Check whether an evidence digest is a 64-character hexadecimal SHA-256 string."""
    if isinstance(digest, str) and EVIDENCE_SHA256_RE.fullmatch(digest.strip()):
        return True
    msg = f"evidence_sha256 is not a valid 64-hex SHA-256 digest: {sanitize_display(str(digest), 80)!r}"
    if strict:
        raise ValueError(msg)
    print(f"WARNING: {msg}", file=sys.stderr)
    return False


def read_text_bounded(path: str | Path, max_bytes: int = MAX_INPUT_FILE_BYTES) -> str:
    """Read a UTF-8 file while enforcing a strict maximum size limit."""
    p = Path(path)
    st = p.stat()
    if st.st_size > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size ({st.st_size} > {max_bytes} bytes): {p}")
    with p.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"File grew past maximum allowed size ({max_bytes} bytes): {p}")
    return raw.decode("utf-8")


def _redact_secret_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Redact credentials, Authorization headers, and truncate error bodies."""
    redacted = text
    for sec in extra_secrets:
        if sec:
            redacted = redacted.replace(sec, "[REDACTED]")
    redacted = re.sub(
        r"(?i)(authorization\s*[:=]\s*(?:basic|bearer)\s+)\S+",
        r"\1[REDACTED]",
        redacted,
    )
    redacted = re.sub(
        r'(?i)("?(?:password|passwd|secret|token|api_key)"?\s*[:=]\s*"?)[^"\s,;}\]]+',
        r"\1[REDACTED]",
        redacted,
    )
    redacted = "".join(ch if (32 <= ord(ch) < 127 or ch in "\n\t") else "?" for ch in redacted)
    if len(redacted) > MAX_ERROR_BODY_CHARS:
        return redacted[:MAX_ERROR_BODY_CHARS] + "...(truncated)"
    return redacted


class _RefuseRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic HTTP redirects to prevent credential leakage / SSRF pivots."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise RuntimeError(
            f"Refusing HTTP {code} redirect for SR Linux JSON-RPC (target suppressed for safety)"
        )


def _is_loopback_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]")
    if norm == "localhost":
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def _is_rfc1918_ip(host: str) -> bool:
    norm = host.strip().strip("[]")
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in RFC1918_NETS)


def load_policy(path: str | Path | None) -> PolicyConfig:
    if path is None:
        return PolicyConfig()
    data = json.loads(read_text_bounded(path))
    if not isinstance(data, dict):
        raise ValueError("Policy config must be a JSON object")
    acl_name = str(data.get("srl_acl_name", DEFAULT_SRL_ACL_NAME))
    if not SAFE_ACL_NAME_RE.match(acl_name):
        raise ValueError(f"Invalid srl_acl_name: {acl_name!r}")
    max_ttl = int(data.get("max_ttl_sec", DEFAULT_MAX_TTL_SEC))
    if max_ttl < 1:
        raise ValueError("max_ttl_sec must be >= 1")
    min_prefix = int(data.get("min_prefix_len", DEFAULT_MIN_PREFIX_LEN))
    if not (1 <= min_prefix <= 32):
        raise ValueError("min_prefix_len must be between 1 and 32")
    seq_start = int(data.get("srl_sequence_start", DEFAULT_SRL_SEQ_START))
    if seq_start < 1:
        raise ValueError("srl_sequence_start must be >= 1")
    return PolicyConfig(
        policy_name=str(data.get("policy_name", "whitedns-soar-default")),
        require_3_gates=bool(data.get("require_3_gates", True)),
        max_ttl_sec=max_ttl,
        min_prefix_len=min_prefix,
        rpz_zone=validate_domain(str(data.get("rpz_zone", DEFAULT_RPZ_ZONE))),
        srl_endpoint=str(data.get("srl_endpoint", "https://172.31.254.10/jsonrpc")),
        srl_acl_name=acl_name,
        srl_sequence_start=seq_start,
        srl_include_cpm_filter=bool(data.get("srl_include_cpm_filter", True)),
        allowlist_domains=[str(d).strip().lower().rstrip(".") for d in data.get("allowlist_domains", [])],
        protected_cidrs=[str(c).strip() for c in data.get("protected_cidrs", [])],
        suppressions=list(data.get("suppressions", [])),
    )


def validate_domain(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("Domain must be a string")
    value = raw.strip()
    if not value:
        raise ValueError("Domain is empty")
    if FORBIDDEN_CHARS_RE.search(value):
        raise ValueError(f"Domain contains forbidden characters: {sanitize_display(value)}")
    if value.endswith("."):
        value = value[:-1]
    value = value.lower()
    if not value or len(value) > 253:
        raise ValueError("Domain length out of RFC 1035 bounds (1..253)")
    labels = value.split(".")
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError("Invalid RFC 1035 label length")
        if not DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid RFC 1035 label syntax: {sanitize_display(label)}")
    return value


def validate_ipv4_or_cidr(raw: str, min_prefix_len: int = DEFAULT_MIN_PREFIX_LEN) -> str:
    if not isinstance(raw, str):
        raise ValueError("IPv4 value must be a string")
    value = raw.strip()
    if not value:
        raise ValueError("IPv4 value is empty")
    # Reject anything except digits, dots, and at most one slash for CIDR.
    if not re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", value):
        raise ValueError(f"IPv4 value contains invalid characters: {sanitize_display(value)}")
    if "/" in value:
        net = ipaddress.IPv4Network(value, strict=False)
    else:
        addr = ipaddress.IPv4Address(value)
        net = ipaddress.IPv4Network(f"{addr}/32", strict=True)
    if net.network_address.is_unspecified or net.prefixlen == 0:
        raise ValueError("Refusing to block unspecified/default-route prefix")
    if net.network_address.is_multicast:
        raise ValueError("Refusing to block multicast IPv4 prefix")
    if net.prefixlen < min_prefix_len:
        raise ValueError(f"Prefix /{net.prefixlen} is broader than min_prefix_len /{min_prefix_len}")
    return str(net)


def is_domain_allowlisted(domain: str, allowlist: list[str]) -> bool:
    norm = domain.strip().lower().rstrip(".")
    for entry in allowlist:
        rule = entry.strip().lower().rstrip(".")
        if not rule:
            continue
        if rule.startswith("*."):
            suffix = rule[2:]
            if suffix and norm.endswith("." + suffix):
                return True
        elif norm == rule:
            return True
    return False


def is_ipv4_protected(cidr: str, protected_cidrs: list[str]) -> bool:
    target_net = ipaddress.IPv4Network(cidr, strict=False)
    for entry in protected_cidrs:
        try:
            protected = ipaddress.IPv4Network(entry, strict=False)
        except ValueError:
            continue
        # Block if target overlaps or lies within a protected CIDR.
        if target_net.subnet_of(protected) or protected.subnet_of(target_net) or target_net.overlaps(protected):
            return True
    return False


def parse_input_findings(payload: Any) -> list[NormalizedFinding]:
    """Normalize WhiteDNS, STIX 2.1, or generic alert payloads into findings."""
    findings: list[NormalizedFinding] = []

    if isinstance(payload, dict) and payload.get("type") == "bundle" and isinstance(payload.get("objects"), list):
        bundle_digest = sha256_hex(canonical_json(payload))
        for obj in payload["objects"]:
            if not isinstance(obj, dict) or obj.get("type") != "indicator":
                continue
            pattern = str(obj.get("pattern", ""))
            ind_id = str(obj.get("id", "stix-indicator"))
            x_conf = bool(obj.get("x_whitedns_confirmed", False))
            ttl_raw = obj.get("x_whitedns_ttl_sec")
            ttl_val = int(ttl_raw) if isinstance(ttl_raw, int) else None
            dom_match = STIX_DOMAIN_RE.search(pattern)
            ip_match = STIX_IPV4_RE.search(pattern)
            domain = dom_match.group(1) if dom_match else None
            ipv4 = ip_match.group(1) if ip_match else None
            findings.append(
                NormalizedFinding(
                    finding_id=ind_id,
                    source_type="stix",
                    domain=domain,
                    ipv4=ipv4,
                    stage="CONFIRMED" if x_conf else "OBSERVATION",
                    confirmed=x_conf,
                    gates_passed=3 if x_conf else 0,
                    outcome=None,
                    ttl_sec=ttl_val,
                    reason=str(obj.get("name", "STIX 2.1 indicator")),
                    source_audit_digest=bundle_digest,
                    suppression=obj.get("suppression") if isinstance(obj.get("suppression"), dict) else None,
                    is_stix=True,
                    x_whitedns_confirmed=x_conf,
                    raw=obj,
                )
            )
        return findings

    top_digest = ""
    top_source_type = "generic"
    items: list[dict[str, Any]] = []

    if isinstance(payload, list):
        items = [x for x in payload if isinstance(x, dict)]
    elif isinstance(payload, dict):
        top_raw_sha = payload.get("evidence_sha256")
        if top_raw_sha is not None:
            validate_evidence_sha256(str(top_raw_sha))
        top_digest = (
            str(payload.get("source_audit_digest") or "")
            or str((payload.get("evidence_integrity") or {}).get("source_audit_digest") or "")
            or str(top_raw_sha or "")
        )
        schema = str(payload.get("schema", "")).lower()
        if "grc.workpaper.v2" in schema or "grc_workpaper_v2" in payload:
            top_source_type = "grc_workpaper_v2"
        elif "poison" in schema:
            top_source_type = "poison"
        elif "tunnel" in schema or "tunnel_anomaly" in payload:
            top_source_type = "tunnel-scan"
        elif "audit" in schema or "controls" in payload:
            top_source_type = "audit"

        if isinstance(payload.get("findings"), list):
            items.extend(x for x in payload["findings"] if isinstance(x, dict))
        elif isinstance(payload.get("alerts"), list):
            items.extend(x for x in payload["alerts"] if isinstance(x, dict))
        elif isinstance(payload.get("controls"), list):
            for ctrl in payload["controls"]:
                if isinstance(ctrl, dict) and isinstance(ctrl.get("tests"), list):
                    items.extend(t for t in ctrl["tests"] if isinstance(t, dict))
        elif isinstance(payload.get("grc_workpaper_v2"), dict):
            return parse_input_findings(payload["grc_workpaper_v2"])
        else:
            items = [payload]

    for idx, item in enumerate(items, start=1):
        fid = str(item.get("finding_id") or item.get("rule_id") or item.get("id") or f"finding-{idx}")
        stype = str(item.get("source_type") or top_source_type)
        domain = item.get("domain") or item.get("qname") or item.get("target")
        ipv4 = item.get("ipv4") or item.get("ip") or item.get("src_ip") or item.get("source_ip")
        stage_raw = item.get("stage")
        stage = str(stage_raw).strip() if stage_raw is not None else None
        outcome_raw = item.get("outcome") or item.get("result")
        outcome = str(outcome_raw).strip() if outcome_raw is not None else None
        gates_raw = item.get("gates_passed")
        gates_passed = int(gates_raw) if isinstance(gates_raw, int) and not isinstance(gates_raw, bool) else None
        confirmed = item.get("confirmed") is True
        ttl_raw = item.get("ttl_sec")
        ttl_sec = int(ttl_raw) if isinstance(ttl_raw, int) and not isinstance(ttl_raw, bool) else None
        supp = item.get("suppression") if isinstance(item.get("suppression"), dict) else None
        if supp is None and item.get("suppressed_until_utc"):
            supp = {
                "rule_id": fid,
                "reason": "inline suppressed_until_utc",
                "expires_utc": item.get("suppressed_until_utc"),
            }
        digest = (
            str(item.get("source_audit_digest") or "")
            or top_digest
            or sha256_hex(canonical_json(item))
        )
        findings.append(
            NormalizedFinding(
                finding_id=fid,
                source_type=stype,
                domain=str(domain) if domain is not None else None,
                ipv4=str(ipv4) if ipv4 is not None else None,
                stage=stage,
                confirmed=confirmed,
                gates_passed=gates_passed,
                outcome=outcome,
                ttl_sec=ttl_sec,
                reason=str(item.get("reason") or item.get("observation") or item.get("message") or ""),
                source_audit_digest=digest,
                suppression=supp,
                is_stix=False,
                x_whitedns_confirmed=False,
                raw=item,
            )
        )
    return findings


def check_confirmation(
    finding: NormalizedFinding,
    policy: PolicyConfig,
    trust_stix_indicators: bool,
) -> tuple[bool, str]:
    if finding.is_stix:
        if finding.x_whitedns_confirmed:
            return True, "stix_x_whitedns_confirmed"
        if trust_stix_indicators:
            return True, "stix_trusted_by_flag"
        return False, "stix_indicator_missing_x_whitedns_confirmed"

    stage_l = (finding.stage or "").strip().lower()
    outcome_l = (finding.outcome or "").strip().lower()
    if stage_l in UNSAFE_NON_ACTIONABLE_STAGES:
        return False, f"non_actionable_stage:{stage_l}"
    if outcome_l in UNSAFE_NON_ACTIONABLE_STAGES:
        return False, f"non_actionable_outcome:{outcome_l}"

    gates = finding.gates_passed
    if isinstance(gates, int) and not isinstance(gates, bool) and gates >= 3:
        return True, f"gates_passed:{gates}/3"
    if finding.confirmed:
        if policy.require_3_gates:
            if not (isinstance(gates, int) and not isinstance(gates, bool)):
                return False, "missing_gates_passed"
            return False, f"insufficient_gates:{gates}/3"
        return True, "confirmed_flag_true"
    return False, "not_confirmed"


def check_suppression(
    finding: NormalizedFinding,
    norm_domain: str | None,
    policy: PolicyConfig,
    now_utc: dt.datetime,
) -> tuple[bool, bool, str]:
    """Return (is_actively_suppressed, saw_expired_suppression, reason)."""
    candidates: list[dict[str, Any]] = []
    if finding.suppression:
        candidates.append(finding.suppression)
    for rule in policy.suppressions:
        if not isinstance(rule, dict):
            continue
        r_id = rule.get("rule_id")
        r_dom = rule.get("domain")
        id_match = r_id is not None and str(r_id) == finding.finding_id
        dom_match = False
        if r_dom and norm_domain:
            dom_match = is_domain_allowlisted(norm_domain, [str(r_dom)])
        if id_match or dom_match:
            candidates.append(rule)

    saw_expired = False
    for rule in candidates:
        exp = parse_utc(rule.get("expires_utc"))
        if exp is None:
            # Fail-safe: missing/invalid expiry cannot suppress indefinitely.
            saw_expired = True
            continue
        if exp > now_utc:
            return True, saw_expired, f"active_suppression_until:{format_utc(exp)}"
        saw_expired = True
    return False, saw_expired, "suppression_expired_resuming" if saw_expired else ""


def clamp_ttl(requested: int | None, max_ttl_sec: int) -> int:
    if requested is None:
        return max_ttl_sec
    return max(1, min(int(requested), max_ttl_sec))


def evaluate_findings(
    findings: list[NormalizedFinding],
    policy: PolicyConfig,
    *,
    apply: bool = False,
    trust_stix_indicators: bool = False,
    now_utc: dt.datetime | None = None,
) -> list[DecisionRecord]:
    now = now_utc or utc_now()
    decisions: list[DecisionRecord] = []
    next_seq = policy.srl_sequence_start

    for f in findings:
        ttl = clamp_ttl(f.ttl_sec, policy.max_ttl_sec)
        expires = format_utc(now + dt.timedelta(seconds=ttl))

        # Gate 1: Confirmation gate (epistemic safety)
        ok_conf, conf_reason = check_confirmation(f, policy, trust_stix_indicators)
        if not ok_conf:
            decisions.append(
                DecisionRecord(
                    finding_id=f.finding_id,
                    source_type=f.source_type,
                    decision="skipped_unconfirmed",
                    reason=conf_reason,
                    domain=sanitize_display(f.domain),
                    ipv4=sanitize_display(f.ipv4),
                    ttl_sec=ttl,
                    expires_utc=expires,
                    source_audit_digest=f.source_audit_digest,
                )
            )
            continue

        # Gate 2: RFC / syntax validation
        norm_domain: str | None = None
        norm_cidr: str | None = None
        validation_err: str | None = None
        if f.domain is not None:
            try:
                norm_domain = validate_domain(f.domain)
            except ValueError as exc:
                validation_err = f"invalid_domain:{exc}"
        if validation_err is None and f.ipv4 is not None:
            try:
                norm_cidr = validate_ipv4_or_cidr(f.ipv4, min_prefix_len=policy.min_prefix_len)
            except ValueError as exc:
                validation_err = f"invalid_ipv4:{exc}"
        if validation_err is None and norm_domain is None and norm_cidr is None:
            validation_err = "missing_domain_and_ipv4"

        if validation_err is not None:
            decisions.append(
                DecisionRecord(
                    finding_id=f.finding_id,
                    source_type=f.source_type,
                    decision="skipped_invalid",
                    reason=validation_err,
                    domain=sanitize_display(f.domain),
                    ipv4=sanitize_display(f.ipv4),
                    ttl_sec=ttl,
                    expires_utc=expires,
                    source_audit_digest=f.source_audit_digest,
                )
            )
            continue

        # Gate 3: Allowlist / Protected Asset Guard
        if norm_domain and is_domain_allowlisted(norm_domain, policy.allowlist_domains):
            decisions.append(
                DecisionRecord(
                    finding_id=f.finding_id,
                    source_type=f.source_type,
                    decision="skipped_allowlisted",
                    reason=f"allowlisted_domain:{norm_domain}",
                    domain=norm_domain,
                    ipv4=norm_cidr,
                    ttl_sec=ttl,
                    expires_utc=expires,
                    source_audit_digest=f.source_audit_digest,
                )
            )
            continue
        if norm_cidr and is_ipv4_protected(norm_cidr, policy.protected_cidrs):
            decisions.append(
                DecisionRecord(
                    finding_id=f.finding_id,
                    source_type=f.source_type,
                    decision="skipped_allowlisted",
                    reason=f"protected_cidr:{norm_cidr}",
                    domain=norm_domain,
                    ipv4=norm_cidr,
                    ttl_sec=ttl,
                    expires_utc=expires,
                    source_audit_digest=f.source_audit_digest,
                )
            )
            continue

        # Gate 4: Suppression expiry check (fail-safe resume on expiry)
        is_supp, saw_expired, supp_reason = check_suppression(f, norm_domain, policy, now)
        if is_supp:
            decisions.append(
                DecisionRecord(
                    finding_id=f.finding_id,
                    source_type=f.source_type,
                    decision="skipped_suppressed",
                    reason=supp_reason,
                    domain=norm_domain,
                    ipv4=norm_cidr,
                    ttl_sec=ttl,
                    expires_utc=expires,
                    source_audit_digest=f.source_audit_digest,
                )
            )
            continue

        # Passed all gates -> plan or enforce with capped TTL
        seq_id: int | None = None
        if norm_cidr is not None:
            seq_id = next_seq
            next_seq += 1
        final_reason = conf_reason + (f"; {supp_reason}" if supp_reason else "")
        decisions.append(
            DecisionRecord(
                finding_id=f.finding_id,
                source_type=f.source_type,
                decision="enforced" if apply else "planned",
                reason=final_reason,
                domain=norm_domain,
                ipv4=norm_cidr,
                ttl_sec=ttl,
                expires_utc=expires,
                source_audit_digest=f.source_audit_digest,
                sequence_id=seq_id,
                suppression_expired=saw_expired,
            )
        )

    return decisions


def atomic_write_text(path: str | Path, content: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def append_audit_log(
    path: str | Path,
    decisions: list[DecisionRecord],
    *,
    apply: bool,
    now_utc: dt.datetime | None = None,
) -> list[dict[str, Any]]:
    log_path = Path(path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(log_path), flags, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    else:
        with contextlib.suppress(OSError):
            os.chmod(log_path, 0o600)

    ts = format_utc(now_utc or utc_now())
    entries: list[dict[str, Any]] = []
    with os.fdopen(fd, "r+", encoding="utf-8", newline="\n") as fh:
        locked = False
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            locked = True
        try:
            fh.seek(0)
            last_line = ""
            for line in fh:
                if line.strip():
                    last_line = line
            prev_digest = GENESIS_DIGEST
            if last_line:
                try:
                    tail_obj = json.loads(last_line)
                except json.JSONDecodeError as exc:
                    raise RuntimeError(f"Corrupt audit log tail (invalid JSON): {exc}") from exc
                if not isinstance(tail_obj, dict):
                    raise RuntimeError("Corrupt audit log tail: expected JSON object")
                candidate = tail_obj.get("decision_digest")
                if not isinstance(candidate, str) or not EVIDENCE_SHA256_RE.fullmatch(candidate):
                    raise RuntimeError("Corrupt audit log tail: missing or invalid decision_digest")
                prev_digest = candidate

            fh.seek(0, os.SEEK_END)
            for d in decisions:
                body: dict[str, Any] = {
                    "timestamp_utc": ts,
                    "mode": "apply" if apply else "dry-run",
                    "finding_id": d.finding_id,
                    "source_type": d.source_type,
                    "decision": d.decision,
                    "reason": d.reason,
                    "domain": d.domain,
                    "ipv4": d.ipv4,
                    "ttl_sec": d.ttl_sec,
                    "expires_utc": d.expires_utc,
                    "sequence_id": d.sequence_id,
                    "suppression_expired": d.suppression_expired,
                    "source_audit_digest": d.source_audit_digest,
                    "prev_digest": prev_digest,
                }
                digest = sha256_hex(canonical_json(body))
                body["decision_digest"] = digest
                fh.write(canonical_json(body) + "\n")
                prev_digest = digest
                entries.append(body)
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            if locked and fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return entries


def verify_audit_log(path: str | Path) -> tuple[bool, int, str]:
    log_path = Path(path)
    if not log_path.exists():
        return False, 0, "audit log not found"
    expected_prev = GENESIS_DIGEST
    count = 0
    with log_path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                return False, count, f"invalid JSON on line {lineno}: {exc}"
            if entry.get("prev_digest") != expected_prev:
                return False, count, f"hash chain broken on line {lineno}"
            recorded = entry.get("decision_digest")
            body = {k: v for k, v in entry.items() if k != "decision_digest"}
            computed = sha256_hex(canonical_json(body))
            if recorded != computed:
                return False, count, f"decision_digest mismatch on line {lineno}"
            expected_prev = computed
            count += 1
    return True, count, "ok"


def _ipv4_to_rpz_ip_owner(cidr: str) -> str:
    net = ipaddress.IPv4Network(cidr, strict=False)
    octets_rev = ".".join(reversed(str(net.network_address).split(".")))
    return f"{net.prefixlen}.{octets_rev}.rpz-ip"


def render_rpz_zone(
    decisions: list[DecisionRecord],
    policy: PolicyConfig,
    *,
    now_utc: dt.datetime | None = None,
) -> str:
    now = now_utc or utc_now()
    serial = now.strftime("%Y%m%d%H")
    active = [d for d in decisions if d.decision in ("enforced", "planned")]
    safe_policy_name = sanitize_comment(policy.policy_name)
    lines = [
        f"; WhiteDNS Phase 3 SOAR RPZ zone ({safe_policy_name})",
        f"; Generated UTC: {format_utc(now)} | max_ttl_sec={policy.max_ttl_sec}",
        f"$TTL {policy.max_ttl_sec}",
        f"@ IN SOA ns1.{policy.rpz_zone}. hostmaster.{policy.rpz_zone}. (",
        f"    {serial} ; serial",
        "    3600       ; refresh",
        "    600        ; retry",
        "    86400      ; expire",
        f"    {min(300, policy.max_ttl_sec)} ) ; minimum",
        f"@ IN NS ns1.{policy.rpz_zone}.",
        "",
    ]
    seen_domains: set[str] = set()
    seen_ips: set[str] = set()
    for d in active:
        safe_fid = sanitize_comment(d.finding_id)
        safe_exp = sanitize_comment(d.expires_utc)
        safe_dig = sanitize_comment(d.source_audit_digest[:16])
        if d.domain and d.domain not in seen_domains:
            seen_domains.add(d.domain)
            lines.append(
                f"; finding={safe_fid} expires={safe_exp} digest={safe_dig}"
            )
            lines.append(f"{d.domain} {d.ttl_sec} IN CNAME .")
        if d.ipv4 and d.ipv4 not in seen_ips:
            seen_ips.add(d.ipv4)
            rpz_owner = _ipv4_to_rpz_ip_owner(d.ipv4)
            safe_ip = sanitize_comment(d.ipv4)
            lines.append(
                f"; finding={safe_fid} ip={safe_ip} expires={safe_exp} digest={safe_dig}"
            )
            lines.append(f"{rpz_owner} {d.ttl_sec} IN CNAME .")
    return "\n".join(lines) + "\n"


def render_unbound_conf(
    decisions: list[DecisionRecord],
    policy: PolicyConfig,
    *,
    now_utc: dt.datetime | None = None,
) -> str:
    now = now_utc or utc_now()
    active = [d for d in decisions if d.decision in ("enforced", "planned") and d.domain]
    safe_policy_name = sanitize_comment(policy.policy_name)
    lines = [
        f"# WhiteDNS Phase 3 SOAR Unbound local-zone snippet ({safe_policy_name})",
        f"# Generated UTC: {format_utc(now)} | max_ttl_sec={policy.max_ttl_sec}",
        "server:",
    ]
    seen: set[str] = set()
    for d in active:
        assert d.domain is not None
        if d.domain in seen:
            continue
        seen.add(d.domain)
        safe_fid = sanitize_comment(d.finding_id)
        safe_exp = sanitize_comment(d.expires_utc)
        safe_dig = sanitize_comment(d.source_audit_digest[:16])
        lines.append(
            f"    # finding={safe_fid} ttl_cap={d.ttl_sec}s expires={safe_exp} digest={safe_dig}"
        )
        lines.append(f'    local-zone: "{d.domain}." always_nxdomain')
    return "\n".join(lines) + "\n"


def build_srlinux_jsonrpc_payload(
    decisions: list[DecisionRecord],
    acl_name: str = DEFAULT_SRL_ACL_NAME,
    *,
    include_cpm_filter: bool = True,
    request_id: str = "whitedns-soar-set-1",
) -> dict[str, Any]:
    """Build a Nokia SR Linux JSON-RPC 2.0 `set` payload for confirmed IPv4 blocks."""
    if not SAFE_ACL_NAME_RE.match(acl_name):
        raise ValueError(f"Invalid SR Linux ACL name: {acl_name!r}")
    commands: list[dict[str, Any]] = []
    seen_prefixes: set[str] = set()
    for d in decisions:
        if d.decision not in ("enforced", "planned") or not d.ipv4:
            continue
        if d.ipv4 in seen_prefixes:
            continue
        seen_prefixes.add(d.ipv4)
        seq = d.sequence_id if d.sequence_id is not None else DEFAULT_SRL_SEQ_START
        safe_fid = sanitize_comment(d.finding_id, max_len=96)
        desc = f"WhiteDNS {safe_fid} ttl={d.ttl_sec}s exp={sanitize_comment(d.expires_utc, 32)}"[:200]
        entry_val = {
            "description": desc,
            "match": {
                "ipv4": {
                    "source-ip": {
                        "prefix": d.ipv4,
                    }
                }
            },
            "action": {
                "drop": {
                    "log": True,
                }
            },
        }
        commands.append(
            {
                "action": "update",
                "path": f"/acl/acl-filter[name={acl_name}][type=ipv4]/entry[sequence-id={seq}]",
                "value": entry_val,
            }
        )
        if include_cpm_filter:
            commands.append(
                {
                    "action": "update",
                    "path": f"/acl/cpm-filter/ipv4-filter/entry[sequence-id={seq}]",
                    "value": entry_val,
                }
            )
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "set",
        "params": {
            "commands": commands,
        },
    }


def build_srlinux_rollback_payload(
    sequence_ids: list[int],
    acl_name: str = DEFAULT_SRL_ACL_NAME,
    *,
    include_cpm_filter: bool = True,
    request_id: str = "whitedns-soar-rollback-1",
) -> dict[str, Any]:
    """Build a Nokia SR Linux JSON-RPC 2.0 `set` delete payload for rollback."""
    if not SAFE_ACL_NAME_RE.match(acl_name):
        raise ValueError(f"Invalid SR Linux ACL name: {acl_name!r}")
    commands: list[dict[str, Any]] = []
    if not sequence_ids:
        commands.append(
            {
                "action": "delete",
                "path": f"/acl/acl-filter[name={acl_name}][type=ipv4]",
            }
        )
    else:
        for seq in sorted(set(int(s) for s in sequence_ids)):
            if seq < 1:
                raise ValueError(f"Invalid sequence ID: {seq}")
            commands.append(
                {
                    "action": "delete",
                    "path": f"/acl/acl-filter[name={acl_name}][type=ipv4]/entry[sequence-id={seq}]",
                }
            )
            if include_cpm_filter:
                commands.append(
                    {
                        "action": "delete",
                        "path": f"/acl/cpm-filter/ipv4-filter/entry[sequence-id={seq}]",
                    }
                )
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "set",
        "params": {
            "commands": commands,
        },
    }


def render_gnmic_script(
    payload: dict[str, Any],
    endpoint: str,
) -> str:
    """Generate a safe shell-escaped `gnmic set` dry-run script."""
    target_host = re.sub(r"^https?://", "", endpoint).split("/")[0]
    if ":" not in target_host:
        target_host = f"{target_host}:57400"
    lines = [
        "#!/usr/bin/env bash",
        "# WhiteDNS Phase 3 SOAR - gnmic dry-run script (review before executing)",
        "# Credentials are read strictly from SRL_USERNAME / SRL_PASSWORD env vars.",
        "set -euo pipefail",
        ': "${SRL_USERNAME:?Set SRL_USERNAME before running}"',
        ': "${SRL_PASSWORD:?Set SRL_PASSWORD before running}"',
        "",
    ]
    commands = payload.get("params", {}).get("commands", [])
    if not commands:
        lines.append("# No SR Linux enforcement commands generated.")
        return "\n".join(lines) + "\n"

    for cmd in commands:
        action = cmd.get("action")
        path = str(cmd.get("path", ""))
        args = [
            'GNMIC_PASSWORD="$SRL_PASSWORD"',
            "gnmic",
            "-a",
            shlex.quote(target_host),
            "-u",
            '"$SRL_USERNAME"',
            "set",
            "--dry-run",
        ]
        if action == "delete":
            args.extend(["--delete", shlex.quote(path)])
        else:
            val_json = canonical_json(cmd.get("value", {}))
            args.extend(["--update-path", shlex.quote(path), "--update-value", shlex.quote(val_json)])
        lines.append(" ".join(args))
    return "\n".join(lines) + "\n"


def push_srlinux_jsonrpc(
    endpoint: str,
    payload: dict[str, Any],
    *,
    insecure_lab_tls: bool = False,
    allow_insecure_http_lab: bool = False,
    timeout_sec: int = 15,
) -> dict[str, Any]:
    """POST a JSON-RPC 2.0 payload to Nokia SR Linux using env-var credentials."""
    parsed = urllib.parse.urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if scheme not in ("http", "https") or not host:
        raise ValueError(f"Invalid SR Linux endpoint URL: {sanitize_display(endpoint)}")

    if scheme == "http" and not _is_loopback_host(host) and not (allow_insecure_http_lab and _is_rfc1918_ip(host)):
        raise ValueError(
            "Refusing to send HTTP Basic Auth over plaintext http:// to non-loopback host "
            f"{sanitize_display(host)}; use https:// or explicit RFC 1918 lab flag"
        )

    if insecure_lab_tls and not _is_rfc1918_ip(host):
        raise ValueError(
            f"--insecure-lab-tls is restricted strictly to RFC 1918 lab IPv4 addresses (got {sanitize_display(host)})"
        )

    user = os.environ.get("SRL_USERNAME")
    secret = os.environ.get("SRL_PASSWORD")
    if not user or not secret:
        raise RuntimeError("Missing SRL_USERNAME or SRL_PASSWORD environment variables")

    token = base64.b64encode(f"{user}:{secret}".encode()).decode("ascii")
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310  # scheme validated above to http/https only
        endpoint,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {token}",
            "User-Agent": "WhiteDNS-Phase3-SOAR/1.0",
        },
    )
    handlers: list[urllib.request.BaseHandler] = [_RefuseRedirectHandler()]
    if scheme == "https":
        ctx = ssl.create_default_context()
        if insecure_lab_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw_bytes = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_HTTP_RESPONSE_BYTES:
                raise RuntimeError(
                    f"SR Linux JSON-RPC response exceeded {MAX_HTTP_RESPONSE_BYTES} byte safety cap"
                )
            raw = raw_bytes.decode("utf-8")
            return json.loads(raw) if raw.strip() else {"status": resp.status}
    except urllib.error.HTTPError as exc:
        err_bytes = exc.read(MAX_ERROR_BODY_CHARS + 1)
        detail = _redact_secret_text(
            err_bytes.decode("utf-8", errors="replace"),
            extra_secrets=(secret, token),
        )
        raise RuntimeError(f"SR Linux JSON-RPC HTTP {exc.code}: {detail}") from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="whitedns-soar",
        description="WhiteDNS Phase 3 Closed-Loop Active Defense SOAR Controller (stdlib-only).",
    )
    p.add_argument("--input", "-i", help="Input JSON file (WhiteDNS, STIX 2.1, or alerts). Omit or '-' for stdin.")
    p.add_argument("--config", "-c", help="Path to policy JSON config (e.g. policy.example.json).")
    p.add_argument("--max-ttl-sec", type=int, help="Override policy max_ttl_sec (default 3600).")
    p.add_argument("--trust-stix-indicators", action="store_true", help="Allow STIX indicators without x_whitedns_confirmed.")
    p.add_argument("--apply", action="store_true", help="Apply live writes/pushes. Default is dry-run.")
    p.add_argument("--rpz-out", help="Output path for BIND RPZ zone snippet (requires --apply).")
    p.add_argument("--unbound-out", help="Output path for Unbound local-zone snippet (requires --apply).")
    p.add_argument("--gnmic-out", help="Output path for shell-escaped gnmic dry-run script (requires --apply).")
    p.add_argument("--srl-payload-out", help="Optional path to write the SR Linux JSON-RPC payload JSON.")
    p.add_argument("--audit-log", help="Append-only tamper-evident JSONL audit log path.")
    p.add_argument("--srl-endpoint", help="Override SR Linux JSON-RPC URL (or SRL_ENDPOINT env var).")
    p.add_argument("--push-srl", action="store_true", help="POST JSON-RPC payload to Nokia SR Linux (requires --apply).")
    p.add_argument("--rollback-srl", action="store_true", help="Build (and with --apply --push-srl, send) delete payload.")
    p.add_argument("--rollback-seq", type=int, nargs="*", default=[], help="Controller sequence IDs to roll back.")
    p.add_argument("--insecure-lab-tls", action="store_true", help="Disable TLS verification for RFC 1918 self-signed lab targets only.")
    p.add_argument("--allow-insecure-http-lab", action="store_true", help="Allow plaintext http:// Basic Auth for RFC 1918 lab targets only.")
    p.add_argument("--strict-evidence-sha256", action="store_true", help="Reject inputs whose evidence_sha256 is not valid 64-char hex.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    policy = load_policy(args.config)
    if args.max_ttl_sec is not None:
        if args.max_ttl_sec < 1:
            print("ERROR: --max-ttl-sec must be >= 1", file=sys.stderr)
            return 2
        policy.max_ttl_sec = args.max_ttl_sec

    srl_endpoint = args.srl_endpoint or os.environ.get("SRL_ENDPOINT") or policy.srl_endpoint

    if args.rollback_srl:
        rollback_payload = build_srlinux_rollback_payload(
            args.rollback_seq,
            acl_name=policy.srl_acl_name,
            include_cpm_filter=policy.srl_include_cpm_filter,
        )
        if args.srl_payload_out:
            atomic_write_text(args.srl_payload_out, json.dumps(rollback_payload, indent=2) + "\n")
        output: dict[str, Any] = {
            "mode": "apply" if args.apply else "dry-run",
            "action": "rollback_srl",
            "srl_endpoint": srl_endpoint,
            "payload": rollback_payload,
        }
        if args.push_srl and args.apply:
            output["srl_response"] = push_srlinux_jsonrpc(
                srl_endpoint,
                rollback_payload,
                insecure_lab_tls=args.insecure_lab_tls,
                allow_insecure_http_lab=args.allow_insecure_http_lab,
            )
        elif args.push_srl and not args.apply:
            output["note"] = "Dry-run mode: --apply is required to POST rollback payload."
        print(json.dumps(output, indent=2))
        return 0

    if not args.input or args.input == "-":
        raw_text = sys.stdin.read(MAX_INPUT_FILE_BYTES + 1)
        if len(raw_text.encode("utf-8")) > MAX_INPUT_FILE_BYTES:
            raise ValueError(f"Stdin payload exceeds maximum allowed size ({MAX_INPUT_FILE_BYTES} bytes)")
    else:
        raw_text = read_text_bounded(args.input)
    payload = json.loads(raw_text)
    if args.strict_evidence_sha256 and isinstance(payload, dict) and payload.get("evidence_sha256") is not None:
        validate_evidence_sha256(str(payload.get("evidence_sha256")), strict=True)

    now = utc_now()
    findings = parse_input_findings(payload)
    decisions = evaluate_findings(
        findings,
        policy,
        apply=args.apply,
        trust_stix_indicators=args.trust_stix_indicators,
        now_utc=now,
    )

    srl_payload = build_srlinux_jsonrpc_payload(
        decisions,
        acl_name=policy.srl_acl_name,
        include_cpm_filter=policy.srl_include_cpm_filter,
    )

    if args.audit_log:
        append_audit_log(args.audit_log, decisions, apply=args.apply, now_utc=now)

    if args.srl_payload_out:
        atomic_write_text(args.srl_payload_out, json.dumps(srl_payload, indent=2) + "\n")

    written: list[str] = []
    skipped_dry_run_writes: list[str] = []

    def _maybe_write(out_path: str | None, content: str) -> None:
        if not out_path:
            return
        if args.apply:
            atomic_write_text(out_path, content)
            written.append(out_path)
        else:
            skipped_dry_run_writes.append(out_path)

    _maybe_write(args.rpz_out, render_rpz_zone(decisions, policy, now_utc=now))
    _maybe_write(args.unbound_out, render_unbound_conf(decisions, policy, now_utc=now))
    _maybe_write(args.gnmic_out, render_gnmic_script(srl_payload, srl_endpoint))

    srl_response: dict[str, Any] | None = None
    push_note: str | None = None
    if args.push_srl:
        if not args.apply:
            push_note = "Dry-run mode: --apply is required to POST JSON-RPC to SR Linux."
        elif srl_payload["params"]["commands"]:
            srl_response = push_srlinux_jsonrpc(
                srl_endpoint,
                srl_payload,
                insecure_lab_tls=args.insecure_lab_tls,
                allow_insecure_http_lab=args.allow_insecure_http_lab,
            )
        else:
            push_note = "No confirmed IPv4 entries to push to SR Linux."

    counts: dict[str, int] = {}
    for d in decisions:
        counts[d.decision] = counts.get(d.decision, 0) + 1

    summary: dict[str, Any] = {
        "mode": "apply" if args.apply else "dry-run",
        "policy": policy.policy_name,
        "max_ttl_sec": policy.max_ttl_sec,
        "counts": counts,
        "written_files": written,
        "dry_run_skipped_writes": skipped_dry_run_writes,
        "srl_command_count": len(srl_payload["params"]["commands"]),
        "decisions": [dataclasses.asdict(d) for d in decisions],
    }
    if push_note:
        summary["srl_note"] = push_note
    if srl_response is not None:
        summary["srl_response"] = srl_response

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
