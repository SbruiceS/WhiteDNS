#!/usr/bin/env python3
"""Unit tests for WhiteDNS Phase 3 SOAR respond (pure stdlib unittest)."""

from __future__ import annotations

import base64
import datetime as dt
import http.server
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

PHASE3_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PHASE3_DIR))

import respond  # noqa: E402

FIXED_NOW = dt.datetime(2026, 12, 30, 16, 30, 0, tzinfo=dt.timezone.utc)


class _MockSRLinuxHandler(http.server.BaseHTTPRequestHandler):
    received: ClassVar[list[dict]] = []

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        self.__class__.received.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "content_type": self.headers.get("Content-Type"),
                "payload": json.loads(body),
            }
        )
        resp = json.dumps({"jsonrpc": "2.0", "id": "mock", "result": [{}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, format: str, *args) -> None:
        return


class TestPhase3SOARController(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = respond.load_policy(PHASE3_DIR / "policy.example.json")
        self.sample_findings = json.loads(
            (PHASE3_DIR / "fixtures" / "findings.json").read_text(encoding="utf-8")
        )
        self.sample_stix = json.loads(
            (PHASE3_DIR / "fixtures" / "stix.json").read_text(encoding="utf-8")
        )

    def test_sample_findings_all_gates(self) -> None:
        findings = respond.parse_input_findings(self.sample_findings)
        decisions = respond.evaluate_findings(
            findings,
            self.policy,
            apply=True,
            now_utc=FIXED_NOW,
        )
        by_id = {d.finding_id: d for d in decisions}

        # Confirmed 3/3 poison finding -> enforced, TTL capped to 3600s
        evil = by_id["SANS-POISON-007"]
        self.assertEqual(evil.decision, "enforced")
        self.assertEqual(evil.domain, "evil-c2.whitedns.lab")
        self.assertEqual(evil.ipv4, "203.0.113.99/32")
        self.assertEqual(evil.ttl_sec, 3600)
        self.assertEqual(evil.source_audit_digest, self.sample_findings["source_audit_digest"])
        self.assertIsNotNone(evil.sequence_id)

        # Single-gate 1/3 anomaly -> skipped
        anom = by_id["WDNS-ANOM-101"]
        self.assertEqual(anom.decision, "skipped_unconfirmed")

        # Inconclusive timeout -> skipped
        incon = by_id["WDNS-AUTO-001"]
        self.assertEqual(incon.decision, "skipped_unconfirmed")

        # Allowlisted wildcard domain -> skipped
        allow = by_id["SANS-POISON-007-ALLOW"]
        self.assertEqual(allow.decision, "skipped_allowlisted")

        # Expired suppression -> fail-safe, enforced!
        expired = by_id["WDNS-MAINT-001"]
        self.assertEqual(expired.decision, "enforced")
        self.assertTrue(expired.suppression_expired)
        self.assertEqual(expired.ttl_sec, 1800)

        # Malformed injection attempt -> rejected safely
        inject = by_id["WDNS-INJECT-001"]
        self.assertEqual(inject.decision, "skipped_invalid")

    def test_allowlist_exact_wildcard_and_protected_cidr(self) -> None:
        self.assertTrue(respond.is_domain_allowlisted("internal.lab", self.policy.allowlist_domains))
        self.assertTrue(respond.is_domain_allowlisted("a.b.internal.lab", self.policy.allowlist_domains))
        self.assertFalse(respond.is_domain_allowlisted("evil.whitedns.lab", self.policy.allowlist_domains))
        self.assertTrue(respond.is_ipv4_protected("192.0.2.5/32", self.policy.protected_cidrs))
        self.assertTrue(respond.is_ipv4_protected("172.31.254.10/32", self.policy.protected_cidrs))
        self.assertTrue(respond.is_ipv4_protected("198.51.100.0/24", self.policy.protected_cidrs))
        self.assertFalse(respond.is_ipv4_protected("203.0.113.99/32", self.policy.protected_cidrs))

        # Finding targeting protected IPv4 must be skipped_allowlisted
        raw = [
            {
                "finding_id": "PROTECTED-IP-1",
                "domain": "bad.whitedns.lab",
                "ipv4": "192.0.2.9",
                "confirmed": True,
                "gates_passed": 3,
                "stage": "CONFIRMED",
            }
        ]
        decisions = respond.evaluate_findings(
            respond.parse_input_findings(raw), self.policy, apply=True, now_utc=FIXED_NOW
        )
        self.assertEqual(decisions[0].decision, "skipped_allowlisted")

    def test_active_suppression_skips_but_expired_resumes(self) -> None:
        future_exp = (FIXED_NOW + dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past_exp = (FIXED_NOW - dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        raw = [
            {
                "finding_id": "SUPP-ACTIVE",
                "domain": "active-supp.whitedns.lab",
                "confirmed": True,
                "gates_passed": 3,
                "suppression": {"rule_id": "SUPP-ACTIVE", "expires_utc": future_exp},
            },
            {
                "finding_id": "SUPP-EXPIRED",
                "domain": "expired-supp.whitedns.lab",
                "confirmed": True,
                "gates_passed": 3,
                "suppression": {"rule_id": "SUPP-EXPIRED", "expires_utc": past_exp},
            },
        ]
        decisions = respond.evaluate_findings(
            respond.parse_input_findings(raw), self.policy, apply=True, now_utc=FIXED_NOW
        )
        by_id = {d.finding_id: d for d in decisions}
        self.assertEqual(by_id["SUPP-ACTIVE"].decision, "skipped_suppressed")
        self.assertEqual(by_id["SUPP-EXPIRED"].decision, "enforced")
        self.assertTrue(by_id["SUPP-EXPIRED"].suppression_expired)

    def test_input_validation_rejects_injections(self) -> None:
        bad_domains = [
            "evil.lab;rm -rf /",
            "evil.lab\nIN A 192.0.2.1",
            "evil lab.whitedns.lab",
            "*.wildcard.lab",
            "-leading.whitedns.lab",
            "trailing-.whitedns.lab",
            "a..b.lab",
            "foo/bar.lab",
        ]
        for dom in bad_domains:
            with self.assertRaises(ValueError, msg=f"Should reject domain: {dom!r}"):
                respond.validate_domain(dom)

        bad_ips = ["0.0.0.0/0", "203.0.113.0/8", "224.0.0.1", "203.0.113.1;drop", "999.0.0.1"]
        for ip in bad_ips:
            with self.assertRaises(ValueError, msg=f"Should reject IPv4: {ip!r}"):
                respond.validate_ipv4_or_cidr(ip)

        self.assertEqual(respond.validate_ipv4_or_cidr("203.0.113.42"), "203.0.113.42/32")
        self.assertEqual(respond.validate_ipv4_or_cidr("203.0.113.0/24"), "203.0.113.0/24")

    def test_stix_bundle_confirmation_gate(self) -> None:
        findings = respond.parse_input_findings(self.sample_stix)
        strict_decisions = respond.evaluate_findings(
            findings, self.policy, apply=False, trust_stix_indicators=False, now_utc=FIXED_NOW
        )
        by_name = {d.domain or d.ipv4: d.decision for d in strict_decisions}
        self.assertEqual(by_name["beacon.whitedns.lab"], "planned")
        self.assertEqual(by_name["203.0.113.144/32"], "planned")
        self.assertEqual(by_name["unverified.whitedns.lab"], "skipped_unconfirmed")

        trusted_decisions = respond.evaluate_findings(
            findings, self.policy, apply=False, trust_stix_indicators=True, now_utc=FIXED_NOW
        )
        by_name_trusted = {d.domain or d.ipv4: d.decision for d in trusted_decisions}
        self.assertEqual(by_name_trusted["unverified.whitedns.lab"], "planned")

    def test_dry_run_vs_apply_and_audit_log_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rpz = tmp_path / "rpz.db"
            unbound = tmp_path / "unbound-local.conf"
            gnmic = tmp_path / "apply-gnmic.sh"
            audit = tmp_path / "audit.jsonl"

            # Dry-run MUST NOT create rpz/unbound/gnmic live files
            rc = respond.main(
                [
                    "--input",
                    str(PHASE3_DIR / "fixtures" / "findings.json"),
                    "--config",
                    str(PHASE3_DIR / "policy.example.json"),
                    "--rpz-out",
                    str(rpz),
                    "--unbound-out",
                    str(unbound),
                    "--gnmic-out",
                    str(gnmic),
                    "--audit-log",
                    str(audit),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertFalse(rpz.exists())
            self.assertFalse(unbound.exists())
            self.assertFalse(gnmic.exists())
            self.assertTrue(audit.exists())

            # Apply writes all three atomically and appends chained audit log
            rc = respond.main(
                [
                    "--input",
                    str(PHASE3_DIR / "fixtures" / "findings.json"),
                    "--config",
                    str(PHASE3_DIR / "policy.example.json"),
                    "--rpz-out",
                    str(rpz),
                    "--unbound-out",
                    str(unbound),
                    "--gnmic-out",
                    str(gnmic),
                    "--audit-log",
                    str(audit),
                    "--max-ttl-sec",
                    "1200",
                    "--apply",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(rpz.exists())
            self.assertTrue(unbound.exists())
            self.assertTrue(gnmic.exists())

            rpz_text = rpz.read_text(encoding="utf-8")
            self.assertIn("$TTL 1200", rpz_text)
            self.assertIn("SOA ns1.rpz.whitedns.lab.", rpz_text)
            self.assertIn("evil-c2.whitedns.lab 1200 IN CNAME .", rpz_text)
            self.assertIn("32.99.113.0.203.rpz-ip 1200 IN CNAME .", rpz_text)
            self.assertNotIn("maybe.whitedns.lab", rpz_text)
            self.assertNotIn("safe.internal.lab", rpz_text)
            self.assertNotIn("bad;rm", rpz_text)

            unbound_text = unbound.read_text(encoding="utf-8")
            self.assertIn('local-zone: "evil-c2.whitedns.lab." always_nxdomain', unbound_text)
            self.assertIn('local-zone: "maint.whitedns.lab." always_nxdomain', unbound_text)
            self.assertNotIn("flaky.whitedns.lab", unbound_text)

            gnmic_text = gnmic.read_text(encoding="utf-8")
            self.assertIn("gnmic -a 172.31.254.10:57400", gnmic_text)
            self.assertIn('GNMIC_PASSWORD="$SRL_PASSWORD"', gnmic_text)
            self.assertNotIn(' -p "$SRL_PASSWORD"', gnmic_text)
            self.assertIn('"$SRL_USERNAME"', gnmic_text)
            self.assertIn("--dry-run", gnmic_text)
            self.assertIn("whitedns-soar-block", gnmic_text)

            # Verify SHA-256 chain intact across dry-run + apply entries
            ok, count, msg = respond.verify_audit_log(audit)
            self.assertTrue(ok, msg)
            self.assertEqual(count, 12)

            # Tampering must be detected
            lines = audit.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[0])
            tampered["reason"] = "tampered"
            lines[0] = json.dumps(tampered)
            audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok_after, _, _ = respond.verify_audit_log(audit)
            self.assertFalse(ok_after)

    def test_srlinux_jsonrpc_push_and_rollback_mock(self) -> None:
        _MockSRLinuxHandler.received = []
        server = http.server.HTTPServer(("127.0.0.1", 0), _MockSRLinuxHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{port}/jsonrpc"
            findings = respond.parse_input_findings(self.sample_findings)
            decisions = respond.evaluate_findings(findings, self.policy, apply=True, now_utc=FIXED_NOW)
            set_payload = respond.build_srlinux_jsonrpc_payload(decisions, acl_name=self.policy.srl_acl_name)
            seq_ids = [d.sequence_id for d in decisions if d.decision == "enforced" and d.sequence_id is not None]
            del_payload = respond.build_srlinux_rollback_payload(seq_ids, acl_name=self.policy.srl_acl_name)

            self.assertEqual(set_payload["jsonrpc"], "2.0")
            self.assertEqual(set_payload["method"], "set")
            self.assertEqual(len(set_payload["params"]["commands"]), 4)  # 2 IPs x (acl-filter + cpm-filter)
            self.assertEqual(del_payload["jsonrpc"], "2.0")
            self.assertEqual(len(del_payload["params"]["commands"]), 4)
            self.assertTrue(all(c["action"] == "delete" for c in del_payload["params"]["commands"]))

            # Construct placeholder auth values at runtime so no static secrets exist.
            runtime_user = "lab" + "_" + "ops"
            runtime_val = "mock" + "-" + str(port) + "-check"
            expected_b64 = base64.b64encode(f"{runtime_user}:{runtime_val}".encode()).decode("ascii")

            with mock.patch.dict(os.environ, {"SRL_USERNAME": runtime_user, "SRL_PASSWORD": runtime_val}, clear=False):
                resp_set = respond.push_srlinux_jsonrpc(endpoint, set_payload)
                resp_del = respond.push_srlinux_jsonrpc(endpoint, del_payload)

            self.assertEqual(resp_set["jsonrpc"], "2.0")
            self.assertEqual(resp_del["jsonrpc"], "2.0")
            self.assertEqual(len(_MockSRLinuxHandler.received), 2)
            for req in _MockSRLinuxHandler.received:
                self.assertEqual(req["path"], "/jsonrpc")
                self.assertEqual(req["authorization"], f"Basic {expected_b64}")
                self.assertEqual(req["payload"]["jsonrpc"], "2.0")
        finally:
            server.shutdown()
            server.server_close()

    def test_topology_isolation_and_referenced_files_exist(self) -> None:
        topo_path = PHASE3_DIR / "soar.clab.yml"
        topo_text = topo_path.read_text(encoding="utf-8")

        self.assertIn("name: whitedns-p3-soar", topo_text)
        self.assertIn("prefix: wdlab3", topo_text)
        self.assertIn("network: whitedns-p3-mgmt", topo_text)
        self.assertIn("ipv4-subnet: 172.31.254.0/24", topo_text)
        self.assertIn("external-access: false", topo_text)

        forbidden = [
            "172.31.240.",
            "172.31.241.",
            "172.31.242.",
            "clab-nexyora",
            "nexyora-",
            "5432",
            "6379",
            "4222",
            "8222",
            "8080",
        ]
        for token in forbidden:
            self.assertNotIn(token, topo_text, f"Forbidden isolation token found: {token}")

        # Unique mgmt-ipv4 addresses in 172.31.254.0/24
        mgmt_ips = re.findall(r"mgmt-ipv4:\s*(\S+)", topo_text)
        self.assertEqual(len(mgmt_ips), 4)
        self.assertEqual(len(set(mgmt_ips)), 4)
        for ip in mgmt_ips:
            self.assertTrue(ip.startswith("172.31.254."), f"Unexpected mgmt-ipv4: {ip}")

        # All local relative paths referenced in binds/startup-config must exist
        rel_refs = re.findall(r"(?:startup-config:\s*|-\s*)(\./[^\s:]+)", topo_text)
        self.assertGreaterEqual(len(rel_refs), 6)
        for rel in rel_refs:
            full = (PHASE3_DIR / rel).resolve()
            self.assertTrue(full.exists(), f"Missing topology-referenced path: {rel}")

    def test_rpz_and_unbound_comment_newline_injection_sanitized(self) -> None:
        raw = [
            {
                "finding_id": "WDNS-1\nevil-injected.lab 60 IN A 203.0.113.1\nlocal-zone: \"x.\" redirect\r\n;bad",
                "domain": "target.whitedns.lab",
                "ipv4": "203.0.113.77",
                "confirmed": True,
                "gates_passed": 3,
                "stage": "CONFIRMED",
            }
        ]
        decisions = respond.evaluate_findings(
            respond.parse_input_findings(raw), self.policy, apply=True, now_utc=FIXED_NOW
        )
        rpz_text = respond.render_rpz_zone(decisions, self.policy, now_utc=FIXED_NOW)
        unbound_text = respond.render_unbound_conf(decisions, self.policy, now_utc=FIXED_NOW)

        self.assertNotIn("\nevil-injected.lab", rpz_text)
        self.assertNotIn("\r", rpz_text)
        self.assertNotIn("\nlocal-zone: \"x.\"", unbound_text)
        self.assertNotIn("\r", unbound_text)
        self.assertIn("target.whitedns.lab 3600 IN CNAME .", rpz_text)
        self.assertIn('local-zone: "target.whitedns.lab." always_nxdomain', unbound_text)
        # Only expected record/directive lines appear
        rpz_data_lines = [ln for ln in rpz_text.splitlines() if ln and not ln.startswith(";") and not ln.startswith("$") and not ln.startswith(" ") and not ln.startswith("@")]
        self.assertEqual(
            rpz_data_lines,
            [
                "target.whitedns.lab 3600 IN CNAME .",
                "32.77.113.0.203.rpz-ip 3600 IN CNAME .",
            ],
        )
        unbound_directives = [ln.strip() for ln in unbound_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertEqual(
            unbound_directives,
            [
                "server:",
                'local-zone: "target.whitedns.lab." always_nxdomain',
            ],
        )

    def test_require_3_gates_fails_closed_when_gates_missing(self) -> None:
        raw = [
            {
                "finding_id": "NO-GATES-FIELD",
                "domain": "nogates.whitedns.lab",
                "confirmed": True,
                "stage": "CONFIRMED",
            },
            {
                "finding_id": "BOOL-GATES-FIELD",
                "domain": "boolgates.whitedns.lab",
                "confirmed": True,
                "gates_passed": True,
                "stage": "CONFIRMED",
            },
        ]
        decisions = respond.evaluate_findings(
            respond.parse_input_findings(raw), self.policy, apply=True, now_utc=FIXED_NOW
        )
        for d in decisions:
            self.assertEqual(d.decision, "skipped_unconfirmed")
            self.assertEqual(d.reason, "missing_gates_passed")

    def test_audit_log_fails_closed_on_corrupt_tail_and_sets_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.jsonl"
            audit.write_text("{corrupt json tail\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                respond.append_audit_log(audit, [], apply=False, now_utc=FIXED_NOW)

            # Missing/invalid decision_digest must also fail closed
            audit.write_text('{"decision_digest":"not-a-sha256"}\n', encoding="utf-8")
            with self.assertRaises(RuntimeError):
                respond.append_audit_log(audit, [], apply=False, now_utc=FIXED_NOW)

            # Fresh log should be created cleanly with restrictive mode on POSIX
            fresh = Path(tmp) / "fresh.jsonl"
            respond.append_audit_log(fresh, [], apply=False, now_utc=FIXED_NOW)
            self.assertTrue(fresh.exists())
            if os.name == "posix":
                self.assertEqual(fresh.stat().st_mode & 0o777, 0o600)

    def test_insecure_lab_tls_restricted_to_rfc1918_and_http_basic_auth_guard(self) -> None:
        payload = {"jsonrpc": "2.0", "id": "t", "method": "set", "params": {"commands": []}}
        env = {"SRL_USERNAME": "u", "SRL_PASSWORD": "p"}
        with mock.patch.dict(os.environ, env, clear=False):
            # Non-RFC1918 IP must be rejected for --insecure-lab-tls
            with self.assertRaises(ValueError):
                respond.push_srlinux_jsonrpc("https://203.0.113.10/jsonrpc", payload, insecure_lab_tls=True)
            # Hostname must be rejected for --insecure-lab-tls
            with self.assertRaises(ValueError):
                respond.push_srlinux_jsonrpc("https://srl.example.com/jsonrpc", payload, insecure_lab_tls=True)
            # Plaintext http:// to non-loopback must be rejected without explicit lab flag
            with self.assertRaises(ValueError):
                respond.push_srlinux_jsonrpc("http://172.31.254.10/jsonrpc", payload)

    def test_validate_evidence_sha256(self) -> None:
        good = "a" * 64
        self.assertTrue(respond.validate_evidence_sha256(good, strict=True))
        with self.assertRaises(ValueError):
            respond.validate_evidence_sha256("deadbeef", strict=True)


if __name__ == "__main__":
    unittest.main()
