#!/usr/bin/env python3
"""Unit tests for WhiteDNS emulation tooling and fixtures (pure stdlib unittest)."""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CHECK_TWIN_PATH = REPO_ROOT / "labs" / "fabric" / "scripts" / "check-twin.py"
CHECK_ORACLE_PATH = REPO_ROOT / "labs" / "dns" / "scripts" / "check-oracle.py"
PAIRED_FIXTURE_PATH = REPO_ROOT / "labs" / "dns" / "fixtures" / "dnssec-paired.json"
BFD_OVERLAY_PATH = REPO_ROOT / "labs" / "fabric" / "configs" / "srlinux" / "bfd-overlay.cfg"

RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
FABRIC_ALLOWED_NETS = RFC5737_NETS + (ipaddress.ip_network("10.52.0.0/16"),)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FORBIDDEN_TOKENS = (
    "172.31.240.",
    "172.31.241.",
    "172.31.242.",
    "clab-nexyora",
    "nexyora-",
    "BEGIN PRIVATE KEY",
)
FORBIDDEN_PORTS_RE = re.compile(r"(?<!\d)(5432|6379|4222|8222|8080)(?!\d)")


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


twin = load_module("check_twin", CHECK_TWIN_PATH)
oracle = load_module("check_oracle", CHECK_ORACLE_PATH)


class TestCheckTwin(unittest.TestCase):
    def test_identical_distributions_high_verdict(self) -> None:
        rtts = [10.0 + (i % 5) * 0.5 for i in range(120)]
        qtypes = {"A": 80, "AAAA": 30, "TXT": 10}
        report = twin.compare_twin(rtts, list(rtts), qtypes, dict(qtypes))
        self.assertEqual(report["wasserstein_1d_ms"], 0.0)
        self.assertEqual(report["ks"]["d_stat"], 0.0)
        self.assertFalse(report["ks"]["reject_005"])
        self.assertEqual(report["median_bias_ms"], 0.0)
        self.assertEqual(report["jsd_rtt_bits"], 0.0)
        self.assertEqual(report["jsd_qtype_bits"], 0.0)
        self.assertFalse(report["low_sample_warning"])
        self.assertEqual(report["verdict"], "high")

    def test_exact_wasserstein_and_ks_unequal_lengths(self) -> None:
        xs = [10.0, 20.0]
        ys = [12.0, 18.0, 24.0]
        # Integral of |F_x - F_y|: 0.5*2 + (1/6)*6 + (1/6)*2 + (1/3)*4 = 11/3
        w1 = twin.wasserstein_1d_exact(xs, ys)
        self.assertAlmostEqual(w1, 11.0 / 3.0, places=9)
        ks = twin.ks_two_sample(xs, ys)
        self.assertAlmostEqual(ks["d_stat"], 0.5, places=9)

    def test_moderate_and_low_verdicts(self) -> None:
        live = [15.0 + i * 0.2 for i in range(120)]
        lab_mod = [v + 3.0 for v in live]
        mod_report = twin.compare_twin(live, lab_mod, {"A": 90, "AAAA": 10}, {"A": 88, "AAAA": 12})
        self.assertEqual(mod_report["verdict"], "moderate")
        self.assertAlmostEqual(mod_report["wasserstein_1d_ms"], 3.0, places=6)
        self.assertAlmostEqual(mod_report["median_bias_ms"], 3.0, places=6)
        self.assertFalse(mod_report["ks"]["reject_005"])

        lab_low = [v + 18.0 for v in live]
        low_report = twin.compare_twin(live, lab_low, {"A": 90, "AAAA": 10}, {"TXT": 100})
        self.assertEqual(low_report["verdict"], "low")
        self.assertTrue(low_report["ks"]["reject_005"])
        self.assertGreater(low_report["jsd_qtype_bits"], 0.5)

    def test_low_sample_warning_and_cli_fail_below(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            live_file = tmp_path / "live.json"
            lab_file = tmp_path / "lab.json"
            live_file.write_text(json.dumps({"rtts_ms": [10.0, 11.0, 12.0], "qtypes": {"A": 3}}), encoding="utf-8")
            lab_file.write_text(json.dumps({"rtts_ms": [30.0, 31.0, 32.0], "qtypes": {"TXT": 3}}), encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(CHECK_TWIN_PATH), "--live", str(live_file), "--lab", str(lab_file), "--fail-below", "moderate"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertTrue(data["low_sample_warning"])
            self.assertEqual(data["verdict"], "low")


class TestCheckOracleAndPairedFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture_text = PAIRED_FIXTURE_PATH.read_text(encoding="utf-8")
        cls.fixture = json.loads(cls.fixture_text)

    def test_fixture_rfc5737_and_lab_domains_only(self) -> None:
        for tok in FORBIDDEN_TOKENS:
            self.assertNotIn(tok, self.fixture_text)
        self.assertIsNone(FORBIDDEN_PORTS_RE.search(self.fixture_text))

        for ip_str in IPV4_RE.findall(self.fixture_text):
            addr = ipaddress.ip_address(ip_str)
            self.assertTrue(
                any(addr in net for net in RFC5737_NETS),
                f"Non-RFC-5737 IP found in dnssec-paired.json: {addr}",
            )

        qnames = {r["qname"] for r in self.fixture["responses"]}
        self.assertTrue(all(q.endswith(".lab") for q in qnames))
        self.assertIn("good.whitedns.lab", qnames)
        self.assertIn("broken.whitedns.lab", qnames)
        self.assertIn("big.whitedns.lab", qnames)
        self.assertTrue(any(r.get("response_bytes") == 1380 for r in self.fixture["responses"]))

    def test_oracle_against_paired_fixture_cli(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(CHECK_ORACLE_PATH), "--input", str(PAIRED_FIXTURE_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)

        # Paired 4-clause DNSSEC validator classification
        self.assertEqual(report["validators"]["unbound-val"]["classification"], "strict_validator")
        self.assertEqual(report["validators"]["bind-val"]["classification"], "strict_validator")
        self.assertEqual(report["validators"]["open-noval"]["classification"], "non_validator")

        # EDNS0 >1232B safety checks
        self.assertEqual(report["edns0"]["oversized_checked"], 2)
        self.assertEqual(report["edns0"]["safe_tc_tcp_retries"], 1)
        self.assertEqual(report["edns0"]["violation_count"], 1)
        self.assertEqual(report["edns0"]["violations"][0]["resolver"], "legacy-udp")

        # Bailiwick AD=1 check catches cross-zone wildcard response
        self.assertEqual(report["bailiwick"]["violation_count"], 1)
        self.assertEqual(report["bailiwick"]["violations"][0]["resolver"], "quirky-res")

        # Differential oracle detects real mismatches and clusters them
        self.assertGreaterEqual(report["oracle"]["discrepancy_count"], 3)
        self.assertTrue(report["summary"]["has_safety_violations"])

        # Fail-on-issues flag exits 1 when violations exist
        fail_proc = subprocess.run(
            [sys.executable, str(CHECK_ORACLE_PATH), "--input", str(PAIRED_FIXTURE_PATH), "--fail-on-issues"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(fail_proc.returncode, 1)

    def test_oracle_ignores_ttl_and_answer_ordering(self) -> None:
        batch = {
            "responses": [
                {
                    "resolver": "res-a",
                    "qname": "api.good.whitedns.lab",
                    "qtype": "A",
                    "cd": 0,
                    "rcode": "NOERROR",
                    "ad": True,
                    "aa": False,
                    "bailiwick_zone": "good.whitedns.lab",
                    "answers": [
                        {"owner": "api.good.whitedns.lab", "type": "A", "rdata": "198.51.100.30", "ttl": 300},
                        {"owner": "good.whitedns.lab", "type": "A", "rdata": "198.51.100.10", "ttl": 300},
                    ],
                },
                {
                    "resolver": "res-b",
                    "qname": "api.good.whitedns.lab",
                    "qtype": "A",
                    "cd": 0,
                    "rcode": "NOERROR",
                    "ad": True,
                    "aa": False,
                    "bailiwick_zone": "good.whitedns.lab",
                    "answers": [
                        {"owner": "good.whitedns.lab", "type": "A", "rdata": "198.51.100.10", "ttl": 45},
                        {"owner": "api.good.whitedns.lab", "type": "A", "rdata": "198.51.100.30", "ttl": 45},
                    ],
                },
            ]
        }
        report = oracle.evaluate_batch(batch)
        self.assertEqual(report["oracle"]["discrepancy_count"], 0)
        self.assertEqual(report["bailiwick"]["violation_count"], 0)
        self.assertEqual(report["edns0"]["violation_count"], 0)


class TestBfdOverlayConfig(unittest.TestCase):
    def test_overlay_markers_syntax_and_isolation(self) -> None:
        self.assertTrue(BFD_OVERLAY_PATH.is_file())
        text = BFD_OVERLAY_PATH.read_text(encoding="utf-8")

        for tok in FORBIDDEN_TOKENS:
            self.assertNotIn(tok, text)
        self.assertIsNone(FORBIDDEN_PORTS_RE.search(text))

        for ip_str in IPV4_RE.findall(text):
            addr = ipaddress.ip_address(ip_str)
            self.assertTrue(
                any(addr in net for net in FABRIC_ALLOWED_NETS),
                f"Unexpected IP in bfd-overlay.cfg: {addr}",
            )

        self.assertIn("OVERLAY ADDENDUM", text)
        self.assertIn("2606.12963", text)
        self.assertIn("set / bfd", text)
        self.assertIn("bfd enable true", text)
        for token in ("[spine1]", "[leaf1]", "[leaf2]", "10.52.1.1", "10.52.1.2", "10.52.2.1", "10.52.2.2"):
            self.assertIn(token, text)


if __name__ == "__main__":
    unittest.main()
