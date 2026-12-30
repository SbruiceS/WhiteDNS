#!/usr/bin/env python3
"""Offline CI & fixture regression suite for WhiteDNS Phase 1 DNS Attack Lab.

Pure Python standard library only (zero external pip dependencies).
"""

import ipaddress
import json
import math
import os
import re
import subprocess
import unittest
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
TOPO_PATH = LAB_DIR / "whitedns-dns.clab.yml"
CONFIGS_DIR = LAB_DIR / "configs"
FIXTURES_DIR = LAB_DIR / "fixtures"

RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

EXPECTED_NODES = {
    "auth-good": "172.31.252.10",
    "auth-broken-dnssec": "172.31.252.11",
    "auth-oversized": "172.31.252.12",
    "resolver-unbound": "172.31.252.20",
    "rogue-coredns": "172.31.252.30",
    "zeek": "172.31.252.40",
    "wd-runner": "172.31.252.50",
}

MGMT_SUBNET = ipaddress.ip_network("172.31.252.0/24")

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ISO8601_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$"
)


def is_rfc5737(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in RFC5737_NETS)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def parse_topology_minimal(text: str) -> dict:
    """Minimal YAML subset parser for whitedns-dns.clab.yml (stdlib only)."""
    top = {}
    mgmt = {}
    nodes = {}
    section = None
    in_nodes = False
    cur_node = None
    in_binds = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0 and stripped.endswith(":"):
            section = stripped[:-1]
            in_nodes = False
            cur_node = None
            in_binds = False
            continue

        if indent == 0 and ":" in stripped:
            k, v = stripped.split(":", 1)
            top[k.strip()] = v.strip().strip('"').strip("'")
            continue

        if section == "mgmt" and indent == 2 and ":" in stripped:
            k, v = stripped.split(":", 1)
            mgmt[k.strip()] = v.strip().strip('"').strip("'")
            continue

        if section == "topology":
            if indent == 2:
                in_nodes = stripped == "nodes:"
                cur_node = None
                in_binds = False
                continue
            if in_nodes and indent == 4 and stripped.endswith(":"):
                cur_node = stripped[:-1]
                nodes[cur_node] = {"binds": []}
                in_binds = False
                continue
            if in_nodes and cur_node and indent == 6:
                if stripped == "binds:":
                    in_binds = True
                elif ":" in stripped:
                    in_binds = False
                    k, v = stripped.split(":", 1)
                    nodes[cur_node][k.strip()] = v.strip().strip('"').strip("'")
                continue
            if in_nodes and cur_node and in_binds and indent >= 8 and stripped.startswith("- "):
                nodes[cur_node]["binds"].append(stripped[2:].strip().strip('"').strip("'"))

    return {"top": top, "mgmt": mgmt, "nodes": nodes}


def parse_txt_record_chunks(zone_text: str) -> dict:
    """Extract TXT record owners and their list of RFC 1035 quoted string chunks."""
    records = {}
    lines = zone_text.splitlines()
    i = 0
    while i < len(lines):
        code = lines[i].split(";", 1)[0].strip()
        if not code:
            i += 1
            continue
        match = re.match(r"^(\S+)\s+(?:\d+\s+)?IN\s+TXT\s+(.*)$", code)
        if not match:
            i += 1
            continue
        owner, rest = match.group(1), match.group(2)
        buf = [rest]
        if "(" in rest and ")" not in rest:
            i += 1
            while i < len(lines):
                nxt = lines[i].split(";", 1)[0].strip()
                buf.append(nxt)
                if ")" in nxt:
                    break
                i += 1
        joined = " ".join(buf)
        chunks = re.findall(r'"([^"]*)"', joined)
        records[owner] = chunks
        i += 1
    return records


class TestTopologyAndIsolation(unittest.TestCase):
    def setUp(self):
        self.assertTrue(TOPO_PATH.is_file(), f"Missing topology file: {TOPO_PATH}")
        self.raw = TOPO_PATH.read_text(encoding="utf-8")
        self.parsed = parse_topology_minimal(self.raw)

    def test_isolation_invariants(self):
        self.assertEqual(self.parsed["top"].get("name"), "whitedns-p1-dns")
        self.assertEqual(self.parsed["top"].get("prefix"), "wdlab1")
        self.assertEqual(self.parsed["mgmt"].get("network"), "whitedns-p1-mgmt")
        self.assertEqual(self.parsed["mgmt"].get("ipv4-subnet"), "172.31.252.0/24")
        self.assertEqual(self.parsed["mgmt"].get("external-access"), "false")

    def test_nodes_and_unique_mgmt_ips(self):
        nodes = self.parsed["nodes"]
        self.assertEqual(set(nodes.keys()), set(EXPECTED_NODES.keys()))
        seen_ips = set()
        for name, expected_ip in EXPECTED_NODES.items():
            ip_str = nodes[name].get("mgmt-ipv4")
            self.assertEqual(ip_str, expected_ip, f"Unexpected mgmt-ipv4 for {name}")
            addr = ipaddress.ip_address(ip_str)
            self.assertIn(addr, MGMT_SUBNET)
            self.assertNotIn(ip_str, seen_ips)
            seen_ips.add(ip_str)

    def test_all_bind_paths_exist(self):
        total_binds = 0
        for name, cfg in self.parsed["nodes"].items():
            for bind in cfg["binds"]:
                parts = bind.split(":")
                self.assertGreaterEqual(len(parts), 2, f"Invalid bind on {name}: {bind}")
                src = (LAB_DIR / parts[0]).resolve()
                self.assertTrue(src.is_file(), f"Missing bind file for {name}: {parts[0]} -> {src}")
                total_binds += 1
        self.assertGreaterEqual(total_binds, 6)

    def test_no_forbidden_references(self):
        # Constructed at runtime so this test file does not self-match.
        forbidden = [
            "172.31." + "240.",
            "172.31." + "241.",
            "172.31." + "242.",
            "clab-" + "nexyora",
            "nex" + "yora-",
        ]
        forbidden_ports = [
            "54" + "32",
            "63" + "79",
            "42" + "22",
            "82" + "22",
            "80" + "80",
        ]
        for path in LAB_DIR.rglob("*"):
            if not path.is_file():
                continue
            if path.resolve() == Path(__file__).resolve():
                continue
            if "__pycache__" in path.parts or "generated" in path.parts or "captures" in path.parts:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            for token in forbidden:
                self.assertNotIn(token, content, f"Forbidden token {token!r} in {path}")
            for port in forbidden_ports:
                self.assertIsNone(
                    re.search(rf"(?<!\d){port}(?!\d)", content),
                    f"Forbidden port {port} in {path}",
                )


class TestDnsZoneFiles(unittest.TestCase):
    ZONE_FILES = (
        CONFIGS_DIR / "bind9-good" / "db.good.whitedns.lab",
        CONFIGS_DIR / "bind9-broken" / "db.broken.whitedns.lab",
        CONFIGS_DIR / "bind9-oversized" / "db.big.whitedns.lab",
    )

    def test_zones_exist_and_use_rfc5737_ips(self):
        for zone_path in self.ZONE_FILES:
            self.assertTrue(zone_path.is_file(), f"Missing zone file: {zone_path}")
            text = zone_path.read_text(encoding="utf-8")
            self.assertIn("$TTL", text)
            self.assertRegex(text, r"\bIN\s+SOA\b")
            self.assertRegex(text, r"\bIN\s+NS\b")
            self.assertRegex(text, r"\bIN\s+A\b")
            for line in text.splitlines():
                code = line.split(";", 1)[0]
                for ip_str in IPV4_RE.findall(code):
                    self.assertTrue(
                        is_rfc5737(ip_str),
                        f"Non-RFC-5737 IPv4 {ip_str} in {zone_path}",
                    )

    def test_oversized_zone_txt_chunks_and_payload(self):
        zone_path = CONFIGS_DIR / "bind9-oversized" / "db.big.whitedns.lab"
        text = zone_path.read_text(encoding="utf-8")
        txt_records = parse_txt_record_chunks(text)
        self.assertIn("@", txt_records, "Expected apex TXT record in db.big.whitedns.lab")
        self.assertIn("payload", txt_records, "Expected payload TXT record in db.big.whitedns.lab")
        for owner in ("@", "payload"):
            chunks = txt_records[owner]
            self.assertGreaterEqual(len(chunks), 5)
            total_bytes = 0
            for chunk in chunks:
                encoded = chunk.encode("ascii")
                self.assertLessEqual(
                    len(encoded),
                    255,
                    f"RFC 1035 TXT chunk exceeds 255 bytes in {owner}: {len(encoded)}",
                )
                total_bytes += len(encoded)
            self.assertGreater(
                total_bytes,
                1232,
                f"TXT payload for {owner} must exceed 1232 bytes, got {total_bytes}",
            )


class TestPassiveDnsFixtures(unittest.TestCase):
    def _load_jsonl(self, filename: str) -> list:
        path = FIXTURES_DIR / filename
        self.assertTrue(path.is_file(), f"Missing fixture: {path}")
        lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        rows = []
        for idx, line in enumerate(lines, 1):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                self.fail(f"{filename}:{idx}: invalid JSON: {exc}")
            self.assertIsInstance(obj, dict, f"{filename}:{idx}: expected JSON object")
            rows.append(obj)
        return rows

    def test_zeek_dns_normal(self):
        rows = self._load_jsonl("zeek_dns_normal.json")
        self.assertGreaterEqual(len(rows), 15)
        required = {"ts", "id.orig_h", "id.resp_h", "proto", "query", "qtype_name", "rcode", "AA", "TC"}
        for idx, obj in enumerate(rows, 1):
            missing = required - set(obj.keys())
            self.assertFalse(missing, f"zeek_dns_normal.json:{idx} missing keys: {missing}")
            self.assertTrue(obj["query"].endswith(".lab"), f"Non-.lab domain: {obj['query']}")
            self.assertTrue(is_rfc5737(obj["id.orig_h"]))
            self.assertTrue(is_rfc5737(obj["id.resp_h"]))
            for ans in obj.get("answers", []):
                if IPV4_RE.fullmatch(ans):
                    self.assertTrue(is_rfc5737(ans))

    def test_zeek_dns_tunnel(self):
        rows = self._load_jsonl("zeek_dns_tunnel.json")
        self.assertGreaterEqual(len(rows), 15)
        seen_labels = set()
        for idx, obj in enumerate(rows, 1):
            q = obj["query"]
            self.assertTrue(q.endswith(".exfil.whitedns.lab"), f"Line {idx}: {q}")
            label = q.split(".", 1)[0]
            self.assertGreaterEqual(len(label), 40, f"Tunnel label too short: {label}")
            self.assertGreater(shannon_entropy(label), 3.3, f"Low entropy label: {label}")
            self.assertTrue(is_rfc5737(obj["id.orig_h"]))
            self.assertTrue(is_rfc5737(obj["id.resp_h"]))
            self.assertEqual(obj["qtype_name"], "TXT")
            self.assertEqual(obj["rcode"], 3)
            seen_labels.add(label)
        self.assertEqual(len(seen_labels), len(rows))

    def test_zeek_dns_sparse(self):
        rows = self._load_jsonl("zeek_dns_sparse.json")
        self.assertEqual(len(rows), 5)
        self.assertLess(len(rows), 10)
        for obj in rows:
            self.assertTrue(obj["query"].endswith(".lab"))
            self.assertTrue(is_rfc5737(obj["id.orig_h"]))
            self.assertTrue(is_rfc5737(obj["id.resp_h"]))

    def test_suricata_eve_dns(self):
        rows = self._load_jsonl("suricata_eve_dns.json")
        self.assertGreaterEqual(len(rows), 12)
        for idx, obj in enumerate(rows, 1):
            self.assertEqual(obj.get("event_type"), "dns", f"Line {idx}: wrong event_type")
            self.assertRegex(obj.get("timestamp", ""), ISO8601_RE)
            self.assertTrue(is_rfc5737(obj["src_ip"]))
            self.assertTrue(is_rfc5737(obj["dest_ip"]))
            dns = obj.get("dns", {})
            self.assertEqual(dns.get("version"), 2)
            self.assertTrue(dns.get("rrname", "").endswith(".lab"))
            for ans in dns.get("answers", []):
                rdata = ans.get("rdata", "")
                if IPV4_RE.fullmatch(rdata):
                    self.assertTrue(is_rfc5737(rdata))

    def test_zeek_dns_sample_tsv(self):
        path = FIXTURES_DIR / "zeek_dns_sample.tsv"
        self.assertTrue(path.is_file(), f"Missing fixture: {path}")
        lines = [ln.rstrip("\r\n") for ln in path.read_text(encoding="utf-8").splitlines() if ln]
        headers = {}
        data_rows = []
        for line in lines:
            if line.startswith("#separator "):
                headers["separator"] = line
            elif line.startswith("#fields\t"):
                headers["fields"] = line.split("\t")[1:]
            elif line.startswith("#types\t"):
                headers["types"] = line.split("\t")[1:]
            elif not line.startswith("#"):
                data_rows.append(line.split("\t"))
        self.assertIn("separator", headers)
        self.assertIn("fields", headers)
        self.assertIn("types", headers)
        n_cols = len(headers["fields"])
        self.assertEqual(len(headers["types"]), n_cols)
        self.assertGreaterEqual(len(data_rows), 4)
        q_idx = headers["fields"].index("query")
        orig_idx = headers["fields"].index("id.orig_h")
        resp_idx = headers["fields"].index("id.resp_h")
        for idx, row in enumerate(data_rows, 1):
            self.assertEqual(len(row), n_cols, f"TSV row {idx} column count mismatch")
            self.assertTrue(row[q_idx].endswith(".lab"))
            self.assertTrue(is_rfc5737(row[orig_idx]))
            self.assertTrue(is_rfc5737(row[resp_idx]))


class TestWhiteDnsCliIntegration(unittest.TestCase):
    def test_whitedns_cli_tunnel_scan_if_available(self):
        cli_bin = os.environ.get("WHITEDNS_BIN", "").strip()
        if not cli_bin:
            self.skipTest("WHITEDNS_BIN not set; skipping live CLI regression subtest")
        self.assertTrue(Path(cli_bin).exists(), f"WHITEDNS_BIN does not exist: {cli_bin}")

        help_res = subprocess.run([cli_bin, "--help"], capture_output=True, text=True, timeout=15)
        self.assertEqual(help_res.returncode, 0, help_res.stderr)

        sparse = subprocess.run(
            [cli_bin, "tunnel-scan", str(FIXTURES_DIR / "zeek_dns_sparse.json")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(sparse.returncode, 0, sparse.stderr)
        self.assertIn("stage=INCONCLUSIVE", sparse.stdout)

        tunnel = subprocess.run(
            [cli_bin, "tunnel-scan", str(FIXTURES_DIR / "zeek_dns_tunnel.json")],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(tunnel.returncode, 0, tunnel.stderr)
        self.assertIn("stage=ANOMALY", tunnel.stdout)


if __name__ == "__main__":
    unittest.main()
