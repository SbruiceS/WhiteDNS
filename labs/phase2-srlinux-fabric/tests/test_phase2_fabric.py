"""Phase 2 Nokia SR Linux fabric validation tests (pure stdlib unittest)."""

from __future__ import annotations

import ipaddress
import pathlib
import re
import subprocess
import unittest


LAB_DIR = pathlib.Path(__file__).resolve().parent.parent
CLAB_FILE = LAB_DIR / "whitedns-fabric.clab.yml"
SRL_DIR = LAB_DIR / "configs" / "srlinux"
FRR_DIR = LAB_DIR / "configs" / "frr"
SCRIPTS_DIR = LAB_DIR / "scripts"

FORBIDDEN_SUBSTRINGS = (
    "172.31.240.",
    "172.31.241.",
    "172.31.242.",
    "clab-nexyora",
    "nexyora-",
    ":5432",
    ":6379",
    ":4222",
    ":8222",
    ":8080",
)

FORBIDDEN_PORTS_RE = re.compile(r"(?<!\d)(5432|6379|4222|8222|8080)(?!\d)")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ALLOWED_NETS = (
    ipaddress.ip_network("172.31.253.0/24"),
    ipaddress.ip_network("10.52.0.0/16"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/32"),
)


def parse_clab_topology(path: pathlib.Path) -> dict:
    """Minimal, deterministic parser for whitedns-fabric.clab.yml (no PyYAML)."""
    text = path.read_text(encoding="utf-8")
    data: dict = {
        "name": None,
        "prefix": None,
        "mgmt": {},
        "nodes": {},
        "links": [],
        "raw": text,
    }
    section = None
    subsection = None
    current_node = None
    in_binds = False

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            in_binds = False
            current_node = None
            subsection = None
            if stripped.startswith("name:"):
                data["name"] = stripped.split(":", 1)[1].strip()
                section = None
            elif stripped.startswith("prefix:"):
                data["prefix"] = stripped.split(":", 1)[1].strip()
                section = None
            elif stripped == "mgmt:":
                section = "mgmt"
            elif stripped == "topology:":
                section = "topology"
            else:
                section = None
            continue

        if section == "mgmt" and indent == 2 and ":" in stripped:
            k, v = stripped.split(":", 1)
            data["mgmt"][k.strip()] = v.strip()
            continue

        if section == "topology":
            if indent == 2:
                in_binds = False
                current_node = None
                if stripped == "nodes:":
                    subsection = "nodes"
                elif stripped == "links:":
                    subsection = "links"
                else:
                    subsection = stripped.rstrip(":")
                continue

            if subsection == "nodes":
                if indent == 4 and stripped.endswith(":"):
                    current_node = stripped[:-1].strip()
                    data["nodes"][current_node] = {"binds": [], "startup-config": None}
                    in_binds = False
                elif current_node and indent == 6:
                    if stripped == "binds:":
                        in_binds = True
                    else:
                        in_binds = False
                        if ":" in stripped:
                            k, v = stripped.split(":", 1)
                            data["nodes"][current_node][k.strip()] = v.strip()
                elif current_node and in_binds and indent >= 8 and stripped.startswith("- "):
                    data["nodes"][current_node]["binds"].append(stripped[2:].strip())
            elif subsection == "links" and indent == 4 and stripped.startswith("- endpoints:"):
                match = re.findall(r'"([^"]+)"', stripped)
                if len(match) != 2:
                    raise AssertionError(f"Unexpected link line: {raw_line}")
                data["links"].append(tuple(match))

    return data


def assert_no_isolation_leaks(testcase: unittest.TestCase, path: pathlib.Path) -> None:
    text = path.read_text(encoding="utf-8")
    for token in FORBIDDEN_SUBSTRINGS:
        testcase.assertNotIn(token, text, f"Forbidden token {token!r} found in {path}")
    port_match = FORBIDDEN_PORTS_RE.search(text)
    testcase.assertIsNone(
        port_match,
        f"Forbidden port {port_match.group(0) if port_match else ''} found in {path}",
    )


def assert_only_allowed_ipv4s(testcase: unittest.TestCase, path: pathlib.Path) -> None:
    text = path.read_text(encoding="utf-8")
    for ip_str in IPV4_RE.findall(text):
        # Ignore version numbers like 25.3.3 or 10.7.1 that aren't 4-octet IPv4s
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        testcase.assertTrue(
            any(addr in net for net in ALLOWED_NETS),
            f"Unexpected IPv4 address {addr} in {path}",
        )


def parse_srl_bgp_neighbors(cfg_text: str) -> dict[str, int]:
    """Return {neighbor_ip: peer_as} from SR Linux set CLI lines."""
    pattern = re.compile(
        r"^set\s+/\s+network-instance\s+default\s+protocols\s+bgp\s+"
        r"neighbor\s+(\d+\.\d+\.\d+\.\d+)\s+peer-as\s+(\d+)\s*$"
    )
    neighbors: dict[str, int] = {}
    for line in cfg_text.splitlines():
        match = pattern.match(line.strip())
        if match:
            neighbors[match.group(1)] = int(match.group(2))
    return neighbors


def parse_srl_local_ips(cfg_text: str) -> set[str]:
    pattern = re.compile(r"ipv4\s+address\s+(\d+\.\d+\.\d+\.\d+)/\d+")
    return set(pattern.findall(cfg_text))


class TestPhase2FabricTopology(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.topo = parse_clab_topology(CLAB_FILE)

    def test_isolation_invariants(self) -> None:
        self.assertEqual(self.topo["name"], "whitedns-p2-fabric")
        self.assertEqual(self.topo["prefix"], "wdlab2")
        self.assertEqual(self.topo["mgmt"].get("network"), "whitedns-p2-mgmt")
        self.assertEqual(self.topo["mgmt"].get("ipv4-subnet"), "172.31.253.0/24")
        self.assertEqual(self.topo["mgmt"].get("external-access"), "false")
        assert_no_isolation_leaks(self, CLAB_FILE)
        assert_only_allowed_ipv4s(self, CLAB_FILE)

    def test_expected_nodes_and_unique_mgmt_ips(self) -> None:
        nodes = self.topo["nodes"]
        expected_nodes = {
            "spine1",
            "leaf1",
            "leaf2",
            "anycast-dns1",
            "anycast-dns2",
            "rogue-bgp-dns",
            "telemetry-sink",
            "wd-probe",
        }
        self.assertEqual(set(nodes.keys()), expected_nodes)

        subnet = ipaddress.ip_network("172.31.253.0/24")
        seen_ips: set[str] = set()
        for name, cfg in nodes.items():
            ip_str = cfg.get("mgmt-ipv4")
            self.assertIsNotNone(ip_str, f"Node {name} missing mgmt-ipv4")
            addr = ipaddress.ip_address(ip_str)
            self.assertIn(addr, subnet, f"Node {name} mgmt-ipv4 {addr} outside {subnet}")
            self.assertNotIn(ip_str, seen_ips, f"Duplicate mgmt-ipv4 {ip_str}")
            seen_ips.add(ip_str)

    def test_startup_configs_and_binds_exist(self) -> None:
        for name, cfg in self.topo["nodes"].items():
            startup = cfg.get("startup-config")
            if startup:
                startup_path = (LAB_DIR / startup).resolve()
                self.assertTrue(startup_path.is_file(), f"Missing startup-config for {name}: {startup_path}")
            for bind in cfg.get("binds", []):
                host_part = bind.split(":", 1)[0]
                bind_path = (LAB_DIR / host_part).resolve()
                self.assertTrue(bind_path.is_file(), f"Missing bind file for {name}: {bind_path}")

    def test_links_valid_and_unique(self) -> None:
        nodes = set(self.topo["nodes"].keys())
        seen_pairs: set[frozenset[str]] = set()
        seen_endpoints: set[str] = set()

        for ep_a, ep_b in self.topo["links"]:
            node_a, if_a = ep_a.split(":", 1)
            node_b, if_b = ep_b.split(":", 1)
            self.assertIn(node_a, nodes, f"Unknown link node {node_a}")
            self.assertIn(node_b, nodes, f"Unknown link node {node_b}")
            self.assertTrue(if_a and if_b)
            self.assertNotEqual(ep_a, ep_b)
            self.assertNotIn(ep_a, seen_endpoints, f"Endpoint reused: {ep_a}")
            self.assertNotIn(ep_b, seen_endpoints, f"Endpoint reused: {ep_b}")
            seen_endpoints.add(ep_a)
            seen_endpoints.add(ep_b)

            pair = frozenset((ep_a, ep_b))
            self.assertNotIn(pair, seen_pairs, f"Duplicate link pair: {ep_a} <-> {ep_b}")
            seen_pairs.add(pair)

        expected_links = {
            frozenset(("spine1:e1-1", "leaf1:e1-1")),
            frozenset(("spine1:e1-2", "leaf2:e1-1")),
            frozenset(("leaf1:e1-2", "anycast-dns1:eth1")),
            frozenset(("leaf2:e1-2", "anycast-dns2:eth1")),
            frozenset(("leaf2:e1-3", "rogue-bgp-dns:eth1")),
            frozenset(("leaf1:e1-3", "wd-probe:eth1")),
            frozenset(("leaf1:e1-4", "telemetry-sink:eth1")),
        }
        self.assertEqual(seen_pairs, expected_links)


class TestSRLinuxConfigs(unittest.TestCase):
    EXPECTED_CFGS = ("spine1.cfg", "leaf1.cfg", "leaf2.cfg")

    def test_required_features_and_isolation(self) -> None:
        required_tokens = (
            "cpm-filter",
            "distributed-policer",
            "json-rpc-server",
            "gnmi-server",
            "protocols bgp",
            "sflow",
            "65999",
        )
        for filename in self.EXPECTED_CFGS:
            path = SRL_DIR / filename
            self.assertTrue(path.is_file(), f"Missing SR Linux config: {path}")
            text = path.read_text(encoding="utf-8")
            for token in required_tokens:
                self.assertIn(token, text, f"Missing {token!r} in {filename}")
            assert_no_isolation_leaks(self, path)
            assert_only_allowed_ipv4s(self, path)

    def test_spine_leaf_bgp_alignment(self) -> None:
        spine = (SRL_DIR / "spine1.cfg").read_text(encoding="utf-8")
        leaf1 = (SRL_DIR / "leaf1.cfg").read_text(encoding="utf-8")
        leaf2 = (SRL_DIR / "leaf2.cfg").read_text(encoding="utf-8")

        spine_neighbors = parse_srl_bgp_neighbors(spine)
        leaf1_neighbors = parse_srl_bgp_neighbors(leaf1)
        leaf2_neighbors = parse_srl_bgp_neighbors(leaf2)

        self.assertEqual(spine_neighbors.get("10.52.1.2"), 65001)
        self.assertEqual(spine_neighbors.get("10.52.2.2"), 65002)
        self.assertEqual(leaf1_neighbors.get("10.52.1.1"), 65000)
        self.assertEqual(leaf2_neighbors.get("10.52.2.1"), 65000)
        self.assertIn("10.52.1.2", parse_srl_local_ips(leaf1))
        self.assertIn("10.52.2.2", parse_srl_local_ips(leaf2))


class TestFRRConfigs(unittest.TestCase):
    def test_daemons_enabled(self) -> None:
        daemons = (FRR_DIR / "daemons").read_text(encoding="utf-8")
        self.assertIn("zebra=yes", daemons)
        self.assertIn("bgpd=yes", daemons)

    def test_vtysh_exists(self) -> None:
        self.assertTrue((FRR_DIR / "vtysh.conf").is_file())

    def test_anycast_and_rogue_bgp_match_leaves(self) -> None:
        leaf1_text = (SRL_DIR / "leaf1.cfg").read_text(encoding="utf-8")
        leaf2_text = (SRL_DIR / "leaf2.cfg").read_text(encoding="utf-8")
        leaf1_neighbors = parse_srl_bgp_neighbors(leaf1_text)
        leaf2_neighbors = parse_srl_bgp_neighbors(leaf2_text)
        leaf1_ips = parse_srl_local_ips(leaf1_text)
        leaf2_ips = parse_srl_local_ips(leaf2_text)

        cases = (
            ("anycast-dns1.conf", 65101, "10.52.11.1", 65001, leaf1_neighbors, leaf1_ips, True),
            ("anycast-dns2.conf", 65102, "10.52.12.1", 65002, leaf2_neighbors, leaf2_ips, True),
            ("rogue-bgp-dns.conf", 65999, "10.52.13.1", 65002, leaf2_neighbors, leaf2_ips, False),
        )

        for filename, asn, peer_ip, peer_as, leaf_neighbors, leaf_ips, should_announce in cases:
            path = FRR_DIR / filename
            text = path.read_text(encoding="utf-8")
            assert_no_isolation_leaks(self, path)
            assert_only_allowed_ipv4s(self, path)

            self.assertRegex(text, rf"(?m)^router bgp {asn}\s*$")
            self.assertRegex(text, rf"(?m)^\s*neighbor {re.escape(peer_ip)} remote-as {peer_as}\s*$")
            self.assertIn(peer_ip, leaf_ips, f"{filename} peer IP {peer_ip} missing on leaf")
            self.assertIn(asn, leaf_neighbors.values(), f"{filename} AS {asn} missing from leaf BGP config")

            active_network_lines = [
                line.strip()
                for line in text.splitlines()
                if line.strip() and not line.strip().startswith("!") and line.strip().startswith("network ")
            ]
            if should_announce:
                self.assertIn("network 198.51.100.53/32", active_network_lines)
            else:
                self.assertEqual(
                    active_network_lines,
                    [],
                    f"rogue-bgp-dns.conf must NOT advertise hijack prefix by default: {active_network_lines}",
                )


class TestOperationalScripts(unittest.TestCase):
    EXPECTED_SCRIPTS = (
        "chaos_netem.sh",
        "simulate_hijack.sh",
        "ingest_to_kg.sh",
        "gnmic_collect.sh",
    )

    def test_scripts_exist_clean_and_bash_syntax_valid(self) -> None:
        for name in self.EXPECTED_SCRIPTS:
            path = SCRIPTS_DIR / name
            self.assertTrue(path.is_file(), f"Missing script: {path}")
            assert_no_isolation_leaks(self, path)
            assert_only_allowed_ipv4s(self, path)
            result = subprocess.run(
                ["bash", "-n", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, f"bash -n failed for {name}: {result.stderr}")

    def test_scripts_support_dry_run(self) -> None:
        for name in self.EXPECTED_SCRIPTS:
            path = SCRIPTS_DIR / name
            result = subprocess.run(
                ["bash", str(path), "--mode", "dry-run"] if name != "simulate_hijack.sh" else ["bash", str(path), "dry-run"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, f"dry-run failed for {name}: {result.stderr}")
            self.assertIn("[dry-run]", result.stdout)


if __name__ == "__main__":
    unittest.main()
