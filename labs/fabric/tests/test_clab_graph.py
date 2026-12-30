import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "labs" / "fabric" / "scripts" / "clab-graph.py"


def load_mod():
    spec = importlib.util.spec_from_file_location("clab_graph", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestClabGraph(unittest.TestCase):
    def test_all_labs_generates_nodes_edges_and_risk(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--all-labs", "--repo-root", str(ROOT)],
            capture_output=True,
            text=True,
            check=True,
        )
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["schema"], "whitedns.knowledge_graph.v1")
        self.assertGreaterEqual(len(doc["nodes"]), 20)
        self.assertGreaterEqual(len(doc["edges"]), 25)
        types = {n["node_type"] for n in doc["nodes"]}
        self.assertIn("SrLinux", types)
        self.assertIn("RogueNode", types)
        self.assertIn("AnycastVip", types)
        self.assertIn("PolicyRule", types)
        etypes = {e["edge_type"] for e in doc["edges"]}
        self.assertIn("link", etypes)
        self.assertIn("advertises_vip", etypes)
        self.assertIn("forwards_to", etypes)
        self.assertIn("protects_policy", etypes)

    def test_risk_filtering_keeps_only_high_risk_nodes(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--all-labs", "--risk-level", "high", "--exclude-benign", "--repo-root", str(ROOT)],
            capture_output=True,
            text=True,
            check=True,
        )
        doc = json.loads(proc.stdout)
        self.assertGreaterEqual(len(doc["nodes"]), 2)
        for n in doc["nodes"]:
            self.assertFalse(n["benign_hub"])
            self.assertGreaterEqual(max(n["prior_risk"], n["lbp_risk"]), 0.70)

    def test_single_fabric_topology_scores_rogue_above_anycast(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--topo", "labs/fabric/fabric.clab.yml", "--repo-root", str(ROOT)],
            capture_output=True,
            text=True,
            check=True,
        )
        doc = json.loads(proc.stdout)
        by_label = {n["label"]: n for n in doc["nodes"]}
        self.assertIn("rogue-bgp-dns", by_label)
        self.assertIn("anycast-dns1", by_label)
        self.assertGreater(by_label["rogue-bgp-dns"]["prior_risk"], by_label["anycast-dns1"]["prior_risk"])


if __name__ == "__main__":
    unittest.main()
