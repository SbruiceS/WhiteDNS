import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import acl_check


class TestAclCheck(unittest.TestCase):
    def test_shadow_redundant_and_conflict(self):
        rules = [
            acl_check.AclRule(10, "0.0.0.0/0", "198.51.100.0/24", "udp", 53, 53, "accept"),
            acl_check.AclRule(20, "203.0.113.0/24", "198.51.100.10/32", "udp", 53, 53, "drop"),
            acl_check.AclRule(30, "203.0.113.5/32", "198.51.100.10/32", "udp", 53, 53, "accept"),
            acl_check.AclRule(40, "192.0.2.0/24", "198.51.100.0/24", "tcp", 179, 179, "accept"),
            acl_check.AclRule(50, "192.0.2.128/25", "198.51.100.0/23", "tcp", 179, 179, "drop"),
        ]
        issues = acl_check.verify_rules(rules)
        triples = {(i["earlier_id"], i["later_id"], i["kind"]) for i in issues}
        self.assertIn((10, 20, "shadowed"), triples)
        self.assertIn((10, 30, "redundant"), triples)
        self.assertIn((40, 50, "correlated_conflict"), triples)

    def test_disjoint_clean(self):
        rules = [
            acl_check.AclRule(10, "198.51.100.0/24", "198.51.100.0/24", "tcp", 179, 179, "accept"),
            acl_check.AclRule(20, "203.0.113.10/32", "198.51.100.10/32", "udp", 53, 53, "drop"),
        ]
        self.assertEqual(acl_check.verify_rules(rules), [])

    def test_invalid_cidr_flagged(self):
        rules = [acl_check.AclRule(99, "bad-cidr", "198.51.100.1/32", "udp", 53, 53, "drop")]
        issues = acl_check.verify_rules(rules)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["kind"], "invalid_rule")


if __name__ == "__main__":
    unittest.main()
