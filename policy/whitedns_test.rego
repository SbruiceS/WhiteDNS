package whitedns.policy_test

import data.whitedns.policy
import rego.v1

test_compose_denies_latest_and_wildcard_bind_and_missing_hardening if {
	bad_compose := {"services": {"rogue": {
		"image": "coredns/coredns:latest",
		"ports": ["0.0.0.0:15355:53/udp"],
	}}}
	msgs := policy.deny with input as bad_compose
	count(msgs) == 4
}

test_compose_allows_hardened_service if {
	good_compose := {"services": {"auth-dns": {
		"image": "internetsystemsconsortium/bind9:9.20",
		"ports": ["127.0.0.1:15353:53/udp"],
		"security_opt": ["no-new-privileges:true"],
		"cap_drop": ["ALL"],
	}}}
	msgs := policy.deny with input as good_compose
	count(msgs) == 0
}

test_clab_denies_external_access_and_latest if {
	bad_clab := {
		"mgmt": {"external-access": true},
		"topology": {"nodes": {"zeek": {"image": "zeek/zeek:latest"}}},
	}
	msgs := policy.deny with input as bad_clab
	count(msgs) == 2
}

test_clab_allows_isolated_pinned_topology if {
	good_clab := {
		"mgmt": {"external-access": false},
		"topology": {"nodes": {"srl": {"image": "ghcr.io/nokia/srlinux:25.3.3"}}},
	}
	msgs := policy.deny with input as good_clab
	count(msgs) == 0
}

test_whitedns_yaml_valid_defaults if {
	cfg := {
		"fail_on": "high",
		"threads": 16,
		"timeout": 2000,
		"telemetry_mode": "active_multi",
	}
	msgs := policy.deny with input as cfg
	count(msgs) == 0
}

test_whitedns_yaml_rejects_unsafe_values if {
	cfg := {
		"fail_on": "none",
		"threads": 512,
		"timeout": 10,
		"telemetry_mode": "raw",
	}
	msgs := policy.deny with input as cfg
	count(msgs) == 4
}
