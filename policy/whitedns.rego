package whitedns.policy

import rego.v1

# ---------------------------------------------------------------------------
# Docker Compose policies (`docker-compose.yml`)
# Evaluate with: conftest test -p policy docker-compose.yml
# ---------------------------------------------------------------------------

deny contains msg if {
	some name, svc in input.services
	image := svc.image
	endswith(image, ":latest")
	msg := sprintf("compose service '%s' uses mutable ':latest' image tag (%s)", [name, image])
}

deny contains msg if {
	some name, svc in input.services
	some port in svc.ports
	port_str := sprintf("%v", [port])
	startswith(port_str, "0.0.0.0:")
	msg := sprintf("compose service '%s' binds host port on 0.0.0.0 (%s); bind to 127.0.0.1 instead", [name, port_str])
}

deny contains msg if {
	some name, svc in input.services
	not has_no_new_privileges(svc)
	msg := sprintf("compose service '%s' must set security_opt: ['no-new-privileges:true']", [name])
}

deny contains msg if {
	some name, svc in input.services
	not drops_all_caps(svc)
	msg := sprintf("compose service '%s' must set cap_drop: ['ALL']", [name])
}

has_no_new_privileges(svc) if {
	some opt in svc.security_opt
	opt == "no-new-privileges:true"
}

drops_all_caps(svc) if {
	some cap in svc.cap_drop
	upper(cap) == "ALL"
}

# ---------------------------------------------------------------------------
# Containerlab topology policies (`*.clab.yml`)
# Evaluate with: conftest test -p policy labs/lab.clab.yml
# ---------------------------------------------------------------------------

deny contains msg if {
	input.mgmt["external-access"] == true
	msg := "containerlab topology must set mgmt.external-access: false"
}

deny contains msg if {
	some node_name, node in input.topology.nodes
	image := node.image
	endswith(image, ":latest")
	msg := sprintf("containerlab node '%s' uses mutable ':latest' image tag (%s)", [node_name, image])
}

# ---------------------------------------------------------------------------
# WhiteDNS CLI config policies (`whitedns.yaml`)
# Evaluate with: conftest test -p policy whitedns.yaml
# ---------------------------------------------------------------------------

allowed_fail_on := {"low", "medium", "high", "critical"}

deny contains msg if {
	fail_on := input.fail_on
	not fail_on in allowed_fail_on
	msg := sprintf("whitedns.yaml fail_on '%v' must be one of %v", [fail_on, allowed_fail_on])
}

deny contains msg if {
	threads := input.threads
	is_number(threads)
	threads < 1
	msg := sprintf("whitedns.yaml threads (%v) must be >= 1", [threads])
}

deny contains msg if {
	threads := input.threads
	is_number(threads)
	threads > 128
	msg := sprintf("whitedns.yaml threads (%v) must be <= 128", [threads])
}

deny contains msg if {
	timeout := input.timeout
	is_number(timeout)
	timeout < 100
	msg := sprintf("whitedns.yaml timeout (%v ms) must be >= 100 ms", [timeout])
}

deny contains msg if {
	timeout := input.timeout
	is_number(timeout)
	timeout > 30000
	msg := sprintf("whitedns.yaml timeout (%v ms) must be <= 30000 ms", [timeout])
}

deny contains msg if {
	mode := input.telemetry_mode
	not mode in {"active_single", "active_multi", "passive"}
	msg := sprintf("whitedns.yaml telemetry_mode '%v' is invalid", [mode])
}
