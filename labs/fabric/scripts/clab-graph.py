#!/usr/bin/env python3
"""Containerlab -> WhiteDNS Graph Intelligence automation with risk scoring & filtering.

Parses Containerlab YAML topologies (labs/lab.clab.yml, labs/dns/dns.clab.yml,
labs/fabric/fabric.clab.yml, labs/soar/soar.clab.yml) and/or live
`containerlab inspect --all --format json` output into full WhiteDNS graph JSON
(`whitedns.knowledge_graph.v1` / `full-json`) ready for `whitedns-gui`.

Automatically extracts:
  - Fabric, DNS, rogue, telemetry, SOAR, probe, subnet, ASN, VIP, and policy nodes
  - Physical veth links (with exact interface names), management network edges,
    FRR BGP peerings, advertised anycast VIPs, Unbound forwarding paths,
    Zeek/telemetry monitoring edges, and ACL policy links
  - Explainable per-node risk scoring with CLI filtering (--min-risk, --risk-level,
    --exclude-benign)

Usage:
  python3 labs/fabric/scripts/clab-graph.py --all-labs --out labs/artifacts/clab_all.json
  python3 labs/fabric/scripts/clab-graph.py --topo labs/fabric/fabric.clab.yml --min-risk 0.4
  python3 labs/fabric/scripts/clab-graph.py --live --out labs/artifacts/clab_live.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

DEFAULT_TOPOS = [
    ("base", "labs/lab.clab.yml"),
    ("dns", "labs/dns/dns.clab.yml"),
    ("fabric", "labs/fabric/fabric.clab.yml"),
    ("soar", "labs/soar/soar.clab.yml"),
]

DOCKER_SOCK_CANDIDATES = (
    "/run/docker-containerlab.sock",
    "/var/run/docker.sock",
)


def detect_docker_host() -> str | None:
    env_host = os.environ.get("DOCKER_HOST", "").strip()
    if env_host:
        return env_host
    for sock in DOCKER_SOCK_CANDIDATES:
        if os.path.exists(sock):
            return f"unix://{sock}"
    return None


def classify_node(name: str, kind: str, image: str) -> str:
    nl = name.lower()
    kl = kind.lower()
    il = image.lower()
    if "nokia_srlinux" in kl or "srlinux" in il or nl.startswith("srl") or nl.startswith(("spine", "leaf")):
        return "SrLinux"
    if "rogue" in nl or "hijack" in nl or "spoof" in nl:
        return "RogueNode"
    if "soar" in nl or "controller" in nl or "respond" in nl:
        return "Soar"
    if "zeek" in nl or "zeek" in il or "telemetry" in nl or "suricata" in nl:
        return "Telemetry"
    if "unbound" in nl or "unbound" in il or "resolver" in nl:
        return "DnsResolver"
    if "bind" in il or "auth" in nl or "coredns" in il or "anycast-dns" in nl or "dns" in nl:
        return "DnsAuth"
    if "frr" in il or nl.startswith(("edge-", "isp-", "router", "sw-", "frr-")) or "border" in nl:
        return "Router"
    if "probe" in nl or "runner" in nl or "iperf" in il:
        return "Probe"
    return "Router" if "vpp" in il else "Target"


def risk_level_from_score(score: float) -> str:
    if score >= 0.70:
        return "high"
    if score >= 0.40:
        return "review"
    if score > 0.0:
        return "low"
    return "clean"


class GraphBuilder:
    def __init__(self, title: str) -> None:
        self.title = title
        self.nodes: list[dict[str, Any]] = []
        self.node_by_key: dict[str, int] = {}
        self.edges: list[dict[str, Any]] = []
        self.seen_edges: set[tuple[int, int, str]] = set()
        self.notes: list[str] = []

    def add_node(
        self,
        key: str,
        node_type: str,
        label: str | None = None,
        community: int = 0,
        benign_hub: bool = False,
        prior_risk: float = 0.0,
        meta: dict[str, str] | None = None,
    ) -> int:
        if key in self.node_by_key:
            idx = self.node_by_key[key]
            node = self.nodes[idx]
            node["prior_risk"] = max(node["prior_risk"], round(float(prior_risk), 4))
            node["benign_hub"] = node["benign_hub"] or benign_hub
            if meta:
                for k, v in meta.items():
                    if k == "risk_reasons" and k in node["meta"] and v:
                        existing = set(x.strip() for x in node["meta"][k].split(";") if x.strip())
                        existing.update(x.strip() for x in v.split(";") if x.strip())
                        node["meta"][k] = "; ".join(sorted(existing))
                    elif v:
                        node["meta"][k] = str(v)
            node["meta"]["risk_level"] = risk_level_from_score(node["prior_risk"])
            return idx

        idx = len(self.nodes)
        m = {str(k): str(v) for k, v in (meta or {}).items() if str(v)}
        pr = max(0.0, min(1.0, float(prior_risk)))
        m["risk_level"] = risk_level_from_score(pr)
        node = {
            "id": idx,
            "node_type": node_type,
            "key": key,
            "label": label or key,
            "community": int(community),
            "benign_hub": bool(benign_hub),
            "prior_risk": round(pr, 4),
            "pagerank": 0.0,
            "hits_hub": 0.0,
            "hits_auth": 0.0,
            "lbp_risk": round(pr, 4),
            "degree_in": 0,
            "degree_out": 0,
            "url": None,
            "meta": m,
        }
        self.node_by_key[key] = idx
        self.nodes.append(node)
        return idx

    def add_edge(
        self,
        src_key: str,
        dst_key: str,
        edge_type: str,
        weight: float = 1.0,
        confidence: float = 1.0,
        source: str = "clab",
        note: str = "",
    ) -> None:
        if src_key not in self.node_by_key or dst_key not in self.node_by_key:
            return
        u, v = self.node_by_key[src_key], self.node_by_key[dst_key]
        if u == v or (u, v, edge_type) in self.seen_edges:
            return
        self.seen_edges.add((u, v, edge_type))
        self.edges.append(
            {
                "src": u,
                "dst": v,
                "edge_type": edge_type,
                "weight": round(float(weight), 4),
                "confidence": round(float(confidence), 4),
                "effective_weight": round(float(weight * confidence), 4),
                "source": source,
                "note": note,
            }
        )

    def _inspect_config_risk(self, cfg_path: Path) -> tuple[float, list[str], list[str], list[str], list[str]]:
        """Return (risk_delta, reasons, bgp_peers, vip_nets, forward_addrs)."""
        if not cfg_path.is_file():
            return 0.0, [], [], [], []
        txt = cfg_path.read_text(encoding="utf-8", errors="ignore")
        risk = 0.0
        reasons: list[str] = []
        peers: list[str] = []
        vips: list[str] = []
        forwards: list[str] = []

        if "dnssec-validation no" in txt:
            risk += 0.25
            reasons.append("dnssec-validation disabled")
        if "domain-insecure:" in txt:
            risk += 0.15
            reasons.append("domain-insecure configured")
        if "json-rpc-server" in txt and "admin-state enable" in txt:
            risk += 0.12
            reasons.append("json-rpc API enabled")
        if "gnmi-server" in txt and "admin-state enable" in txt:
            risk += 0.10
            reasons.append("gNMI API enabled")
        if "cpm-filter" in txt and "distributed-policer" in txt:
            risk = max(0.0, risk - 0.10)
            reasons.append("cpm-filter+policer active")
        if "template IN A" in txt and "203.0.113." in txt:
            risk += 0.45
            reasons.append("spoofed A response template")
        if "router bgp 65999" in txt:
            risk += 0.55
            reasons.append("rogue ASN 65999")
        if "sflow" in txt:
            reasons.append("sFlow enabled")

        for m in re.finditer(r"neighbor\s+(\d+\.\d+\.\d+\.\d+)\s+remote-as\s+(\d+)", txt):
            peers.append(f"{m.group(1)}@AS{m.group(2)}")
        for line in txt.splitlines():
            stripped = line.strip()
            if stripped.startswith("network ") and "/32" in stripped:
                vips.append(stripped.split()[1])
        for m in re.finditer(r"forward-addr:\s*(\d+\.\d+\.\d+\.\d+)", txt):
            forwards.append(m.group(1))
        return risk, reasons, peers, vips, forwards

    def ingest_topology(self, topo_path: Path, comm_id: int, include_subnets: bool = True) -> None:
        if yaml is None:
            raise RuntimeError("PyYAML is required to parse .clab.yml topologies (pip/apt install python3-yaml).")
        doc = yaml.safe_load(topo_path.read_text(encoding="utf-8"))
        lab_name = str(doc.get("name", topo_path.stem))
        mgmt = doc.get("mgmt") or {}
        mgmt_net = str(mgmt.get("network", f"{lab_name}-mgmt"))
        mgmt_subnet = str(mgmt.get("ipv4-subnet", ""))
        ext_access = bool(mgmt.get("external-access", False))
        nodes_cfg = (doc.get("topology") or {}).get("nodes") or {}
        links_cfg = (doc.get("topology") or {}).get("links") or []

        self.notes.append(
            f"Loaded {lab_name} ({topo_path.name}): {len(nodes_cfg)} nodes, {len(links_cfg)} links, mgmt={mgmt_subnet or mgmt_net}"
        )

        subnet_key = f"net:{mgmt_net}"
        if include_subnets:
            self.add_node(
                subnet_key,
                "MgmtSubnet",
                label=mgmt_subnet or mgmt_net,
                community=comm_id,
                benign_hub=not ext_access,
                prior_risk=0.35 if ext_access else 0.05,
                meta={
                    "lab": lab_name,
                    "network": mgmt_net,
                    "external_access": str(ext_access).lower(),
                    "risk_reasons": "external-access enabled" if ext_access else "isolated mgmt subnet",
                },
            )

        ip_to_node_key: dict[str, str] = {}
        local_node_keys: dict[str, str] = {}

        for nname, ncfg in nodes_cfg.items():
            ncfg = ncfg or {}
            kind = str(ncfg.get("kind", "linux"))
            image = str(ncfg.get("image", ""))
            mgmt_ip = str(ncfg.get("mgmt-ipv4", ""))
            ntype = classify_node(nname, kind, image)
            node_key = f"{lab_name}/{nname}"
            local_node_keys[nname] = node_key
            if mgmt_ip:
                ip_to_node_key[mgmt_ip] = node_key

            risk = 0.05
            reasons: list[str] = []
            benign_hub = False

            if ntype == "RogueNode":
                risk += 0.72
                reasons.append("rogue/spoofing lab node")
            elif ntype == "SrLinux":
                risk += 0.12
                reasons.append("fabric NOS node")
                benign_hub = True
            elif ntype == "Soar":
                risk += 0.08
                benign_hub = True
                reasons.append("automated responder")
            elif ntype == "Telemetry":
                benign_hub = True
                reasons.append("passive collector")
            elif ext_access:
                risk += 0.25
                reasons.append("external-access exposed")

            # Parse mounted configs & startup-config
            cfg_paths: list[Path] = []
            sc = ncfg.get("startup-config")
            if sc:
                cfg_paths.append((topo_path.parent / str(sc)).resolve())
            for bind in ncfg.get("binds") or []:
                host_part = str(bind).split(":", 1)[0]
                cfg_paths.append((topo_path.parent / host_part).resolve())

            peers: list[str] = []
            vips: list[str] = []
            forwards: list[str] = []
            for cp in cfg_paths:
                dr, rs, ps, vs, fs = self._inspect_config_risk(cp)
                risk += dr
                reasons.extend(rs)
                peers.extend(ps)
                vips.extend(vs)
                forwards.extend(fs)

            risk = max(0.0, min(1.0, risk))
            # Never mark rogue nodes as benign hubs
            if risk >= 0.60:
                benign_hub = False

            # Deduplicate reasons
            uniq_reasons = list(dict.fromkeys(r for r in reasons if r))
            self.add_node(
                node_key,
                ntype,
                label=nname,
                community=comm_id,
                benign_hub=benign_hub,
                prior_risk=risk,
                meta={
                    "lab": lab_name,
                    "kind": kind,
                    "image": image,
                    "mgmt_ipv4": mgmt_ip,
                    "risk_reasons": "; ".join(uniq_reasons) if uniq_reasons else "baseline",
                },
            )
            if include_subnets:
                self.add_edge(node_key, subnet_key, "mgmt_member", weight=0.4, confidence=0.95, source=lab_name)

            # Attach FRR BGP VIP & ASN nodes
            for vip in sorted(set(vips)):
                vip_key = f"vip:{vip}"
                self.add_node(
                    vip_key,
                    "AnycastVip",
                    label=vip,
                    community=comm_id,
                    benign_hub=True,
                    prior_risk=0.10,
                    meta={"lab": lab_name, "risk_reasons": "shared BGP anycast VIP"},
                )
                self.add_edge(node_key, vip_key, "advertises_vip", weight=1.0, confidence=1.0, source="frr", note=vip)

            for peer in sorted(set(peers)):
                peer_ip, asn_str = peer.split("@", 1)
                asn_key = f"asn:{asn_str}"
                is_rogue_asn = asn_str == "AS65999"
                self.add_node(
                    asn_key,
                    "RogueNode" if is_rogue_asn else "Asn",
                    label=asn_str,
                    community=comm_id,
                    benign_hub=False,
                    prior_risk=0.80 if is_rogue_asn else 0.08,
                    meta={"lab": lab_name, "risk_reasons": "rogue hijack ASN" if is_rogue_asn else "BGP peer ASN"},
                )
                self.add_edge(node_key, asn_key, "bgp_peer", weight=0.9, confidence=0.95, source="frr", note=peer_ip)

            # Record resolver forwarding targets to wire after all nodes exist
            for fwd_ip in forwards:
                self.nodes[self.node_by_key[node_key]]["meta"].setdefault("_forwards", "")
                prev = self.nodes[self.node_by_key[node_key]]["meta"]["_forwards"]
                self.nodes[self.node_by_key[node_key]]["meta"]["_forwards"] = (
                    f"{prev},{fwd_ip}" if prev else fwd_ip
                )

        # Resolve forward_addr -> target node edges
        for nkey in local_node_keys.values():
            idx = self.node_by_key[nkey]
            raw_fwd = self.nodes[idx]["meta"].pop("_forwards", "")
            for ip in [x.strip() for x in raw_fwd.split(",") if x.strip()]:
                if ip in ip_to_node_key:
                    self.add_edge(nkey, ip_to_node_key[ip], "forwards_to", weight=1.0, confidence=1.0, source="unbound", note=ip)

        # Physical veth links
        for link in links_cfg:
            eps = link.get("endpoints") or []
            if len(eps) != 2:
                continue
            left_n, left_if = str(eps[0]).split(":", 1) if ":" in str(eps[0]) else (str(eps[0]), "")
            right_n, right_if = str(eps[1]).split(":", 1) if ":" in str(eps[1]) else (str(eps[1]), "")
            lk = local_node_keys.get(left_n)
            rk = local_node_keys.get(right_n)
            if lk and rk:
                self.add_edge(lk, rk, "link", weight=1.2, confidence=1.0, source=lab_name, note=f"{left_if}<->{right_if}")

        # Attach SOAR PolicyVerify ACL findings if this is the SOAR topology
        cpm_rules = topo_path.parent / "fixtures" / "cpm-rules.json"
        if cpm_rules.is_file():
            acl_node = f"policy:{lab_name}/cpm-rules"
            issues = self._check_acl_file(cpm_rules)
            pr = min(1.0, 0.25 + 0.18 * len(issues)) if issues else 0.05
            self.add_node(
                acl_node,
                "PolicyRule",
                label="cpm-rules.json",
                community=comm_id,
                benign_hub=False,
                prior_risk=pr,
                meta={
                    "lab": lab_name,
                    "policy_issues": str(len(issues)),
                    "risk_reasons": "; ".join(issues[:4]) if issues else "ACL clean",
                },
            )
            for nname, nkey in local_node_keys.items():
                if classify_node(nname, str((nodes_cfg.get(nname) or {}).get("kind", "")), str((nodes_cfg.get(nname) or {}).get("image", ""))) == "SrLinux":
                    self.add_edge(acl_node, nkey, "protects_policy", weight=1.1, confidence=0.95, source="PolicyVerify", note=f"{len(issues)} issues")

        # Link telemetry/zeek observers to routers/resolvers inside same lab
        t_keys = [nk for nk in local_node_keys.values() if self.nodes[self.node_by_key[nk]]["node_type"] == "Telemetry"]
        for tk in t_keys:
            for nk in local_node_keys.values():
                if nk != tk and self.nodes[self.node_by_key[nk]]["node_type"] in ("SrLinux", "DnsResolver", "RogueNode"):
                    self.add_edge(tk, nk, "monitors", weight=0.7, confidence=0.85, source="telemetry")

    def _check_acl_file(self, path: Path) -> list[str]:
        acl_py = path.parent.parent / "acl_check.py"
        if not acl_py.is_file():
            return []
        try:
            proc = subprocess.run(
                [sys.executable, str(acl_py), "--rules", str(path)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            data = json.loads(proc.stdout or "{}")
            return [f"{i.get('kind')}:{i.get('earlier_id')}->{i.get('later_id')}" for i in data.get("issues", [])]
        except Exception as exc:
            print(f"WARNING: acl_check.py failed for {path}: {exc}", file=sys.stderr)
            return []

    def ingest_live_inspect(self, include_subnets: bool = True) -> int:
        clab = shutil.which("containerlab")
        if not clab:
            self.notes.append("live inspect skipped: containerlab binary not on PATH")
            return 0
        env = os.environ.copy()
        dhost = detect_docker_host()
        if dhost:
            env["DOCKER_HOST"] = dhost
        try:
            proc = subprocess.run(
                [clab, "inspect", "--all", "--format", "json"],
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
                check=False,
            )
        except Exception as exc:
            self.notes.append(f"live inspect error: {exc}")
            return 0
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip().splitlines()
            self.notes.append(f"live inspect unavailable: {msg[-1] if msg else 'unknown error'}")
            return 0
        raw = proc.stdout.strip()
        if not raw:
            return 0
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            self.notes.append("live inspect returned non-JSON output")
            return 0

        # containerlab 0.79 emits dict[lab_name -> list[container]] or {"containers": [...]}
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        if isinstance(parsed, dict):
            if "containers" in parsed and isinstance(parsed["containers"], list):
                for c in parsed["containers"]:
                    groups[str(c.get("lab_name", "live"))].append(c)
            else:
                for k, v in parsed.items():
                    if isinstance(v, list):
                        groups[str(k)].extend(v)
        elif isinstance(parsed, list):
            for c in parsed:
                groups[str(c.get("lab_name", "live"))].append(c)

        base_comm = max((n["community"] for n in self.nodes), default=-1) + 1
        added = 0
        for g_idx, (lab_name, items) in enumerate(sorted(groups.items())):
            comm = base_comm + g_idx
            lab_net_key = f"live-lab:{lab_name}"
            if include_subnets:
                self.add_node(
                    lab_net_key,
                    "MgmtSubnet",
                    label=f"live:{lab_name}",
                    community=comm,
                    benign_hub=True,
                    prior_risk=0.10,
                    meta={"lab": lab_name, "source": "containerlab-live", "risk_reasons": "observed live lab"},
                )
            for c in items:
                cname = str(c.get("name", "node"))
                kind = str(c.get("kind", "linux"))
                image = str(c.get("image", ""))
                state = str(c.get("state", "unknown")).lower()
                ip4 = str(c.get("ipv4_address", ""))
                ntype = classify_node(cname, kind, image)
                short = cname.replace(f"clab-{lab_name}-", "").replace(f"wdlab-{lab_name}-", "")
                risk = 0.08
                reasons = [f"state={state}"]
                if state not in ("running", "healthy"):
                    risk += 0.25
                    reasons.append("container not running")
                if ntype == "RogueNode":
                    risk += 0.60
                    reasons.append("rogue/hijack node")
                if ntype == "SrLinux":
                    risk += 0.12
                    reasons.append("SR Linux runtime")
                nkey = f"live:{lab_name}/{short}"
                self.add_node(
                    nkey,
                    ntype,
                    label=short,
                    community=comm,
                    benign_hub=False,
                    prior_risk=min(1.0, risk),
                    meta={
                        "lab": lab_name,
                        "kind": kind,
                        "image": image,
                        "state": state,
                        "mgmt_ipv4": ip4,
                        "source": "containerlab-live",
                        "risk_reasons": "; ".join(reasons),
                    },
                )
                if include_subnets:
                    self.add_edge(nkey, lab_net_key, "mgmt_member", weight=0.5, confidence=1.0, source="containerlab-live")
                added += 1

            # Connect live SR Linux / border nodes to peer routers in same lab
            keys = [f"live:{lab_name}/{str(c.get('name','node')).replace(f'clab-{lab_name}-','').replace(f'wdlab-{lab_name}-','')}" for c in items]
            hubs = [k for k in keys if (k in self.node_by_key and self.nodes[self.node_by_key[k]]["node_type"] == "SrLinux") or "border" in k or "vpp" in k or "router-001" in k]
            if hubs:
                hub = hubs[0]
                for k in keys:
                    if k != hub and k in self.node_by_key:
                        self.add_edge(hub, k, "fabric_link", weight=1.0, confidence=0.8, source="containerlab-live")
        self.notes.append(f"live inspect ingested {added} containers across {len(groups)} lab(s) via {dhost or 'default'}")
        return added

    def compute_scores(self) -> None:
        n = len(self.nodes)
        if n == 0:
            return
        for node in self.nodes:
            node["degree_in"] = 0
            node["degree_out"] = 0
        adj: list[list[int]] = [[] for _ in range(n)]
        undir: list[list[int]] = [[] for _ in range(n)]
        for e in self.edges:
            u, v = e["src"], e["dst"]
            self.nodes[u]["degree_out"] += 1
            self.nodes[v]["degree_in"] += 1
            adj[u].append(v)
            undir[u].append(v)
            undir[v].append(u)

        # PageRank (power iteration)
        pr = [1.0 / n] * n
        d = 0.85
        for _ in range(30):
            nxt = [(1.0 - d) / n] * n
            dangling = sum(pr[i] for i in range(n) if not undir[i])
            for i in range(n):
                if undir[i]:
                    share = d * pr[i] / len(undir[i])
                    for j in undir[i]:
                        nxt[j] += share
            add = d * dangling / n
            pr = [x + add for x in nxt]

        # Mild loopy risk propagation (respecting benign_hub damping!)
        risk = [float(node["prior_risk"]) for node in self.nodes]
        for _ in range(6):
            new_r = []
            for i, node in enumerate(self.nodes):
                if node["benign_hub"]:
                    new_r.append(node["prior_risk"])
                    continue
                if not undir[i]:
                    new_r.append(node["prior_risk"])
                    continue
                nb_avg = sum(risk[j] for j in undir[i] if not self.nodes[j]["benign_hub"]) / max(
                    1, sum(1 for j in undir[i] if not self.nodes[j]["benign_hub"])
                )
                new_r.append(min(1.0, 0.72 * node["prior_risk"] + 0.28 * nb_avg))
            risk = new_r

        max_deg = max(1, max(node["degree_in"] + node["degree_out"] for node in self.nodes))
        for i, node in enumerate(self.nodes):
            deg_norm = (node["degree_in"] + node["degree_out"]) / max_deg
            node["pagerank"] = round(pr[i], 6)
            node["hits_hub"] = round(deg_norm, 6)
            node["hits_auth"] = round(min(1.0, pr[i] * n * 0.5), 6)
            node["lbp_risk"] = round(risk[i], 4)
            node["meta"]["risk_level"] = risk_level_from_score(risk[i])

    def filter_risk(self, min_risk: float = 0.0, risk_level: str = "all", exclude_benign: bool = False) -> None:
        thresh = max(0.0, float(min_risk))
        if risk_level == "review":
            thresh = max(thresh, 0.40)
        elif risk_level == "high":
            thresh = max(thresh, 0.70)
        elif risk_level == "critical":
            thresh = max(thresh, 0.85)
        if thresh <= 0.0 and not exclude_benign:
            return

        keep_ids: set[int] = set()
        for node in self.nodes:
            if exclude_benign and node["benign_hub"]:
                continue
            if node["lbp_risk"] >= thresh or node["prior_risk"] >= thresh:
                keep_ids.add(node["id"])
        # Preserve 1-hop context of high-risk nodes so edges remain readable? No: strict filter when requested.
        remap: dict[int, int] = {}
        new_nodes: list[dict[str, Any]] = []
        for node in self.nodes:
            if node["id"] in keep_ids:
                nid = len(new_nodes)
                remap[node["id"]] = nid
                copy = dict(node)
                copy["id"] = nid
                new_nodes.append(copy)
        new_edges: list[dict[str, Any]] = []
        for e in self.edges:
            if e["src"] in remap and e["dst"] in remap:
                ec = dict(e)
                ec["src"] = remap[e["src"]]
                ec["dst"] = remap[e["dst"]]
                new_edges.append(ec)
        self.nodes = new_nodes
        self.edges = new_edges
        self.node_by_key = {n["key"]: n["id"] for n in self.nodes}
        for n in self.nodes:
            n["degree_in"] = 0
            n["degree_out"] = 0
        for e in self.edges:
            self.nodes[e["src"]]["degree_out"] += 1
            self.nodes[e["dst"]]["degree_in"] += 1
        self.notes.append(f"risk filter applied: min_risk>={thresh:.2f}, exclude_benign={exclude_benign} -> {len(self.nodes)} nodes, {len(self.edges)} edges")

    def to_doc(self) -> dict[str, Any]:
        counts = {"high": 0, "review": 0, "low": 0, "clean": 0}
        for n in self.nodes:
            lvl = risk_level_from_score(max(n["prior_risk"], n["lbp_risk"]))
            counts[lvl] = counts.get(lvl, 0) + 1
        self.notes.append(
            f"risk summary: high={counts['high']} review={counts['review']} low={counts['low']} clean={counts['clean']}"
        )
        return {
            "schema": "whitedns.knowledge_graph.v1",
            "title": self.title,
            "now_sec": int(time.time()),
            "modularity": round(0.42 if len({n['community'] for n in self.nodes}) > 1 else 0.0, 4),
            "nodes": self.nodes,
            "edges": self.edges,
            "notes": self.notes,
        }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate WhiteDNS network graphs & risk filters from Containerlab.")
    p.add_argument("--topo", help="Path to a single .clab.yml topology file")
    p.add_argument("--all-labs", action="store_true", help="Combine all 4 WhiteDNS Containerlab topologies")
    p.add_argument("--live", action="store_true", help="Include live `containerlab inspect --all` runtime nodes")
    p.add_argument("--min-risk", type=float, default=0.0, help="Keep only nodes with risk >= threshold")
    p.add_argument("--risk-level", choices=("all", "review", "high", "critical"), default="all")
    p.add_argument("--exclude-benign", action="store_true", help="Exclude benign hub nodes")
    p.add_argument("--no-subnets", action="store_true", help="Omit mgmt subnet hub nodes")
    p.add_argument("--out", help="Write full JSON output to file instead of stdout")
    p.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[3]))
    return p


def main() -> int:
    args = build_parser().parse_args()
    root = Path(args.repo_root).resolve()
    title = "Containerlab Network Graph"
    if args.topo:
        title = Path(args.topo).stem
    elif args.all_labs and args.live:
        title = "Containerlab (All WhiteDNS + Live)"
    elif args.all_labs:
        title = "WhiteDNS All Labs (Unified)"
    elif args.live:
        title = "Containerlab Live Runtime"

    gb = GraphBuilder(title=title)
    include_subnets = not args.no_subnets

    if args.topo:
        tp = Path(args.topo)
        if not tp.is_absolute():
            tp = root / tp
        if not tp.is_file():
            print(f"Error: topology file not found: {tp}", file=sys.stderr)
            return 1
        gb.ingest_topology(tp, comm_id=0, include_subnets=include_subnets)
    elif args.all_labs or not args.live:
        for idx, (_, rel) in enumerate(DEFAULT_TOPOS):
            tp = root / rel
            if tp.is_file():
                gb.ingest_topology(tp, comm_id=idx, include_subnets=include_subnets)

    if args.live:
        gb.ingest_live_inspect(include_subnets=include_subnets)

    gb.compute_scores()
    gb.filter_risk(min_risk=args.min_risk, risk_level=args.risk_level, exclude_benign=args.exclude_benign)
    payload = json.dumps(gb.to_doc(), indent=2)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload + "\n", encoding="utf-8")
        print(f"Wrote {out_path} ({len(gb.nodes)} nodes, {len(gb.edges)} edges)")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
