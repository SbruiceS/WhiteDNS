// WhiteDNS Graph Intelligence Workbench — Pure-Rust Graph Analytics Engine
// Zero external crate dependencies beyond `std` and `crate::model`.
//
// Provides:
//   - Weighted directed PageRank (with dangling-node mass redistribution)
//   - Weighted L2-normalized HITS (hubs & authorities)
//   - Deterministic weighted undirected Louvain community detection + exact Newman Q
//   - Log-space damped Loopy Belief Propagation with anti-MintA multi-relation guard
//   - Structural utilities: connected components, shortest-path BFS, ego subgraph
//   - Fast-flux IPv4 /24 dispersion summary

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;

use crate::model::{GraphDocument, GraphEdge};

const MIN_EDGE_WEIGHT: f64 = 0.01;
const MIN_RISK_FOR_EVIDENCE: f64 = 0.01;
const MULTI_RELATION_CAP: f64 = 0.49;

/// Summary metrics returned by [`recompute_all`].
#[derive(Debug, Clone, PartialEq)]
pub struct AnalyticsSummary {
    pub modularity: f64,
    pub communities: usize,
    pub components: usize,
    pub density: f64,
    pub avg_degree: f64,
    pub max_degree: usize,
    pub top_hub: Option<usize>,
    pub top_authority: Option<usize>,
    pub top_pagerank: Option<usize>,
}

/// Recompute all node-level and document-level analytics in place.
///
/// Updates `pagerank`, `hits_hub`, `hits_auth`, `community`, `lbp_risk`,
/// `degree_in`, `degree_out`, and `doc.modularity`.
pub fn recompute_all(
    doc: &mut GraphDocument,
    resolution: f64,
    damping: f64,
    require_multi_relation: bool,
) -> AnalyticsSummary {
    doc.recompute_degrees();

    let pr = compute_pagerank(doc, damping, 100, 1e-9);
    let (hubs, auths) = compute_hits(doc, 100, 1e-9);
    let (comms, modularity) = compute_louvain(doc, resolution, 20);
    let lbp_damping = if damping.is_finite() {
        damping.clamp(0.1, 0.85)
    } else {
        0.5
    };
    let lbp = compute_lbp_risk(doc, 40, lbp_damping, require_multi_relation);

    for (i, node) in doc.nodes.iter_mut().enumerate() {
        node.pagerank = pr[i];
        node.hits_hub = hubs[i];
        node.hits_auth = auths[i];
        node.community = comms[i];
        node.lbp_risk = lbp[i];
    }
    doc.modularity = modularity;

    let n = doc.nodes.len();
    let community_count = comms.iter().copied().collect::<BTreeSet<_>>().len();
    let components = connected_components(doc);
    let density = doc.density();

    let (sum_deg, max_degree) = doc
        .nodes
        .iter()
        .fold((0usize, 0usize), |(sum, max_d), node| {
            let d = node.total_degree();
            (sum + d, max_d.max(d))
        });
    let avg_degree = if n == 0 {
        0.0
    } else {
        sum_deg as f64 / n as f64
    };

    AnalyticsSummary {
        modularity,
        communities: community_count,
        components,
        density,
        avg_degree,
        max_degree,
        top_hub: argmax(&hubs),
        top_authority: argmax(&auths),
        top_pagerank: argmax(&pr),
    }
}

/// Weighted directed PageRank using `effective_weight.max(0.01)` with
/// dangling-node mass redistribution. The returned vector sums to `1.0`
/// for any non-empty graph.
pub fn compute_pagerank(doc: &GraphDocument, damping: f64, max_iters: usize, tol: f64) -> Vec<f64> {
    let n = doc.nodes.len();
    if n == 0 {
        return Vec::new();
    }

    let d = if damping.is_finite() {
        damping.clamp(0.0, 1.0)
    } else {
        0.85
    };
    let eps = if tol.is_finite() && tol >= 0.0 {
        tol
    } else {
        1e-9
    };

    let mut out_weight = vec![0.0_f64; n];
    let mut edges = Vec::with_capacity(doc.edges.len());
    for e in &doc.edges {
        if e.src < n && e.dst < n {
            let w = edge_weight(e);
            out_weight[e.src] += w;
            edges.push((e.src, e.dst, w));
        }
    }

    let inv_n = 1.0 / n as f64;
    let mut rank = vec![inv_n; n];
    if max_iters == 0 {
        return rank;
    }

    let mut next = vec![0.0_f64; n];
    for _ in 0..max_iters {
        let mut dangling_mass = 0.0_f64;
        for i in 0..n {
            if out_weight[i] == 0.0 {
                dangling_mass += rank[i];
            }
        }

        let base = (1.0 - d + d * dangling_mass) * inv_n;
        next.fill(base);

        for &(src, dst, w) in &edges {
            next[dst] += d * rank[src] * (w / out_weight[src]);
        }

        let sum: f64 = next.iter().sum();
        if sum > 0.0 && sum.is_finite() {
            let inv_sum = 1.0 / sum;
            for v in &mut next {
                *v *= inv_sum;
            }
        }

        let mut diff = 0.0_f64;
        for i in 0..n {
            diff += (next[i] - rank[i]).abs();
        }
        std::mem::swap(&mut rank, &mut next);
        if diff < eps {
            break;
        }
    }

    let sum: f64 = rank.iter().sum();
    if sum > 0.0 && sum.is_finite() {
        let inv_sum = 1.0 / sum;
        for v in &mut rank {
            *v *= inv_sum;
        }
    }
    rank
}

/// Weighted HITS (hubs & authorities) with L2 normalization.
/// Returns `(hubs, authorities)`. Both vectors are zero when the graph has no
/// valid edges.
pub fn compute_hits(doc: &GraphDocument, max_iters: usize, tol: f64) -> (Vec<f64>, Vec<f64>) {
    let n = doc.nodes.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }

    let mut edges = Vec::with_capacity(doc.edges.len());
    for e in &doc.edges {
        if e.src < n && e.dst < n {
            edges.push((e.src, e.dst, edge_weight(e)));
        }
    }
    if edges.is_empty() {
        return (vec![0.0; n], vec![0.0; n]);
    }

    let eps = if tol.is_finite() && tol >= 0.0 {
        tol
    } else {
        1e-9
    };

    let init = 1.0 / (n as f64).sqrt();
    let mut hub = vec![init; n];
    let mut auth = vec![init; n];
    if max_iters == 0 {
        return (hub, auth);
    }

    let mut next_auth = vec![0.0_f64; n];
    let mut next_hub = vec![0.0_f64; n];

    for _ in 0..max_iters {
        next_auth.fill(0.0);
        for &(src, dst, w) in &edges {
            next_auth[dst] += hub[src] * w;
        }
        l2_normalize(&mut next_auth);

        next_hub.fill(0.0);
        for &(src, dst, w) in &edges {
            next_hub[src] += next_auth[dst] * w;
        }
        l2_normalize(&mut next_hub);

        let mut diff = 0.0_f64;
        for i in 0..n {
            diff += (next_hub[i] - hub[i]).abs() + (next_auth[i] - auth[i]).abs();
        }
        std::mem::swap(&mut hub, &mut next_hub);
        std::mem::swap(&mut auth, &mut next_auth);
        if diff < eps {
            break;
        }
    }

    (hub, auth)
}

/// Deterministic weighted undirected Louvain-style community detection.
///
/// Local modularity moves optimize the resolution-scaled objective using
/// `resolution` (`gamma`), followed by super-node coarsening up to
/// `max_passes`, deterministic community compaction to `0..k-1`, and exact
/// Newman modularity `Q` (with `gamma = 1.0`).
pub fn compute_louvain(doc: &GraphDocument, resolution: f64, max_passes: usize) -> (Vec<i32>, f64) {
    let n = doc.nodes.len();
    if n == 0 {
        return (Vec::new(), 0.0);
    }

    let gamma = if resolution.is_finite() && resolution > 0.0 {
        resolution
    } else {
        1.0
    };

    // Build deterministic aggregated undirected graph.
    let mut orig_adj: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
    let mut orig_self = vec![0.0_f64; n];
    let mut orig_deg = vec![0.0_f64; n];
    let mut two_m = 0.0_f64;

    for e in &doc.edges {
        if e.src >= n || e.dst >= n {
            continue;
        }
        let w = edge_weight(e);
        if e.src == e.dst {
            orig_self[e.src] += w;
            orig_deg[e.src] += 2.0 * w;
            two_m += 2.0 * w;
        } else {
            *orig_adj[e.src].entry(e.dst).or_default() += w;
            *orig_adj[e.dst].entry(e.src).or_default() += w;
            orig_deg[e.src] += w;
            orig_deg[e.dst] += w;
            two_m += 2.0 * w;
        }
    }

    if two_m <= 0.0 {
        let singletons: Vec<i32> = (0..n).map(|i| i as i32).collect();
        return (singletons, 0.0);
    }

    let mut orig_comm: Vec<usize> = (0..n).collect();
    if max_passes == 0 {
        let q = newman_modularity(&orig_adj, &orig_self, &orig_deg, two_m, &orig_comm);
        return (compact_communities(&orig_comm), q);
    }

    // Current coarsened graph for multi-level Louvain passes.
    let mut adj = orig_adj.clone();
    let mut self_loop = orig_self.clone();
    let mut deg = orig_deg.clone();
    let mut node_to_orig: Vec<Vec<usize>> = (0..n).map(|i| vec![i]).collect();

    for _pass in 0..max_passes {
        let cur_n = adj.len();
        let mut comm: Vec<usize> = (0..cur_n).collect();
        let mut tot: Vec<f64> = deg.clone();

        // Phase 1: deterministic local modularity moves.
        let mut moved_any = false;
        let max_local_iters = cur_n.max(1).min(64) * 2;
        for _ in 0..max_local_iters {
            let mut moved_this_iter = false;
            for i in 0..cur_n {
                let ki = deg[i];
                if ki <= 0.0 {
                    continue;
                }
                let ci = comm[i];
                tot[ci] -= ki;

                let mut weight_to_comm: BTreeMap<usize, f64> = BTreeMap::new();
                for (&nb, &w) in &adj[i] {
                    *weight_to_comm.entry(comm[nb]).or_default() += w;
                }

                let cur_in = weight_to_comm.get(&ci).copied().unwrap_or(0.0);
                let cur_gain = cur_in - gamma * tot[ci] * ki / two_m;

                let mut best_c = ci;
                let mut best_gain = cur_gain;

                for (&cand_c, &k_i_c) in &weight_to_comm {
                    if cand_c == ci {
                        continue;
                    }
                    let gain = k_i_c - gamma * tot[cand_c] * ki / two_m;
                    if gain > best_gain + 1e-12
                        || ((gain - best_gain).abs() <= 1e-12 && best_c != ci && cand_c < best_c)
                    {
                        best_gain = gain;
                        best_c = cand_c;
                    }
                }

                comm[i] = best_c;
                tot[best_c] += ki;

                if best_c != ci {
                    moved_this_iter = true;
                    moved_any = true;
                }
            }
            if !moved_this_iter {
                break;
            }
        }

        if !moved_any {
            break;
        }

        // Compact current level communities into 0..k-1.
        let mut remap: BTreeMap<usize, usize> = BTreeMap::new();
        let mut next_id = 0usize;
        for &c in &comm {
            if let std::collections::btree_map::Entry::Vacant(e) = remap.entry(c) {
                e.insert(next_id);
                next_id += 1;
            }
        }
        let k = next_id;
        for (i, &c) in comm.iter().enumerate() {
            let super_c = remap[&c];
            for &orig_i in &node_to_orig[i] {
                orig_comm[orig_i] = super_c;
            }
        }

        if k == cur_n || k <= 1 {
            break;
        }

        // Phase 2: coarsen graph into `k` super-nodes.
        let mut new_adj: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); k];
        let mut new_self = vec![0.0_f64; k];
        let mut new_deg = vec![0.0_f64; k];
        let mut new_members: Vec<Vec<usize>> = vec![Vec::new(); k];

        for i in 0..cur_n {
            let ci = remap[&comm[i]];
            new_self[ci] += self_loop[i];
            new_deg[ci] += deg[i];
            new_members[ci].extend_from_slice(&node_to_orig[i]);
            for (&nb, &w) in &adj[i] {
                if nb <= i {
                    continue; // each undirected pair processed once
                }
                let cj = remap[&comm[nb]];
                if ci == cj {
                    new_self[ci] += w;
                } else {
                    *new_adj[ci].entry(cj).or_default() += w;
                    *new_adj[cj].entry(ci).or_default() += w;
                }
            }
        }

        adj = new_adj;
        self_loop = new_self;
        deg = new_deg;
        node_to_orig = new_members;
    }

    let compacted = compact_communities(&orig_comm);
    let q = newman_modularity(&orig_adj, &orig_self, &orig_deg, two_m, &orig_comm);
    (compacted, q)
}

/// Log-space damped Loopy Belief Propagation (noisy-OR cavity formulation) with
/// the **anti-*MintA* multi-relation guard**.
///
/// Unseeded nodes (`prior_risk <= 0.0`) cannot exceed `0.49` when
/// `require_multi_relation` is `true` unless at least `2` distinct neighbor
/// `edge_type`s carry risk to the node. Unseeded `benign_hub` nodes neither
/// accumulate nor relay risk.
pub fn compute_lbp_risk(
    doc: &GraphDocument,
    max_iters: usize,
    damping: f64,
    require_multi_relation: bool,
) -> Vec<f64> {
    let n = doc.nodes.len();
    if n == 0 {
        return Vec::new();
    }

    let has_seed = doc
        .nodes
        .iter()
        .any(|node| node.prior_risk.is_finite() && node.prior_risk > 0.0);
    if !has_seed {
        return vec![0.0; n];
    }

    let damp = if damping.is_finite() {
        damping.clamp(0.0, 0.99)
    } else {
        0.5
    };

    let mut is_seeded = vec![false; n];
    let mut is_blocked_hub = vec![false; n];
    let mut log_one_minus_prior = vec![0.0_f64; n];

    for (i, node) in doc.nodes.iter().enumerate() {
        let p = if node.prior_risk.is_finite() && node.prior_risk > 0.0 {
            is_seeded[i] = true;
            node.prior_risk.clamp(0.0, 0.9999)
        } else {
            0.0
        };
        log_one_minus_prior[i] = (1.0 - p).max(1e-12).ln();
        is_blocked_hub[i] = node.benign_hub && !is_seeded[i];
    }

    // Deduplicate parallel edges by (u, v, edge_type) so repeated resolver
    // observations do not artificially multiply risk.
    let mut pair_coupling: BTreeMap<(usize, usize, String), f64> = BTreeMap::new();
    for e in &doc.edges {
        if e.src >= n || e.dst >= n || e.src == e.dst {
            continue;
        }
        if is_blocked_hub[e.src] || is_blocked_hub[e.dst] {
            continue;
        }
        let ew = if e.effective_weight.is_finite() {
            e.effective_weight
        } else {
            0.0
        };
        let conf = if e.confidence.is_finite() {
            e.confidence.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let coupling = (ew * conf).clamp(MIN_EDGE_WEIGHT, 0.85);
        let (u, v) = (e.src.min(e.dst), e.src.max(e.dst));
        let entry = pair_coupling
            .entry((u, v, e.edge_type.clone()))
            .or_insert(0.0);
        if coupling > *entry {
            *entry = coupling;
        }
    }

    // Build symmetric directed message slots so each undirected factor edge
    // carries independent forward/reverse messages for the cavity update.
    struct MsgEdge {
        src: usize,
        rev: usize,
        coupling: f64,
        edge_type: String,
    }

    let mut msg_edges: Vec<MsgEdge> = Vec::with_capacity(pair_coupling.len() * 2);
    let mut incoming: Vec<Vec<usize>> = vec![Vec::new(); n];

    for ((u, v, edge_type), coupling) in pair_coupling {
        let fwd_idx = msg_edges.len();
        let rev_idx = fwd_idx + 1;
        msg_edges.push(MsgEdge {
            src: u,
            rev: rev_idx,
            coupling,
            edge_type: edge_type.clone(),
        });
        msg_edges.push(MsgEdge {
            src: v,
            rev: fwd_idx,
            coupling,
            edge_type,
        });
        incoming[v].push(fwd_idx);
        incoming[u].push(rev_idx);
    }

    let m = msg_edges.len();
    let mut msg = vec![0.0_f64; m];
    let mut next_msg = vec![0.0_f64; m];
    let mut log_survival = log_one_minus_prior.clone();

    for _ in 0..max_iters {
        // Compute current log-survival for every node from prior + incoming msgs.
        for i in 0..n {
            let mut ls = log_one_minus_prior[i];
            for &midx in &incoming[i] {
                ls += (1.0 - msg[midx]).max(1e-12).ln();
            }
            log_survival[i] = ls.min(0.0);
        }

        // Update each directed message using the cavity belief (excluding reverse).
        let mut max_delta = 0.0_f64;
        for (idx, me) in msg_edges.iter().enumerate() {
            let rev_ls = (1.0 - msg[me.rev]).max(1e-12).ln();
            let cavity_ls = (log_survival[me.src] - rev_ls).min(0.0);
            let cavity_belief = (1.0 - cavity_ls.exp()).clamp(0.0, 0.9999);
            let raw = (me.coupling * cavity_belief).clamp(0.0, 0.9999);
            let updated = (damp * msg[idx] + (1.0 - damp) * raw).clamp(0.0, 0.9999);
            max_delta = max_delta.max((updated - msg[idx]).abs());
            next_msg[idx] = updated;
        }

        std::mem::swap(&mut msg, &mut next_msg);
        if max_delta < 1e-6 {
            break;
        }
    }

    // Final beliefs with optional anti-MintA multi-relation guard.
    let mut risk = vec![0.0_f64; n];
    for i in 0..n {
        if is_blocked_hub[i] {
            risk[i] = 0.0;
            continue;
        }
        let mut ls = log_one_minus_prior[i];
        let mut active_relations: BTreeSet<&str> = BTreeSet::new();
        for &midx in &incoming[i] {
            let mv = msg[midx];
            ls += (1.0 - mv).max(1e-12).ln();
            if mv >= MIN_RISK_FOR_EVIDENCE {
                active_relations.insert(msg_edges[midx].edge_type.as_str());
            }
        }
        let mut belief = (1.0 - ls.min(0.0).exp()).clamp(0.0, 1.0);
        if require_multi_relation && !is_seeded[i] && active_relations.len() < 2 {
            belief = belief.min(MULTI_RELATION_CAP);
        }
        risk[i] = belief;
    }

    risk
}

/// Count undirected connected components using BFS.
pub fn connected_components(doc: &GraphDocument) -> usize {
    let n = doc.nodes.len();
    if n == 0 {
        return 0;
    }

    let adj = build_undirected_adj(doc);
    let mut visited = vec![false; n];
    let mut queue = VecDeque::new();
    let mut components = 0usize;

    for start in 0..n {
        if visited[start] {
            continue;
        }
        components += 1;
        visited[start] = true;
        queue.push_back(start);
        while let Some(u) = queue.pop_front() {
            for &v in &adj[u] {
                if !visited[v] {
                    visited[v] = true;
                    queue.push_back(v);
                }
            }
        }
    }

    components
}

/// Deterministic undirected shortest hop path between `src` and `dst` for
/// interactive Shift+Click path tracing.
pub fn shortest_path_bfs(doc: &GraphDocument, src: usize, dst: usize) -> Option<Vec<usize>> {
    let n = doc.nodes.len();
    if src >= n || dst >= n {
        return None;
    }
    if src == dst {
        return Some(vec![src]);
    }

    let adj = build_undirected_adj(doc);
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut visited = vec![false; n];
    let mut queue = VecDeque::new();

    visited[src] = true;
    queue.push_back(src);

    let mut found = false;
    while let Some(u) = queue.pop_front() {
        if u == dst {
            found = true;
            break;
        }
        for &v in &adj[u] {
            if !visited[v] {
                visited[v] = true;
                parent[v] = Some(u);
                if v == dst {
                    found = true;
                    break;
                }
                queue.push_back(v);
            }
        }
        if found {
            break;
        }
    }

    if !found {
        return None;
    }

    let mut path = Vec::new();
    let mut cur = Some(dst);
    while let Some(node) = cur {
        path.push(node);
        cur = parent[node];
    }
    path.reverse();
    Some(path)
}

/// Return all node indices within `hops` undirected steps of `center`.
pub fn ego_subgraph(doc: &GraphDocument, center: usize, hops: usize) -> BTreeSet<usize> {
    let n = doc.nodes.len();
    let mut result = BTreeSet::new();
    if center >= n {
        return result;
    }

    result.insert(center);
    if hops == 0 {
        return result;
    }

    let adj = build_undirected_adj(doc);
    let mut queue = VecDeque::new();
    queue.push_back((center, 0usize));

    while let Some((u, depth)) = queue.pop_front() {
        if depth >= hops {
            continue;
        }
        for &v in &adj[u] {
            if result.insert(v) {
                queue.push_back((v, depth + 1));
            }
        }
    }

    result
}

/// Compute fast-flux dispersion metrics: `(unique_ipv4, unique_subnet24, dispersion_ratio)`.
///
/// Counts distinct `IPv4` node keys and distinct `/24` subnets (both explicit
/// `Subnet24` nodes and `/24` prefixes derived from parseable IPv4 node keys).
/// `dispersion_ratio` is `unique_subnet24 / unique_ipv4` (clamped to `[0.0, 1.0]`),
/// or `0.0` when there are no IPv4 nodes.
pub fn fast_flux_summary(doc: &GraphDocument) -> (usize, usize, f64) {
    let mut ipv4s: BTreeSet<&str> = BTreeSet::new();
    let mut subnets: BTreeSet<String> = BTreeSet::new();

    for node in &doc.nodes {
        if node.node_type.eq_ignore_ascii_case("ipv4") {
            let key = node.key.trim();
            if !key.is_empty() {
                ipv4s.insert(key);
                if let Ok(ip) = key.parse::<Ipv4Addr>() {
                    let o = ip.octets();
                    subnets.insert(format!("{}.{}.{}.0/24", o[0], o[1], o[2]));
                }
            }
        } else if node.node_type.eq_ignore_ascii_case("subnet24") {
            let key = node.key.trim();
            if !key.is_empty() {
                subnets.insert(key.to_string());
            }
        }
    }

    let unique_ipv4 = ipv4s.len();
    let unique_subnet24 = subnets.len();
    let dispersion_ratio = if unique_ipv4 == 0 {
        0.0
    } else {
        (unique_subnet24 as f64 / unique_ipv4 as f64).min(1.0)
    };
    (unique_ipv4, unique_subnet24, dispersion_ratio)
}

#[inline]
fn edge_weight(e: &GraphEdge) -> f64 {
    if e.effective_weight.is_finite() {
        e.effective_weight.max(MIN_EDGE_WEIGHT)
    } else {
        MIN_EDGE_WEIGHT
    }
}

fn l2_normalize(v: &mut [f64]) {
    let norm = v.iter().map(|x| x * x).sum::<f64>().sqrt();
    if norm > 0.0 && norm.is_finite() {
        let inv = 1.0 / norm;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

fn argmax(values: &[f64]) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (i, &v) in values.iter().enumerate() {
        if !v.is_finite() {
            continue;
        }
        match best {
            None => best = Some((i, v)),
            Some((_, bv)) if v > bv => best = Some((i, v)),
            _ => {}
        }
    }
    best.map(|(i, _)| i)
}

fn compact_communities(raw: &[usize]) -> Vec<i32> {
    let mut remap: BTreeMap<usize, i32> = BTreeMap::new();
    let mut next_id = 0_i32;
    let mut out = Vec::with_capacity(raw.len());
    for &c in raw {
        let id = *remap.entry(c).or_insert_with(|| {
            let assigned = next_id;
            next_id += 1;
            assigned
        });
        out.push(id);
    }
    out
}

fn newman_modularity(
    adj: &[BTreeMap<usize, f64>],
    self_loop: &[f64],
    deg: &[f64],
    two_m: f64,
    comm: &[usize],
) -> f64 {
    if two_m <= 0.0 {
        return 0.0;
    }
    let mut sum_in: BTreeMap<usize, f64> = BTreeMap::new();
    let mut sum_tot: BTreeMap<usize, f64> = BTreeMap::new();

    for i in 0..comm.len() {
        let ci = comm[i];
        *sum_tot.entry(ci).or_default() += deg[i];
        *sum_in.entry(ci).or_default() += 2.0 * self_loop[i];
        for (&nb, &w) in &adj[i] {
            if comm[nb] == ci {
                *sum_in.entry(ci).or_default() += w;
            }
        }
    }

    let mut q = 0.0_f64;
    for (&c, &tot) in &sum_tot {
        let sin = sum_in.get(&c).copied().unwrap_or(0.0);
        q += sin - (tot * tot) / two_m;
    }
    q / two_m
}

fn build_undirected_adj(doc: &GraphDocument) -> Vec<Vec<usize>> {
    let n = doc.nodes.len();
    let mut sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for e in &doc.edges {
        if e.src < n && e.dst < n && e.src != e.dst {
            sets[e.src].insert(e.dst);
            sets[e.dst].insert(e.src);
        }
    }
    sets.into_iter().map(|s| s.into_iter().collect()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::GraphNode;

    fn make_node(id: usize, node_type: &str, key: &str) -> GraphNode {
        GraphNode {
            id,
            node_type: node_type.to_string(),
            key: key.to_string(),
            label: key.to_string(),
            community: 0,
            benign_hub: false,
            prior_risk: 0.0,
            pagerank: 0.0,
            hits_hub: 0.0,
            hits_auth: 0.0,
            lbp_risk: 0.0,
            degree_in: 0,
            degree_out: 0,
            url: None,
            meta: BTreeMap::new(),
        }
    }

    fn make_edge(src: usize, dst: usize, edge_type: &str, weight: f64) -> GraphEdge {
        GraphEdge {
            src,
            dst,
            edge_type: edge_type.to_string(),
            weight,
            confidence: 1.0,
            effective_weight: weight,
            source: "test".to_string(),
            note: String::new(),
        }
    }

    fn l2_norm(v: &[f64]) -> f64 {
        v.iter().map(|x| x * x).sum::<f64>().sqrt()
    }

    #[test]
    fn empty_graph_metrics() {
        let mut doc = GraphDocument::empty("empty");
        assert!(compute_pagerank(&doc, 0.85, 50, 1e-9).is_empty());
        assert_eq!(compute_hits(&doc, 50, 1e-9), (vec![], vec![]));
        assert_eq!(compute_louvain(&doc, 1.0, 10), (vec![], 0.0));
        assert!(compute_lbp_risk(&doc, 30, 0.5, true).is_empty());
        assert_eq!(connected_components(&doc), 0);
        assert_eq!(shortest_path_bfs(&doc, 0, 0), None);
        assert!(ego_subgraph(&doc, 0, 2).is_empty());
        assert_eq!(fast_flux_summary(&doc), (0, 0, 0.0));

        let summary = recompute_all(&mut doc, 1.0, 0.85, true);
        assert_eq!(summary.communities, 0);
        assert_eq!(summary.components, 0);
        assert_eq!(summary.density, 0.0);
        assert_eq!(summary.avg_degree, 0.0);
        assert_eq!(summary.max_degree, 0);
        assert_eq!(summary.top_hub, None);
        assert_eq!(summary.top_authority, None);
        assert_eq!(summary.top_pagerank, None);
    }

    #[test]
    fn single_node_metrics() {
        let mut doc = GraphDocument::empty("single");
        doc.nodes.push(make_node(0, "Domain", "example.com"));

        let pr = compute_pagerank(&doc, 0.85, 50, 1e-9);
        assert_eq!(pr.len(), 1);
        assert!((pr[0] - 1.0).abs() < 1e-9);

        let (h, a) = compute_hits(&doc, 50, 1e-9);
        assert_eq!(h, vec![0.0]);
        assert_eq!(a, vec![0.0]);

        let (c, q) = compute_louvain(&doc, 1.0, 10);
        assert_eq!(c, vec![0]);
        assert_eq!(q, 0.0);

        assert_eq!(connected_components(&doc), 1);
        assert_eq!(shortest_path_bfs(&doc, 0, 0), Some(vec![0]));
        assert_eq!(ego_subgraph(&doc, 0, 2), BTreeSet::from([0]));

        let summary = recompute_all(&mut doc, 1.0, 0.85, true);
        assert_eq!(summary.communities, 1);
        assert_eq!(summary.components, 1);
        assert_eq!(summary.top_pagerank, Some(0));
    }

    #[test]
    fn pagerank_sums_to_one_with_dangling_and_weights() {
        let mut doc = GraphDocument::empty("pr");
        for i in 0..4 {
            doc.nodes
                .push(make_node(i, "Domain", &format!("d{i}.test")));
        }
        // 0 -> 1 (heavy), 0 -> 2 (light), 1 -> 2, 3 is dangling sink
        doc.edges.push(make_edge(0, 1, "ResolvesTo", 5.0));
        doc.edges.push(make_edge(0, 2, "ResolvesTo", 0.5));
        doc.edges.push(make_edge(1, 2, "DelegatesTo", 2.0));
        doc.edges.push(make_edge(2, 3, "UsesMx", 1.0));

        let pr = compute_pagerank(&doc, 0.85, 200, 1e-12);
        let sum: f64 = pr.iter().sum();
        assert!((sum - 1.0).abs() < 1e-9, "PageRank sum was {sum}");
        assert!(pr[1] > pr[0], "weighted target 1 should outrank source 0");
        assert!(pr[2] > pr[1], "node 2 receives from 0 and 1");
    }

    #[test]
    fn hits_is_l2_normalized() {
        let mut doc = GraphDocument::empty("hits");
        doc.nodes.push(make_node(0, "Domain", "hub.test"));
        doc.nodes.push(make_node(1, "IPv4", "1.2.3.4"));
        doc.nodes.push(make_node(2, "IPv4", "5.6.7.8"));
        doc.nodes.push(make_node(3, "Nameserver", "ns1.test"));
        doc.edges.push(make_edge(0, 1, "ResolvesTo", 1.0));
        doc.edges.push(make_edge(0, 2, "ResolvesTo", 2.0));
        doc.edges.push(make_edge(0, 3, "DelegatesTo", 1.0));

        let (h, a) = compute_hits(&doc, 100, 1e-10);
        assert!((l2_norm(&h) - 1.0).abs() < 1e-9, "hub L2 norm != 1");
        assert!((l2_norm(&a) - 1.0).abs() < 1e-9, "auth L2 norm != 1");
        assert!((h[0] - 1.0).abs() < 1e-6);
        assert!(a[2] > a[1], "heavier edge should give higher authority");
    }

    #[test]
    fn two_clique_louvain_high_modularity() {
        let mut doc = GraphDocument::empty("two-cliques");
        for i in 0..8 {
            doc.nodes
                .push(make_node(i, "Domain", &format!("n{i}.test")));
        }
        // Clique A: 0..4
        for i in 0..4 {
            for j in (i + 1)..4 {
                doc.edges.push(make_edge(i, j, "ResolvesTo", 1.0));
            }
        }
        // Clique B: 4..8
        for i in 4..8 {
            for j in (i + 1)..8 {
                doc.edges.push(make_edge(i, j, "ResolvesTo", 1.0));
            }
        }
        // Single bridge edge
        doc.edges.push(make_edge(3, 4, "DelegatesTo", 1.0));

        let (comm, q) = compute_louvain(&doc, 1.0, 20);
        assert!(q > 0.3, "expected Q > 0.3 for two cliques, got {q}");
        let distinct: BTreeSet<i32> = comm.iter().copied().collect();
        assert_eq!(
            distinct,
            BTreeSet::from([0, 1]),
            "communities should compact to 0..1"
        );
        assert_eq!(comm[0], comm[1]);
        assert_eq!(comm[1], comm[2]);
        assert_eq!(comm[2], comm[3]);
        assert_eq!(comm[4], comm[5]);
        assert_eq!(comm[5], comm[6]);
        assert_eq!(comm[6], comm[7]);
        assert_ne!(comm[0], comm[4]);
    }

    #[test]
    fn lbp_anti_minta_guard_and_benign_hub() {
        // Case 1: Two seeded nodes connected to target via the SAME edge_type.
        let mut doc = GraphDocument::empty("lbp-same-rel");
        let mut s1 = make_node(0, "IPv4", "10.0.0.1");
        s1.prior_risk = 0.95;
        let mut s2 = make_node(1, "IPv4", "10.0.0.2");
        s2.prior_risk = 0.95;
        let target = make_node(2, "Domain", "victim.test");
        let mut hub = make_node(3, "Resolver", "8.8.8.8");
        hub.benign_hub = true;
        let unrelated = make_node(4, "Domain", "clean.test");
        doc.nodes.extend([s1, s2, target, hub, unrelated]);
        doc.edges.push(make_edge(0, 2, "ResolvesTo", 0.85));
        doc.edges.push(make_edge(1, 2, "ResolvesTo", 0.85));
        doc.edges.push(make_edge(0, 3, "ObservedBy", 0.85));
        doc.edges.push(make_edge(3, 4, "ObservedBy", 0.85));

        let guarded = compute_lbp_risk(&doc, 40, 0.5, true);
        let unguarded = compute_lbp_risk(&doc, 40, 0.5, false);

        assert!(
            guarded[2] <= 0.49 + 1e-12,
            "single-relation unseeded node must be capped at 0.49, got {}",
            guarded[2]
        );
        assert!(
            unguarded[2] > 0.70,
            "unguarded node with two strong seeds should exceed 0.70, got {}",
            unguarded[2]
        );
        assert_eq!(guarded[3], 0.0, "unseeded benign hub must stay 0");
        assert_eq!(guarded[4], 0.0, "benign hub must not relay risk");

        // Case 2: Second edge uses a DISTINCT edge_type -> guard permits > 0.49.
        doc.edges[1].edge_type = "DelegatesTo".to_string();
        let multi_rel = compute_lbp_risk(&doc, 40, 0.5, true);
        assert!(
            multi_rel[2] > 0.70,
            "multi-relation unseeded node should exceed 0.70, got {}",
            multi_rel[2]
        );
    }

    #[test]
    fn shortest_path_and_ego_subgraph_and_components() {
        let mut doc = GraphDocument::empty("bfs");
        for i in 0..6 {
            doc.nodes
                .push(make_node(i, "Domain", &format!("n{i}.test")));
        }
        // Component 1: 0 - 1 - 2 - 3 and shortcut 0 - 4 - 3
        doc.edges.push(make_edge(0, 1, "A", 1.0));
        doc.edges.push(make_edge(1, 2, "A", 1.0));
        doc.edges.push(make_edge(2, 3, "A", 1.0));
        doc.edges.push(make_edge(0, 4, "B", 1.0));
        doc.edges.push(make_edge(4, 3, "B", 1.0));
        // Component 2: isolated node 5

        assert_eq!(connected_components(&doc), 2);
        assert_eq!(shortest_path_bfs(&doc, 0, 3), Some(vec![0, 4, 3]));
        assert_eq!(shortest_path_bfs(&doc, 0, 5), None);
        assert_eq!(ego_subgraph(&doc, 0, 0), BTreeSet::from([0]));
        assert_eq!(ego_subgraph(&doc, 0, 1), BTreeSet::from([0, 1, 4]));
        assert_eq!(ego_subgraph(&doc, 0, 2), BTreeSet::from([0, 1, 2, 3, 4]));
    }

    #[test]
    fn fast_flux_summary_dispersion() {
        let mut doc = GraphDocument::empty("flux");
        doc.nodes.push(make_node(0, "Domain", "flux.test"));
        doc.nodes.push(make_node(1, "IPv4", "198.51.100.1"));
        doc.nodes.push(make_node(2, "IPv4", "198.51.100.2"));
        doc.nodes.push(make_node(3, "IPv4", "203.0.113.9"));
        doc.nodes.push(make_node(4, "Subnet24", "198.51.100.0/24"));

        let (ips, subnets, ratio) = fast_flux_summary(&doc);
        assert_eq!(ips, 3);
        assert_eq!(subnets, 2);
        assert!((ratio - 2.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn recompute_all_updates_document_and_summary() {
        let mut doc = GraphDocument::empty("all");
        let mut d = make_node(0, "Domain", "alpha.test");
        d.prior_risk = 0.8;
        doc.nodes.push(d);
        doc.nodes.push(make_node(1, "IPv4", "192.0.2.10"));
        doc.nodes.push(make_node(2, "Nameserver", "ns1.alpha.test"));
        doc.edges.push(make_edge(0, 1, "ResolvesTo", 0.7));
        doc.edges.push(make_edge(0, 2, "DelegatesTo", 0.7));

        let summary = recompute_all(&mut doc, 1.0, 0.85, true);
        assert_eq!(summary.components, 1);
        assert_eq!(summary.max_degree, 2);
        assert_eq!(summary.top_hub, Some(0));
        assert!((summary.avg_degree - 4.0 / 3.0).abs() < 1e-9);
        assert_eq!(doc.modularity, summary.modularity);
        let pr_sum: f64 = doc.nodes.iter().map(|n| n.pagerank).sum();
        assert!((pr_sum - 1.0).abs() < 1e-9);
        assert!(doc.nodes[0].lbp_risk >= 0.8);
    }
}
