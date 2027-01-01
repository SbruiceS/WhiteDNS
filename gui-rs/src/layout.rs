// WhiteDNS Graph Intelligence Workbench — Deterministic Graph Layout Engine
// Provides five pure-Rust, zero-RNG layout algorithms tuned for DNS and research
// knowledge graphs (9 to 250+ nodes):
//   - ForceDirected   (stabilized Fruchterman-Reingold + community cohesion + overlap guard)
//   - HierarchicalDns (left-to-right layered DNS / research taxonomy)
//   - RadialHub       (highest-degree / Domain origin with BFS concentric rings)
//   - CommunityGrid   (Louvain clusters arranged as separated circular islands)
//   - Circular        (community/type-sorted perimeter ring)

use std::collections::{BTreeMap, VecDeque};
use std::f32::consts::{PI, TAU};

use eframe::egui::{Pos2, Rect, Vec2};

use crate::model::{GraphDocument, GraphNode};

const SETTLE_TEMP_THRESHOLD: f32 = 0.01;
const SETTLE_DISP_THRESHOLD: f32 = 0.08;
const MIN_NODE_RADIUS: f32 = 10.0;
const MAX_NODE_RADIUS: f32 = 28.0;
const OVERLAP_PADDING: f32 = 24.0;
const DEFAULT_COOLING_RATE: f32 = 0.985;
const FAST_COOLING_RATE: f32 = 0.90;
const COMMUNITY_COHESION_K: f32 = 0.032;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutMode {
    ForceDirected,
    HierarchicalDns,
    RadialHub,
    CommunityGrid,
    Circular,
}

impl LayoutMode {
    pub const ALL: [LayoutMode; 5] = [
        LayoutMode::ForceDirected,
        LayoutMode::HierarchicalDns,
        LayoutMode::RadialHub,
        LayoutMode::CommunityGrid,
        LayoutMode::Circular,
    ];

    pub fn label(self) -> &'static str {
        match self {
            LayoutMode::ForceDirected => "Force-Directed",
            LayoutMode::HierarchicalDns => "Hierarchical DNS",
            LayoutMode::RadialHub => "Radial Hub",
            LayoutMode::CommunityGrid => "Community Grid",
            LayoutMode::Circular => "Circular",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PhysicsParams {
    pub repulsion: f32,
    pub spring_len: f32,
    pub spring_k: f32,
    pub gravity: f32,
    pub damping: f32,
    pub max_step: f32,
}

impl Default for PhysicsParams {
    fn default() -> Self {
        Self {
            repulsion: 140_000.0,
            spring_len: 130.0,
            spring_k: 0.06,
            gravity: 0.02,
            damping: 0.78,
            max_step: 28.0,
        }
    }
}

pub struct LayoutState {
    pub positions: Vec<Pos2>,
    pub velocities: Vec<Vec2>,
    pub pinned: Vec<bool>,
    pub temperature: f32,
    pub mode: LayoutMode,
    pub params: PhysicsParams,
}

impl LayoutState {
    pub fn new(doc: &GraphDocument, mode: LayoutMode) -> Self {
        let n = doc.nodes.len();
        let mut state = Self {
            positions: vec![Pos2::ZERO; n],
            velocities: vec![Vec2::ZERO; n],
            pinned: vec![false; n],
            temperature: 0.0,
            mode,
            params: PhysicsParams::default(),
        };
        state.apply_mode(doc, mode);
        state
    }

    /// Applies the requested layout mode, clearing velocities and resetting temperature.
    /// Existing pinned nodes keep their current finite positions when the node count matches.
    pub fn apply_mode(&mut self, doc: &GraphDocument, mode: LayoutMode) {
        let n = doc.nodes.len();
        let preserve_existing = self.positions.len() == n && self.pinned.len() == n;
        let old_positions = if preserve_existing {
            Some(self.positions.clone())
        } else {
            None
        };

        if self.pinned.len() != n {
            self.pinned = vec![false; n];
        }

        let mut target = compute_layout_positions(doc, mode);
        if let Some(prev) = old_positions {
            for i in 0..n {
                if self.pinned[i] && is_finite_pos(prev[i]) {
                    target[i] = prev[i];
                }
            }
        }

        sanitize_positions(&mut target);
        self.positions = target;
        self.velocities = vec![Vec2::ZERO; n];
        self.mode = mode;
        self.temperature = match mode {
            LayoutMode::ForceDirected => 1.0,
            _ => 0.0,
        };
    }

    pub fn unpin_all(&mut self) {
        self.pinned.fill(false);
    }

    pub fn reheat(&mut self) {
        self.temperature = 1.0;
        self.velocities.fill(Vec2::ZERO);
    }

    /// Runs one stabilized Fruchterman-Reingold step with cooling, weak community attraction,
    /// overlap avoidance for node radii, and fixed pinned nodes.
    /// Returns the maximum displacement applied to any node in this step.
    pub fn step_force(&mut self, doc: &GraphDocument, dt: f32) -> f32 {
        let n = doc.nodes.len();
        if n == 0 || self.positions.len() != n || self.velocities.len() != n {
            return 0.0;
        }
        if self.pinned.len() != n {
            self.pinned.resize(n, false);
        }
        if self.mode != LayoutMode::ForceDirected || self.is_settled() {
            return 0.0;
        }
        if n == 1 {
            if !self.pinned[0] && !is_finite_pos(self.positions[0]) {
                self.positions[0] = Pos2::ZERO;
            }
            self.velocities[0] = Vec2::ZERO;
            self.temperature = 0.0;
            return 0.0;
        }

        let safe_dt = if dt.is_finite() {
            dt.clamp(0.001, 0.05)
        } else {
            1.0 / 60.0
        };
        let dt_scale = (safe_dt * 60.0).clamp(0.25, 2.5);

        let radii: Vec<f32> = doc.nodes.iter().map(node_visual_radius).collect();
        let mut forces = vec![Vec2::ZERO; n];

        // 1. Pairwise repulsion + overlap avoidance.
        for i in 0..n {
            let pi = self.positions[i];
            let ri = radii[i];
            for j in (i + 1)..n {
                let pj = self.positions[j];
                let delta = pi - pj;
                let mut dist_sq = delta.length_sq();
                let (dir, dist) = if !dist_sq.is_finite() || dist_sq < 0.0001 {
                    let fallback = deterministic_unit_dir(i, j);
                    dist_sq = 1.0;
                    (fallback, 1.0)
                } else {
                    let d = dist_sq.sqrt();
                    (delta / d, d)
                };

                // Inverse-square repulsion stabilizes cleanly for both 9-node and 250-node graphs.
                let rep = self.params.repulsion / dist_sq.max(400.0);
                let mut f = dir * rep;

                // Extra linear push when visual node circles plus padding would overlap.
                let min_sep = ri + radii[j] + OVERLAP_PADDING;
                if dist < min_sep {
                    f += dir * ((min_sep - dist) * 1.45);
                }

                forces[i] += f;
                forces[j] -= f;
            }
        }

        // 2. Edge springs (Hooke's law scaled by effective edge weight and community match).
        for e in &doc.edges {
            if e.src == e.dst || e.src >= n || e.dst >= n {
                continue;
            }
            let delta = self.positions[e.dst] - self.positions[e.src];
            let dist = delta.length();
            if !dist.is_finite() || dist < 0.0001 {
                continue;
            }
            let dir = delta / dist;
            let raw_w = if e.effective_weight.is_finite() {
                e.effective_weight.abs() as f32
            } else {
                1.0
            };
            let w = raw_w.clamp(0.4, 2.5);
            let same_comm = doc.nodes[e.src].community == doc.nodes[e.dst].community;
            let comm_scale = if same_comm { 1.15 } else { 0.85 };
            let pull = (dist - self.params.spring_len) * self.params.spring_k * w * comm_scale;
            let f = dir * pull;
            forces[e.src] += f;
            forces[e.dst] -= f;
        }

        // 3. Central gravity to keep disconnected components inside a compact frame.
        for i in 0..n {
            forces[i] -= self.positions[i].to_vec2() * self.params.gravity;
        }

        // 4. Weak community centroid attraction so Louvain clusters visibly group together.
        let mut comm_sum: BTreeMap<i32, (Vec2, usize)> = BTreeMap::new();
        for (i, node) in doc.nodes.iter().enumerate() {
            let entry = comm_sum.entry(node.community).or_insert((Vec2::ZERO, 0));
            entry.0 += self.positions[i].to_vec2();
            entry.1 += 1;
        }
        for (i, node) in doc.nodes.iter().enumerate() {
            if let Some(&(sum, count)) = comm_sum.get(&node.community) {
                if count >= 2 {
                    let centroid = sum / (count as f32);
                    let to_center = centroid - self.positions[i].to_vec2();
                    if to_center.length() > 42.0 {
                        forces[i] += to_center * COMMUNITY_COHESION_K;
                    }
                }
            }
        }

        // 5. Velocity integration with damping, temperature-limited step cap, and pinned skip.
        let step_cap = (self.params.max_step * self.temperature.max(0.05)).max(0.2);
        let mut max_disp = 0.0_f32;
        for i in 0..n {
            if self.pinned[i] {
                self.velocities[i] = Vec2::ZERO;
                continue;
            }
            let f = forces[i];
            let mut v = if f.x.is_finite() && f.y.is_finite() {
                (self.velocities[i] + f * dt_scale) * self.params.damping
            } else {
                Vec2::ZERO
            };
            if !v.x.is_finite() || !v.y.is_finite() {
                v = Vec2::ZERO;
            }
            let speed = v.length();
            if speed > step_cap {
                v *= step_cap / speed;
            }

            let disp = v.length();
            let mut next = self.positions[i] + v;
            if !is_finite_pos(next) {
                next = self.positions[i];
                v = Vec2::ZERO;
            }
            self.positions[i] = next;
            self.velocities[i] = v;
            if disp > max_disp {
                max_disp = disp;
            }
        }

        // 6. Cooling schedule.
        if max_disp < SETTLE_DISP_THRESHOLD {
            self.temperature *= FAST_COOLING_RATE;
        } else {
            self.temperature *= DEFAULT_COOLING_RATE;
        }
        if self.temperature < SETTLE_TEMP_THRESHOLD {
            self.temperature = 0.0;
            self.velocities.fill(Vec2::ZERO);
        }

        max_disp
    }

    pub fn bounds(&self, visible: &[bool]) -> Option<Rect> {
        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        let mut found = false;

        for (i, &p) in self.positions.iter().enumerate() {
            if !visible.get(i).copied().unwrap_or(false) {
                continue;
            }
            if !is_finite_pos(p) {
                continue;
            }
            min_x = min_x.min(p.x);
            min_y = min_y.min(p.y);
            max_x = max_x.max(p.x);
            max_y = max_y.max(p.y);
            found = true;
        }

        if found {
            Some(Rect::from_min_max(
                Pos2::new(min_x, min_y),
                Pos2::new(max_x, max_y),
            ))
        } else {
            None
        }
    }

    pub fn is_settled(&self) -> bool {
        self.mode != LayoutMode::ForceDirected || self.temperature < SETTLE_TEMP_THRESHOLD
    }
}

fn compute_layout_positions(doc: &GraphDocument, mode: LayoutMode) -> Vec<Pos2> {
    match mode {
        LayoutMode::ForceDirected => layout_force_seed(doc),
        LayoutMode::HierarchicalDns => layout_hierarchical_dns(doc),
        LayoutMode::RadialHub => layout_radial_hub(doc),
        LayoutMode::CommunityGrid => layout_community_grid(doc),
        LayoutMode::Circular => layout_circular(doc),
    }
}

/// Deterministic initial positions for ForceDirected: starts from a balanced community grid
/// so clusters already begin separated and convergence is fast and reproducible.
fn layout_force_seed(doc: &GraphDocument) -> Vec<Pos2> {
    let n = doc.nodes.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![Pos2::ZERO];
    }
    let communities = doc.communities();
    if communities.len() > 1 {
        layout_community_grid(doc)
    } else {
        // Golden-angle spiral avoids symmetry lock on single-community graphs.
        let mut out = vec![Pos2::ZERO; n];
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| {
            doc.nodes[b]
                .total_degree()
                .cmp(&doc.nodes[a].total_degree())
                .then_with(|| doc.nodes[a].node_type.cmp(&doc.nodes[b].node_type))
                .then_with(|| doc.nodes[a].id.cmp(&doc.nodes[b].id))
        });
        let golden = PI * (3.0 - 5.0_f32.sqrt());
        for (rank, &idx) in order.iter().enumerate() {
            let r = 72.0 * ((rank as f32) + 0.5).sqrt();
            let theta = (rank as f32) * golden;
            out[idx] = Pos2::new(r * theta.cos(), r * theta.sin());
        }
        out
    }
}

/// Clean layered columns left-to-right:
///   0: Resolver
///   1: Domain / ResearchDoc
///   2: CnameTarget / Nameserver / MailExchange / Module
///   3: IPv4 / IPv6 / ArxivPaper
///   4: Subnet24 / AutonomousSystem / Target / Rule / Indicator (and fallback)
fn layout_hierarchical_dns(doc: &GraphDocument) -> Vec<Pos2> {
    let n = doc.nodes.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![Pos2::ZERO];
    }

    let mut layers: [Vec<usize>; 5] = Default::default();
    for (i, node) in doc.nodes.iter().enumerate() {
        let layer = dns_layer_index(&node.node_type);
        layers[layer].push(i);
    }

    for col in &mut layers {
        col.sort_by(|&a, &b| {
            doc.nodes[a]
                .community
                .cmp(&doc.nodes[b].community)
                .then_with(|| doc.nodes[a].node_type.cmp(&doc.nodes[b].node_type))
                .then_with(|| doc.nodes[a].id.cmp(&doc.nodes[b].id))
        });
    }

    // Build undirected adjacency for one lightweight deterministic barycenter pass
    // that reduces edge crossings between adjacent columns.
    let adj = build_undirected_adj(doc);
    let mut y_rank: BTreeMap<usize, f32> = BTreeMap::new();

    for col in &mut layers {
        if col.is_empty() {
            continue;
        }
        if !y_rank.is_empty() && col.len() > 1 {
            let fallback: BTreeMap<usize, usize> =
                col.iter().enumerate().map(|(pos, &id)| (id, pos)).collect();
            col.sort_by(|&a, &b| {
                let avg_a = neighbor_avg_y(a, &adj, &y_rank);
                let avg_b = neighbor_avg_y(b, &adj, &y_rank);
                match (avg_a, avg_b) {
                    (Some(ya), Some(yb)) => ya
                        .partial_cmp(&yb)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| fallback[&a].cmp(&fallback[&b])),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => fallback[&a].cmp(&fallback[&b]),
                }
            });
        }
        let len = col.len() as f32;
        for (idx, &node_id) in col.iter().enumerate() {
            let centered = (idx as f32) - (len - 1.0) * 0.5;
            y_rank.insert(node_id, centered);
        }
    }

    const LAYER_GAP_X: f32 = 250.0;
    const SUBCOL_GAP_X: f32 = 155.0;
    const ROW_GAP_Y: f32 = 82.0;
    const MAX_ROWS_PER_SUBCOL: usize = 18;

    let mut positions = vec![Pos2::ZERO; n];
    let mut cursor_x = 0.0_f32;
    let mut max_subcol_x = 0.0_f32;
    let mut placed_any_layer = false;

    for col in &layers {
        if col.is_empty() {
            continue;
        }
        if placed_any_layer {
            cursor_x += LAYER_GAP_X;
        }
        placed_any_layer = true;

        let subcols = (col.len() + MAX_ROWS_PER_SUBCOL - 1) / MAX_ROWS_PER_SUBCOL;
        let rows_per_subcol = (col.len() + subcols - 1) / subcols;

        for sc in 0..subcols {
            let start = sc * rows_per_subcol;
            let end = (start + rows_per_subcol).min(col.len());
            let slice = &col[start..end];
            let x = cursor_x + (sc as f32) * SUBCOL_GAP_X;
            let row_count = slice.len() as f32;
            for (r, &node_id) in slice.iter().enumerate() {
                let y = ((r as f32) - (row_count - 1.0) * 0.5) * ROW_GAP_Y;
                positions[node_id] = Pos2::new(x, y);
            }
            max_subcol_x = x;
        }
        cursor_x = max_subcol_x;
    }

    center_positions(&mut positions);
    positions
}

fn dns_layer_index(node_type: &str) -> usize {
    match node_type {
        "Resolver" => 0,
        "Domain" | "ResearchDoc" => 1,
        "CnameTarget" | "Nameserver" | "MailExchange" | "Module" => 2,
        "IPv4" | "IPv6" | "ArxivPaper" => 3,
        "Subnet24" | "AutonomousSystem" | "Target" | "Rule" | "Indicator" => 4,
        _ => 4,
    }
}

/// Places the highest-degree (preferring `Domain` on ties) node at `(0, 0)`,
/// 1-hop neighbors on ring 1, 2-hop neighbors on ring 2, and remaining nodes on outer ring(s).
fn layout_radial_hub(doc: &GraphDocument) -> Vec<Pos2> {
    let n = doc.nodes.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![Pos2::ZERO];
    }

    let hub = pick_hub_node(doc);
    let adj = build_undirected_adj(doc);

    let mut dist: Vec<Option<usize>> = vec![None; n];
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut queue = VecDeque::new();
    dist[hub] = Some(0);
    queue.push_back(hub);

    while let Some(u) = queue.pop_front() {
        let next_d = dist[u].unwrap_or(0) + 1;
        for &v in &adj[u] {
            if dist[v].is_none() {
                dist[v] = Some(next_d);
                parent[v] = Some(u);
                queue.push_back(v);
            }
        }
    }

    let mut ring1 = Vec::new();
    let mut ring2 = Vec::new();
    let mut outer = Vec::new();
    for i in 0..n {
        if i == hub {
            continue;
        }
        match dist[i] {
            Some(1) => ring1.push(i),
            Some(2) => ring2.push(i),
            _ => outer.push(i),
        }
    }

    let mut positions = vec![Pos2::ZERO; n];
    let mut angles = vec![0.0_f32; n];
    positions[hub] = Pos2::ZERO;

    const RING_GAP: f32 = 135.0;
    const ARC_SPACING: f32 = 72.0;

    let mut last_radius = 0.0_f32;

    if !ring1.is_empty() {
        ring1.sort_by(|&a, &b| {
            doc.nodes[a]
                .community
                .cmp(&doc.nodes[b].community)
                .then_with(|| doc.nodes[a].node_type.cmp(&doc.nodes[b].node_type))
                .then_with(|| doc.nodes[a].id.cmp(&doc.nodes[b].id))
        });
        let r1 = compute_ring_radius(ring1.len(), RING_GAP, ARC_SPACING);
        place_on_ring(&ring1, r1, -PI * 0.5, &mut positions, &mut angles);
        last_radius = r1;
    }

    if !ring2.is_empty() {
        ring2.sort_by(|&a, &b| {
            let pa = parent[a].map(|p| angles[p]).unwrap_or(0.0);
            let pb = parent[b].map(|p| angles[p]).unwrap_or(0.0);
            pa.partial_cmp(&pb)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| doc.nodes[a].community.cmp(&doc.nodes[b].community))
                .then_with(|| doc.nodes[a].node_type.cmp(&doc.nodes[b].node_type))
                .then_with(|| doc.nodes[a].id.cmp(&doc.nodes[b].id))
        });
        let r2 = compute_ring_radius(ring2.len(), last_radius + RING_GAP, ARC_SPACING);
        place_on_ring(&ring2, r2, -PI * 0.5, &mut positions, &mut angles);
        last_radius = r2;
    }

    if !outer.is_empty() {
        outer.sort_by(|&a, &b| {
            let da = dist[a].unwrap_or(usize::MAX);
            let db = dist[b].unwrap_or(usize::MAX);
            let pa = parent[a].map(|p| angles[p]).unwrap_or(0.0);
            let pb = parent[b].map(|p| angles[p]).unwrap_or(0.0);
            da.cmp(&db)
                .then_with(|| pa.partial_cmp(&pb).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| doc.nodes[a].community.cmp(&doc.nodes[b].community))
                .then_with(|| doc.nodes[a].node_type.cmp(&doc.nodes[b].node_type))
                .then_with(|| doc.nodes[a].id.cmp(&doc.nodes[b].id))
        });
        let r3 = compute_ring_radius(outer.len(), last_radius + RING_GAP, ARC_SPACING);
        place_on_ring(&outer, r3, -PI * 0.5, &mut positions, &mut angles);
    }

    positions
}

fn pick_hub_node(doc: &GraphDocument) -> usize {
    let mut best = 0usize;
    for (i, node) in doc.nodes.iter().enumerate().skip(1) {
        let best_node = &doc.nodes[best];
        let deg = node.total_degree();
        let best_deg = best_node.total_degree();
        let is_domain = node.node_type == "Domain";
        let best_is_domain = best_node.node_type == "Domain";
        let better = deg > best_deg
            || (deg == best_deg && is_domain && !best_is_domain)
            || (deg == best_deg && is_domain == best_is_domain && node.id < best_node.id);
        if better {
            best = i;
        }
    }
    best
}

/// Arranges Louvain communities as separated circular clusters laid out in a balanced grid.
fn layout_community_grid(doc: &GraphDocument) -> Vec<Pos2> {
    let n = doc.nodes.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![Pos2::ZERO];
    }

    let mut groups: BTreeMap<i32, Vec<usize>> = BTreeMap::new();
    for (i, node) in doc.nodes.iter().enumerate() {
        groups.entry(node.community).or_default().push(i);
    }

    let mut ordered_groups: Vec<(i32, Vec<usize>)> = groups.into_iter().collect();
    ordered_groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

    for (_, members) in &mut ordered_groups {
        members.sort_by(|&a, &b| {
            doc.nodes[b]
                .total_degree()
                .cmp(&doc.nodes[a].total_degree())
                .then_with(|| doc.nodes[a].node_type.cmp(&doc.nodes[b].node_type))
                .then_with(|| doc.nodes[a].id.cmp(&doc.nodes[b].id))
        });
    }

    // Build local offsets and bounding radius for each cluster.
    let mut clusters: Vec<(Vec<(usize, Pos2)>, f32)> = Vec::with_capacity(ordered_groups.len());
    for (_, members) in &ordered_groups {
        let m = members.len();
        if m == 1 {
            clusters.push((vec![(members[0], Pos2::ZERO)], 52.0));
            continue;
        }

        let mut local = Vec::with_capacity(m);
        let max_r = if m <= 14 {
            let r = compute_ring_radius(m, 64.0, 62.0);
            for (k, &node_id) in members.iter().enumerate() {
                let theta = -PI * 0.5 + TAU * (k as f32) / (m as f32);
                local.push((node_id, Pos2::new(r * theta.cos(), r * theta.sin())));
            }
            r
        } else {
            // Concentric rings inside large clusters keep 200+ node graphs compact and legible.
            local.push((members[0], Pos2::ZERO));
            let mut idx = 1usize;
            let mut ring_no = 1usize;
            let mut radius = 0.0_f32;
            while idx < m {
                let cap = (ring_no * 8).max(8);
                let end = (idx + cap).min(m);
                let slice = &members[idx..end];
                radius = compute_ring_radius(slice.len(), radius + 76.0, 64.0);
                let phase = -PI * 0.5 + if ring_no % 2 == 0 { 0.25 } else { 0.0 };
                for (k, &node_id) in slice.iter().enumerate() {
                    let theta = phase + TAU * (k as f32) / (slice.len() as f32);
                    local.push((
                        node_id,
                        Pos2::new(radius * theta.cos(), radius * theta.sin()),
                    ));
                }
                idx = end;
                ring_no += 1;
            }
            radius
        };

        clusters.push((local, max_r + 56.0));
    }

    let num_clusters = clusters.len();
    let cols = (num_clusters as f32).sqrt().ceil() as usize;
    let rows = (num_clusters + cols - 1) / cols;

    let mut col_widths = vec![0.0_f32; cols];
    let mut row_heights = vec![0.0_f32; rows];
    for (ci, (_, pad_r)) in clusters.iter().enumerate() {
        let r = ci / cols;
        let c = ci % cols;
        let diam = pad_r * 2.0;
        col_widths[c] = col_widths[c].max(diam);
        row_heights[r] = row_heights[r].max(diam);
    }

    const CLUSTER_GAP: f32 = 88.0;
    let total_w: f32 =
        col_widths.iter().sum::<f32>() + CLUSTER_GAP * (cols.saturating_sub(1) as f32);
    let total_h: f32 =
        row_heights.iter().sum::<f32>() + CLUSTER_GAP * (rows.saturating_sub(1) as f32);

    let mut col_centers = vec![0.0_f32; cols];
    let mut x = -total_w * 0.5;
    for c in 0..cols {
        col_centers[c] = x + col_widths[c] * 0.5;
        x += col_widths[c] + CLUSTER_GAP;
    }

    let mut row_centers = vec![0.0_f32; rows];
    let mut y = -total_h * 0.5;
    for r in 0..rows {
        row_centers[r] = y + row_heights[r] * 0.5;
        y += row_heights[r] + CLUSTER_GAP;
    }

    let mut positions = vec![Pos2::ZERO; n];
    for (ci, (local, _)) in clusters.into_iter().enumerate() {
        let center = Vec2::new(col_centers[ci % cols], row_centers[ci / cols]);
        for (node_id, offset) in local {
            positions[node_id] = offset + center;
        }
    }
    positions
}

/// Orders nodes by `(community, node_type, id)` around a circle scaled to node count.
fn layout_circular(doc: &GraphDocument) -> Vec<Pos2> {
    let n = doc.nodes.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![Pos2::ZERO];
    }

    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| {
        doc.nodes[a]
            .community
            .cmp(&doc.nodes[b].community)
            .then_with(|| doc.nodes[a].node_type.cmp(&doc.nodes[b].node_type))
            .then_with(|| doc.nodes[a].id.cmp(&doc.nodes[b].id))
    });

    let radius = compute_ring_radius(n, 140.0, 56.0);
    let mut positions = vec![Pos2::ZERO; n];
    for (k, &node_id) in order.iter().enumerate() {
        let theta = -PI * 0.5 + TAU * (k as f32) / (n as f32);
        positions[node_id] = Pos2::new(radius * theta.cos(), radius * theta.sin());
    }
    positions
}

fn node_visual_radius(node: &GraphNode) -> f32 {
    let pr = if node.pagerank.is_finite() && node.pagerank > 0.0 {
        (node.pagerank as f32).sqrt() * 18.0
    } else {
        0.0
    };
    let deg_bonus = ((node.total_degree() as f32).sqrt() * 1.8).min(8.0);
    let hub_bonus = if node.benign_hub { 2.5 } else { 0.0 };
    (MIN_NODE_RADIUS + pr + deg_bonus + hub_bonus).clamp(MIN_NODE_RADIUS, MAX_NODE_RADIUS)
}

fn build_undirected_adj(doc: &GraphDocument) -> Vec<Vec<usize>> {
    let n = doc.nodes.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in &doc.edges {
        if e.src == e.dst || e.src >= n || e.dst >= n {
            continue;
        }
        adj[e.src].push(e.dst);
        adj[e.dst].push(e.src);
    }
    for list in &mut adj {
        list.sort_unstable();
        list.dedup();
    }
    adj
}

fn neighbor_avg_y(
    node_id: usize,
    adj: &[Vec<usize>],
    y_rank: &BTreeMap<usize, f32>,
) -> Option<f32> {
    let mut sum = 0.0_f32;
    let mut count = 0usize;
    for &nb in &adj[node_id] {
        if let Some(&y) = y_rank.get(&nb) {
            sum += y;
            count += 1;
        }
    }
    if count > 0 {
        Some(sum / (count as f32))
    } else {
        None
    }
}

fn compute_ring_radius(count: usize, min_radius: f32, arc_spacing: f32) -> f32 {
    if count <= 1 {
        return min_radius;
    }
    let circumference_needed = (count as f32) * arc_spacing;
    let by_count = circumference_needed / TAU;
    min_radius.max(by_count)
}

fn place_on_ring(
    nodes: &[usize],
    radius: f32,
    start_angle: f32,
    positions: &mut [Pos2],
    angles: &mut [f32],
) {
    let count = nodes.len();
    if count == 0 {
        return;
    }
    for (k, &node_id) in nodes.iter().enumerate() {
        let theta = start_angle + TAU * (k as f32) / (count as f32);
        positions[node_id] = Pos2::new(radius * theta.cos(), radius * theta.sin());
        angles[node_id] = theta;
    }
}

fn center_positions(positions: &mut [Pos2]) {
    if positions.is_empty() {
        return;
    }
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &p in positions.iter() {
        if is_finite_pos(p) {
            min_x = min_x.min(p.x);
            min_y = min_y.min(p.y);
            max_x = max_x.max(p.x);
            max_y = max_y.max(p.y);
        }
    }
    if min_x.is_finite() && max_x.is_finite() && min_y.is_finite() && max_y.is_finite() {
        let offset = Vec2::new((min_x + max_x) * 0.5, (min_y + max_y) * 0.5);
        for p in positions.iter_mut() {
            *p -= offset;
        }
    }
}

fn deterministic_unit_dir(i: usize, j: usize) -> Vec2 {
    let seed = (i as u64).wrapping_mul(2_654_435_761) ^ (j as u64).wrapping_mul(2_246_822_519);
    let angle = ((seed & 0xFFFF) as f32) / (0x1_0000 as f32) * TAU;
    Vec2::new(angle.cos(), angle.sin())
}

fn is_finite_pos(p: Pos2) -> bool {
    p.x.is_finite() && p.y.is_finite()
}

fn sanitize_positions(positions: &mut [Pos2]) {
    for p in positions.iter_mut() {
        if !p.x.is_finite() {
            p.x = 0.0;
        }
        if !p.y.is_finite() {
            p.y = 0.0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GraphEdge, GraphNode};
    use std::collections::BTreeMap;

    fn make_node(
        id: usize,
        node_type: &str,
        key: &str,
        community: i32,
        pagerank: f64,
    ) -> GraphNode {
        GraphNode {
            id,
            node_type: node_type.to_string(),
            key: key.to_string(),
            label: key.to_string(),
            community,
            benign_hub: node_type == "Nameserver" || node_type == "Resolver",
            prior_risk: 0.05,
            pagerank,
            hits_hub: 0.0,
            hits_auth: 0.0,
            lbp_risk: 0.1,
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

    fn sample_dns_doc() -> GraphDocument {
        let mut doc = GraphDocument::empty("example.test");
        doc.nodes = vec![
            make_node(0, "Resolver", "1.1.1.1", 0, 0.08),
            make_node(1, "Domain", "example.test", 0, 0.22),
            make_node(2, "CnameTarget", "cdn.example.test", 0, 0.12),
            make_node(3, "Nameserver", "ns1.example.test", 1, 0.15),
            make_node(4, "MailExchange", "mx1.example.test", 1, 0.10),
            make_node(5, "IPv4", "93.184.216.34", 0, 0.14),
            make_node(6, "IPv6", "2606:2800:220:1::", 0, 0.09),
            make_node(7, "Subnet24", "93.184.216.0/24", 2, 0.07),
            make_node(8, "AutonomousSystem", "AS15133", 2, 0.11),
            make_node(9, "Domain", "api.example.test", 3, 0.13),
            make_node(10, "IPv4", "198.51.100.10", 3, 0.09),
            make_node(11, "Indicator", "suspicious-ttl", 3, 0.06),
        ];
        doc.edges = vec![
            make_edge(0, 1, "QUERIED", 1.0),
            make_edge(1, 2, "CNAME", 1.2),
            make_edge(1, 3, "NS", 1.0),
            make_edge(1, 4, "MX", 0.9),
            make_edge(2, 5, "A", 1.3),
            make_edge(2, 6, "AAAA", 1.0),
            make_edge(5, 7, "IN_SUBNET", 1.1),
            make_edge(7, 8, "ANNOUNCED_BY", 1.0),
            make_edge(0, 9, "QUERIED", 0.8),
            make_edge(9, 10, "A", 1.1),
            make_edge(9, 11, "FLAGGED_AS", 0.7),
            make_edge(3, 5, "RESOLVES_TO", 0.6),
        ];
        doc.recompute_degrees();
        doc
    }

    fn large_doc(node_count: usize) -> GraphDocument {
        let types = [
            "Resolver",
            "Domain",
            "Nameserver",
            "MailExchange",
            "CnameTarget",
            "IPv4",
            "IPv6",
            "Subnet24",
            "AutonomousSystem",
            "ArxivPaper",
        ];
        let mut doc = GraphDocument::empty("large");
        for i in 0..node_count {
            let comm = (i / 18) as i32;
            let ty = types[i % types.len()];
            doc.nodes.push(make_node(
                i,
                ty,
                &format!("node-{i}"),
                comm,
                1.0 / node_count as f64,
            ));
        }
        for i in 1..node_count {
            let parent = (i / 18) * 18;
            doc.edges.push(make_edge(parent, i, "RELATED", 1.0));
            if i % 7 == 0 && i >= 18 {
                doc.edges.push(make_edge(i - 18, i, "CROSS", 0.6));
            }
        }
        doc.recompute_degrees();
        doc
    }

    #[test]
    fn all_modes_finite_deterministic_and_spread() {
        let doc = sample_dns_doc();
        let vis = vec![true; doc.nodes.len()];

        for mode in LayoutMode::ALL {
            assert!(!mode.label().is_empty());
            let a = LayoutState::new(&doc, mode);
            let b = LayoutState::new(&doc, mode);
            assert_eq!(a.positions.len(), doc.nodes.len());
            assert_eq!(
                a.positions, b.positions,
                "mode {mode:?} must be deterministic"
            );

            for &p in &a.positions {
                assert!(
                    p.x.is_finite() && p.y.is_finite(),
                    "non-finite pos in {mode:?}: {p:?}"
                );
            }

            let rect = a
                .bounds(&vis)
                .expect("bounds should exist for non-empty visible graph");
            assert!(
                rect.width() > 50.0,
                "degenerate width in {mode:?}: {}",
                rect.width()
            );
            assert!(
                rect.height() > 50.0,
                "degenerate height in {mode:?}: {}",
                rect.height()
            );
        }
    }

    #[test]
    fn force_directed_settles_without_overlap() {
        let doc = sample_dns_doc();
        let mut st_a = LayoutState::new(&doc, LayoutMode::ForceDirected);
        let mut st_b = LayoutState::new(&doc, LayoutMode::ForceDirected);
        assert!(!st_a.is_settled());

        let mut last_disp = f32::INFINITY;
        for _ in 0..600 {
            if st_a.is_settled() {
                break;
            }
            last_disp = st_a.step_force(&doc, 1.0 / 60.0);
            st_b.step_force(&doc, 1.0 / 60.0);
        }

        assert!(
            st_a.is_settled(),
            "force layout should settle within 600 steps (temp={})",
            st_a.temperature
        );
        assert!(last_disp <= st_a.params.max_step);
        assert_eq!(
            st_a.positions, st_b.positions,
            "force stepping must be deterministic"
        );

        for i in 0..doc.nodes.len() {
            assert!(is_finite_pos(st_a.positions[i]));
            for j in (i + 1)..doc.nodes.len() {
                let d = (st_a.positions[i] - st_a.positions[j]).length();
                let min_expected =
                    node_visual_radius(&doc.nodes[i]) + node_visual_radius(&doc.nodes[j]);
                assert!(
                    d >= min_expected * 0.9,
                    "nodes {i} and {j} overlap too closely: d={d}, min={min_expected}"
                );
            }
        }
    }

    #[test]
    fn pinned_nodes_stay_immobile_until_unpinned() {
        let doc = sample_dns_doc();
        let mut state = LayoutState::new(&doc, LayoutMode::ForceDirected);
        let anchor = Pos2::new(321.5, -144.25);
        state.positions[1] = anchor;
        state.pinned[1] = true;

        for _ in 0..25 {
            state.step_force(&doc, 1.0 / 60.0);
            assert_eq!(
                state.positions[1], anchor,
                "pinned node moved during step_force"
            );
            assert_eq!(state.velocities[1], Vec2::ZERO);
        }

        state.apply_mode(&doc, LayoutMode::Circular);
        assert_eq!(
            state.positions[1], anchor,
            "pinned node moved during apply_mode"
        );
        assert!(
            state.is_settled(),
            "static layout mode should report settled"
        );

        state.unpin_all();
        assert!(state.pinned.iter().all(|&p| !p));

        state.apply_mode(&doc, LayoutMode::ForceDirected);
        state.reheat();
        assert!(!state.is_settled());
        assert_eq!(state.temperature, 1.0);
    }

    #[test]
    fn bounds_respects_visibility_mask() {
        let doc = sample_dns_doc();
        let state = LayoutState::new(&doc, LayoutMode::Circular);

        let none_vis = vec![false; doc.nodes.len()];
        assert!(state.bounds(&none_vis).is_none());
        assert!(state.bounds(&[]).is_none());

        let mut single_vis = vec![false; doc.nodes.len()];
        single_vis[4] = true;
        let single_rect = state
            .bounds(&single_vis)
            .expect("single visible node bounds");
        assert_eq!(single_rect.min, state.positions[4]);
        assert_eq!(single_rect.max, state.positions[4]);

        let empty_state = LayoutState::new(&GraphDocument::empty("empty"), LayoutMode::Circular);
        assert!(empty_state.bounds(&[]).is_none());
    }

    #[test]
    fn empty_and_single_node_graphs_are_safe() {
        let empty = GraphDocument::empty("empty");
        let mut single = GraphDocument::empty("single");
        single
            .nodes
            .push(make_node(0, "Domain", "solo.test", 0, 1.0));

        for mode in LayoutMode::ALL {
            let mut se = LayoutState::new(&empty, mode);
            assert!(se.positions.is_empty());
            assert_eq!(se.step_force(&empty, 1.0 / 60.0), 0.0);

            let mut ss = LayoutState::new(&single, mode);
            assert_eq!(ss.positions.len(), 1);
            assert_eq!(ss.positions[0], Pos2::ZERO);
            assert_eq!(ss.step_force(&single, 1.0 / 60.0), 0.0);
            assert!(is_finite_pos(ss.positions[0]));
        }
    }

    #[test]
    fn hierarchical_dns_orders_layers_left_to_right() {
        let doc = sample_dns_doc();
        let state = LayoutState::new(&doc, LayoutMode::HierarchicalDns);
        // 0: Resolver, 1: Domain, 3: Nameserver, 5: IPv4, 7: Subnet24
        assert!(state.positions[0].x < state.positions[1].x);
        assert!(state.positions[1].x < state.positions[3].x);
        assert!(state.positions[3].x < state.positions[5].x);
        assert!(state.positions[5].x < state.positions[7].x);
    }

    #[test]
    fn radial_hub_places_hub_at_origin_and_rings_expand() {
        let doc = sample_dns_doc();
        let state = LayoutState::new(&doc, LayoutMode::RadialHub);
        let hub = pick_hub_node(&doc);
        assert_eq!(state.positions[hub], Pos2::ZERO);

        let r_hub_neighbor = state.positions[2].to_vec2().length();
        assert!(r_hub_neighbor > 10.0);
        // Verify node 7 (Subnet24, 3 hops from hub 1) sits strictly outside 1-hop ring.
        let r_outer = state.positions[7].to_vec2().length();
        assert!(r_outer > r_hub_neighbor);
    }

    #[test]
    fn large_graph_250_nodes_stays_finite_and_balanced() {
        let doc = large_doc(250);
        let vis = vec![true; doc.nodes.len()];
        for mode in LayoutMode::ALL {
            let mut st = LayoutState::new(&doc, mode);
            if mode == LayoutMode::ForceDirected {
                for _ in 0..10 {
                    st.step_force(&doc, 1.0 / 60.0);
                }
            }
            for &p in &st.positions {
                assert!(
                    is_finite_pos(p),
                    "non-finite coord in {mode:?} on 250-node graph"
                );
            }
            let rect = st.bounds(&vis).expect("bounds for 250 nodes");
            assert!(rect.width() > 300.0 && rect.height() > 300.0);
        }
    }
}
