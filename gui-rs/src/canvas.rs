// Interactive 60fps Graph Canvas using egui::Painter.
// Supports pan, cursor-anchored zoom, drag-to-pin, ego-network hover highlight,
// shortest-path Shift+Click overlay, curved quadratic Bezier multi-edges with
// multiplicity badges, subtle dot grid, and crisp non-overlapping label pills.

use crate::layout::LayoutState;
use crate::model::{GraphDocument, GraphNode};
use crate::theme::{ColorBy, Palette};
use eframe::egui::{self, Color32, FontId, Pos2, Rect, Rounding, Sense, Stroke, Vec2};
use std::collections::{BTreeMap, BTreeSet};

pub struct CanvasState {
    pub pan: Vec2,
    pub zoom: f32,
    pub dragging_node: Option<usize>,
    pub panning: bool,
    pub hovered: Option<usize>,
    pub show_labels: bool,
    pub show_edge_labels: bool,
    pub curved_edges: bool,
    pub show_grid: bool,
}

impl Default for CanvasState {
    fn default() -> Self {
        Self {
            pan: Vec2::ZERO,
            zoom: 1.0,
            dragging_node: None,
            panning: false,
            hovered: None,
            show_labels: true,
            show_edge_labels: false,
            curved_edges: true,
            show_grid: true,
        }
    }
}

impl CanvasState {
    pub fn world_to_screen(&self, p: Pos2, rect: Rect) -> Pos2 {
        let center = rect.center() + self.pan;
        center + p.to_vec2() * self.zoom
    }

    pub fn screen_to_world(&self, p: Pos2, rect: Rect) -> Pos2 {
        let center = rect.center() + self.pan;
        ((p - center) / self.zoom.max(0.05)).to_pos2()
    }

    pub fn fit_to_rect(&mut self, layout: &LayoutState, visible: &[bool], rect: Rect) {
        let Some(bounds) = layout.bounds(visible) else {
            self.pan = Vec2::ZERO;
            self.zoom = 1.0;
            return;
        };
        let bw = (bounds.width() + 140.0).max(80.0);
        let bh = (bounds.height() + 140.0).max(80.0);
        let zx = rect.width().max(100.0) / bw;
        let zy = rect.height().max(100.0) / bh;
        self.zoom = zx.min(zy).clamp(0.18, 2.2);
        self.pan = -bounds.center().to_vec2() * self.zoom;
    }

    pub fn center_on(&mut self, world_pos: Pos2, target_zoom: f32) {
        self.zoom = target_zoom.clamp(0.25, 2.8);
        self.pan = -world_pos.to_vec2() * self.zoom;
    }
}

pub struct CanvasActions {
    pub selected: Option<usize>,
    pub shift_clicked: Option<usize>,
    pub double_clicked: Option<usize>,
}

fn node_radius(node: &GraphNode, max_pr: f64) -> f32 {
    let base = match node.node_type.as_str() {
        "Domain" => 20.0,
        "ResearchDoc" | "Module" => 15.0,
        "Subnet24" | "AutonomousSystem" => 13.5,
        _ => 12.0,
    };
    let boost = if max_pr > 0.0 {
        ((node.pagerank / max_pr).clamp(0.0, 1.0) as f32) * 8.0
    } else {
        0.0
    };
    base + boost
}

fn node_fill(node: &GraphNode, palette: &Palette, color_by: ColorBy, max_pr: f64) -> Color32 {
    match color_by {
        ColorBy::Community => palette.community_color(node.community),
        ColorBy::NodeType => palette.node_type_color(&node.node_type),
        ColorBy::PageRank => {
            let t = if max_pr > 0.0 {
                node.pagerank / max_pr
            } else {
                0.0
            };
            palette.heat_color(t, false)
        }
        ColorBy::LbpRisk => palette.heat_color(node.lbp_risk, true),
    }
}

fn draw_grid(painter: &egui::Painter, rect: Rect, canvas: &CanvasState, palette: &Palette) {
    let spacing = (48.0 * canvas.zoom).clamp(24.0, 96.0);
    let origin = rect.center() + canvas.pan;
    let start_x = rect.left() + ((origin.x - rect.left()).rem_euclid(spacing));
    let start_y = rect.top() + ((origin.y - rect.top()).rem_euclid(spacing));
    let mut x = start_x;
    while x < rect.right() {
        let mut y = start_y;
        while y < rect.bottom() {
            painter.circle_filled(Pos2::new(x, y), 1.0, palette.canvas_grid);
            y += spacing;
        }
        x += spacing;
    }
}

fn quad_bezier(p0: Pos2, cp: Pos2, p1: Pos2, t: f32) -> Pos2 {
    let u = 1.0 - t;
    Pos2::new(
        u * u * p0.x + 2.0 * u * t * cp.x + t * t * p1.x,
        u * u * p0.y + 2.0 * u * t * cp.y + t * t * p1.y,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn show_graph_canvas(
    ui: &mut egui::Ui,
    doc: &GraphDocument,
    layout: &mut LayoutState,
    canvas: &mut CanvasState,
    visible_nodes: &[bool],
    visible_edges: &[bool],
    selected: Option<usize>,
    active_path: &[usize],
    palette: &Palette,
    color_by: ColorBy,
    physics_active: bool,
) -> CanvasActions {
    let mut actions = CanvasActions {
        selected,
        shift_clicked: None,
        double_clicked: None,
    };

    let avail = ui.available_size();
    let (rect, response) = ui.allocate_exact_size(avail, Sense::click_and_drag());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::ZERO, palette.canvas_bg);
    if canvas.show_grid {
        draw_grid(&painter, rect, canvas, palette);
    }

    let max_pr = doc.max_pagerank();

    // Pointer-anchored scroll zoom
    let scroll = ui.input(|i| i.smooth_scroll_delta.y);
    if response.hovered() && scroll.abs() > 0.1 {
        let factor = (scroll * 0.0022).exp().clamp(0.75, 1.35);
        if let Some(pointer) = ui.input(|i| i.pointer.hover_pos()) {
            let before = canvas.screen_to_world(pointer, rect);
            canvas.zoom = (canvas.zoom * factor).clamp(0.16, 3.2);
            let after = canvas.world_to_screen(before, rect);
            canvas.pan += pointer - after;
        }
    }

    // Hit-test node under pointer
    let hover_pos = response.hover_pos();
    let mut hit_node: Option<usize> = None;
    if let Some(hp) = hover_pos {
        for i in (0..doc.nodes.len()).rev() {
            if !visible_nodes.get(i).copied().unwrap_or(false) {
                continue;
            }
            let Some(&wp) = layout.positions.get(i) else {
                continue;
            };
            let sp = canvas.world_to_screen(wp, rect);
            let r = (node_radius(&doc.nodes[i], max_pr) * canvas.zoom).max(8.0);
            if hp.distance(sp) <= r + 4.0 {
                hit_node = Some(i);
                break;
            }
        }
    }
    canvas.hovered = hit_node;

    // Drag start / update / stop
    if response.drag_started() {
        if let Some(nid) = hit_node {
            canvas.dragging_node = Some(nid);
            if let Some(p) = layout.pinned.get_mut(nid) {
                *p = true;
            }
        } else {
            canvas.panning = true;
        }
    }
    if response.dragged() {
        let delta = response.drag_delta();
        if let Some(nid) = canvas.dragging_node {
            if let Some(pos) = layout.positions.get_mut(nid) {
                *pos += delta / canvas.zoom.max(0.05);
            }
            if let Some(vel) = layout.velocities.get_mut(nid) {
                *vel = Vec2::ZERO;
            }
            layout.reheat();
        } else if canvas.panning {
            canvas.pan += delta;
        }
    }
    if response.drag_stopped() {
        canvas.dragging_node = None;
        canvas.panning = false;
    }

    // Click / Shift+Click / Double-click
    let shift_held = ui.input(|i| i.modifiers.shift);
    if response.clicked() {
        if let Some(nid) = hit_node {
            if shift_held && selected.is_some() && selected != Some(nid) {
                actions.shift_clicked = Some(nid);
            } else {
                actions.selected = Some(nid);
            }
        } else {
            actions.selected = None;
        }
    }
    if response.double_clicked() {
        if let Some(nid) = hit_node {
            actions.double_clicked = Some(nid);
        }
    }

    // Focus set for ego-network highlighting
    let focus_id = canvas.hovered.or(actions.selected);
    let mut focus_neighbors: BTreeSet<usize> = BTreeSet::new();
    if let Some(fid) = focus_id {
        focus_neighbors.insert(fid);
        for (ei, e) in doc.edges.iter().enumerate() {
            if !visible_edges.get(ei).copied().unwrap_or(false) {
                continue;
            }
            if e.src == fid && visible_nodes.get(e.dst).copied().unwrap_or(false) {
                focus_neighbors.insert(e.dst);
            } else if e.dst == fid && visible_nodes.get(e.src).copied().unwrap_or(false) {
                focus_neighbors.insert(e.src);
            }
        }
    }

    // Shortest-path undirected edge pairs
    let mut path_nodes: BTreeSet<usize> = BTreeSet::new();
    let mut path_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (idx, &nid) in active_path.iter().enumerate() {
        path_nodes.insert(nid);
        if idx + 1 < active_path.len() {
            let a = nid;
            let b = active_path[idx + 1];
            path_pairs.insert((a.min(b), a.max(b)));
        }
    }

    // Aggregate parallel edges between (src, dst, type) for clean rendering
    let mut agg: BTreeMap<(usize, usize, &str), usize> = BTreeMap::new();
    for (ei, e) in doc.edges.iter().enumerate() {
        if !visible_edges.get(ei).copied().unwrap_or(false) {
            continue;
        }
        if !visible_nodes.get(e.src).copied().unwrap_or(false)
            || !visible_nodes.get(e.dst).copied().unwrap_or(false)
        {
            continue;
        }
        *agg.entry((e.src, e.dst, e.edge_type.as_str())).or_default() += 1;
    }

    // Track fan index per unordered node pair so multi-relations separate cleanly
    let mut pair_totals: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for &(src, dst, _) in agg.keys() {
        if src != dst {
            *pair_totals.entry((src.min(dst), src.max(dst))).or_default() += 1;
        }
    }
    let mut pair_seen: BTreeMap<(usize, usize), usize> = BTreeMap::new();

    // Draw edges
    for (&(src, dst, etype), &count) in &agg {
        if src == dst {
            continue;
        }
        let (Some(&ws), Some(&wd)) = (layout.positions.get(src), layout.positions.get(dst)) else {
            continue;
        };
        let p0 = canvas.world_to_screen(ws, rect);
        let p1 = canvas.world_to_screen(wd, rect);
        let dir = p1 - p0;
        let len = dir.length();
        if len < 1.0 {
            continue;
        }
        let unit = dir / len;
        let perp = Vec2::new(-unit.y, unit.x);

        let r0 = node_radius(&doc.nodes[src], max_pr) * canvas.zoom;
        let r1 = node_radius(&doc.nodes[dst], max_pr) * canvas.zoom;
        let sp = p0 + unit * r0;
        let ep = p1 - unit * (r1 + 3.0);

        let on_path = path_pairs.contains(&(src.min(dst), src.max(dst)));
        let is_focused = focus_id.is_some_and(|f| src == f || dst == f);
        let dimmed = focus_id.is_some() && !is_focused && !on_path;

        let color = if on_path {
            palette.path_highlight
        } else if is_focused {
            palette.accent
        } else if dimmed {
            palette.edge_dim
        } else {
            palette.edge_default
        };
        let stroke_w = if on_path {
            3.0
        } else if is_focused {
            (1.6 + (count as f32 - 1.0) * 0.25).min(3.2)
        } else {
            (1.0 + (count as f32 - 1.0) * 0.15).min(2.2)
        };

        // Curve offset fans parallel and bidirectional edges symmetrically
        let key_pair = (src.min(dst), src.max(dst));
        let total_here = pair_totals.get(&key_pair).copied().unwrap_or(1);
        let idx_here = *pair_seen.entry(key_pair).or_default();
        *pair_seen.entry(key_pair).or_default() += 1;
        let curve_bias = if canvas.curved_edges {
            let slot = idx_here as f32 - (total_here as f32 - 1.0) * 0.5;
            let base = if total_here == 1 { 8.0 } else { slot * 20.0 };
            let sign = if src < dst { 1.0 } else { -1.0 };
            perp * (base * sign * canvas.zoom.clamp(0.55, 1.4))
        } else {
            Vec2::ZERO
        };
        let cp = (sp + ep.to_vec2()) * 0.5 + curve_bias;

        if canvas.curved_edges {
            let steps = 14;
            let mut pts = Vec::with_capacity(steps + 1);
            for s in 0..=steps {
                pts.push(quad_bezier(sp, cp, ep, s as f32 / steps as f32));
            }
            painter.add(egui::Shape::line(pts, Stroke::new(stroke_w, color)));
        } else {
            painter.line_segment([sp, ep], Stroke::new(stroke_w, color));
        }

        // Arrowhead at ep
        let arr_dir = if canvas.curved_edges {
            let d = ep - cp;
            if d.length() > 0.1 {
                d / d.length()
            } else {
                unit
            }
        } else {
            unit
        };
        let arr_perp = Vec2::new(-arr_dir.y, arr_dir.x);
        let ah = (6.5 * canvas.zoom.clamp(0.65, 1.25)).max(4.0);
        let tip = ep;
        let left = tip - arr_dir * ah + arr_perp * (ah * 0.52);
        let right = tip - arr_dir * ah - arr_perp * (ah * 0.52);
        painter.add(egui::Shape::convex_polygon(
            vec![tip, left, right],
            color,
            Stroke::NONE,
        ));

        // Optional edge label or multiplicity badge on focus
        if (canvas.show_edge_labels && !dimmed && canvas.zoom >= 0.6) || (is_focused && count > 1) {
            let mid = if canvas.curved_edges {
                quad_bezier(sp, cp, ep, 0.5)
            } else {
                (sp + ep.to_vec2()) * 0.5
            };
            let txt = if count > 1 {
                format!("{etype} x{count}")
            } else {
                etype.to_string()
            };
            let galley = painter.layout_no_wrap(
                txt,
                FontId::monospace(10.0),
                if on_path {
                    palette.path_highlight
                } else {
                    palette.muted
                },
            );
            let pill = egui::Rect::from_center_size(mid, galley.size() + Vec2::new(8.0, 3.0));
            painter.rect_filled(pill, Rounding::same(3.0), palette.label_pill);
            painter.galley(pill.min + Vec2::new(4.0, 1.5), galley, palette.muted);
        }
    }

    // Draw nodes
    for (i, n) in doc.nodes.iter().enumerate() {
        if !visible_nodes.get(i).copied().unwrap_or(false) {
            continue;
        }
        let Some(&wp) = layout.positions.get(i) else {
            continue;
        };
        let sp = canvas.world_to_screen(wp, rect);
        if !rect.expand(80.0).contains(sp) {
            continue;
        }

        let r = node_radius(n, max_pr) * canvas.zoom;
        let fill = node_fill(n, palette, color_by, max_pr);
        let is_sel = actions.selected == Some(i);
        let is_hov = canvas.hovered == Some(i);
        let on_path = path_nodes.contains(&i);
        let dimmed = focus_id.is_some() && !focus_neighbors.contains(&i) && !on_path;

        let alpha = if dimmed { 0.22 } else { 1.0 };
        let draw_fill = Color32::from_rgba_unmultiplied(
            fill.r(),
            fill.g(),
            fill.b(),
            (fill.a() as f32 * alpha) as u8,
        );

        if n.lbp_risk >= 0.70 && !n.benign_hub && !dimmed {
            painter.circle_stroke(
                sp,
                r + 3.0,
                Stroke::new(
                    1.5_f32,
                    Color32::from_rgba_unmultiplied(
                        palette.risk.r(),
                        palette.risk.g(),
                        palette.risk.b(),
                        195,
                    ),
                ),
            );
        }

        if is_sel || on_path || is_hov {
            let ring_col = if on_path {
                palette.path_highlight
            } else if is_sel {
                palette.text
            } else {
                palette.accent
            };
            painter.circle_stroke(sp, r + 5.5, Stroke::new(2.2_f32, ring_col));
        }

        let border_col = Color32::from_rgba_unmultiplied(
            palette.panel_bg.r(),
            palette.panel_bg.g(),
            palette.panel_bg.b(),
            (235.0 * alpha) as u8,
        );
        let border_stroke = Stroke::new(if n.benign_hub { 2.0_f32 } else { 1.3_f32 }, border_col);

        // Soft drop shadow for clean figure-ground separation
        let shadow = Color32::from_rgba_unmultiplied(
            0,
            0,
            0,
            if palette.dark {
                (58.0 * alpha) as u8
            } else {
                (26.0 * alpha) as u8
            },
        );
        let sh_pos = sp + Vec2::new(0.0, 2.0);

        match n.node_type.as_str() {
            "SrLinux" | "Router" | "Soar" => {
                let s = egui::Rect::from_center_size(sp, Vec2::splat(r * 1.9));
                let sh = egui::Rect::from_center_size(sh_pos, Vec2::splat(r * 1.9));
                painter.rect_filled(sh, Rounding::same((r * 0.35).max(3.0)), shadow);
                painter.rect_filled(s, Rounding::same((r * 0.35).max(3.0)), draw_fill);
                painter.rect_stroke(s, Rounding::same((r * 0.35).max(3.0)), border_stroke);
            }
            "AnycastVip" | "Asn" | "MgmtSubnet" | "PolicyRule" => {
                let d = r * 1.25;
                let pts = vec![
                    sp + Vec2::new(0.0, -d),
                    sp + Vec2::new(d, 0.0),
                    sp + Vec2::new(0.0, d),
                    sp + Vec2::new(-d, 0.0),
                ];
                let sh_pts = vec![
                    sh_pos + Vec2::new(0.0, -d),
                    sh_pos + Vec2::new(d, 0.0),
                    sh_pos + Vec2::new(0.0, d),
                    sh_pos + Vec2::new(-d, 0.0),
                ];
                painter.add(egui::Shape::convex_polygon(sh_pts, shadow, Stroke::NONE));
                painter.add(egui::Shape::convex_polygon(pts, draw_fill, border_stroke));
            }
            "RogueNode" => {
                let d = r * 1.32;
                let pts = vec![
                    sp + Vec2::new(0.0, -d),
                    sp + Vec2::new(d * 0.96, d * 0.78),
                    sp + Vec2::new(-d * 0.96, d * 0.78),
                ];
                let sh_pts = vec![
                    sh_pos + Vec2::new(0.0, -d),
                    sh_pos + Vec2::new(d * 0.96, d * 0.78),
                    sh_pos + Vec2::new(-d * 0.96, d * 0.78),
                ];
                painter.add(egui::Shape::convex_polygon(sh_pts, shadow, Stroke::NONE));
                painter.add(egui::Shape::convex_polygon(pts, draw_fill, border_stroke));
            }
            _ => {
                painter.circle_filled(sh_pos, r, shadow);
                painter.circle_filled(sp, r, draw_fill);
                painter.circle_stroke(sp, r, border_stroke);
            }
        }

        // Pin marker dot
        if layout.pinned.get(i).copied().unwrap_or(false) && !dimmed {
            painter.circle_filled(
                sp + Vec2::new(r * 0.68, -r * 0.68),
                3.0,
                palette.path_highlight,
            );
        }

        // Labels (always on hover/select/path, or when zoom permits)
        let draw_label = is_sel
            || is_hov
            || on_path
            || (canvas.show_labels && !dimmed && (doc.nodes.len() <= 45 || canvas.zoom >= 0.72));
        if draw_label {
            let raw = if n.label.chars().count() > 28 && !is_sel && !is_hov {
                let prefix: String = n.label.chars().take(26).collect();
                format!("{prefix}...")
            } else {
                n.label.clone()
            };
            let font = FontId::proportional(if is_sel || is_hov { 12.0 } else { 11.0 });
            let lp = sp + Vec2::new(0.0, -(r + 10.0));
            let galley = painter.layout_no_wrap(raw, font, palette.text);
            let pill = Rect::from_center_size(lp, galley.size() + Vec2::new(8.0, 3.0));
            painter.rect_filled(pill, Rounding::same(3.0), palette.label_pill);
            painter.galley(pill.min + Vec2::new(4.0, 1.5), galley, palette.text);
        }
    }

    // Subtle bottom-left HUD readout (no flashy cards)
    let hud_text = format!(
        "{} nodes | {} edges | Q={:.3} | zoom {:.0}% | {}{}",
        doc.nodes.len(),
        doc.edges.len(),
        doc.modularity,
        canvas.zoom * 100.0,
        if physics_active && !layout.is_settled() {
            "physics: active"
        } else {
            "physics: idle"
        },
        if !active_path.is_empty() {
            format!(" | path: {} hops", active_path.len().saturating_sub(1))
        } else {
            String::new()
        }
    );
    let hud_pos = Pos2::new(rect.left() + 12.0, rect.bottom() - 22.0);
    let hud_galley = painter.layout_no_wrap(hud_text, FontId::monospace(11.0), palette.muted);
    let hud_rect = Rect::from_min_size(
        hud_pos - Vec2::new(6.0, 3.0),
        hud_galley.size() + Vec2::new(12.0, 6.0),
    );
    painter.rect_filled(hud_rect, Rounding::same(4.0), palette.label_pill);
    painter.rect_stroke(
        hud_rect,
        Rounding::same(4.0),
        Stroke::new(1.0_f32, palette.border),
    );
    painter.galley(hud_pos, hud_galley, palette.muted);

    // Subtle hint bottom-right (only when there is ample horizontal room so it never overlaps HUD)
    let hint = "drag: pan/move  scroll: zoom  shift+click: path  dbl-click: unpin  F: fit";
    let hint_galley =
        painter.layout_no_wrap(hint.to_string(), FontId::monospace(10.5), palette.muted);
    if rect.width() > hud_rect.width() + hint_galley.size().x + 48.0 {
        let hint_pos = Pos2::new(
            rect.right() - hint_galley.size().x - 12.0,
            rect.bottom() - 21.0,
        );
        painter.galley(hint_pos, hint_galley, palette.muted);
    }

    actions
}
