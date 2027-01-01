// WhiteDNS Graph Intelligence Workbench — Export Utilities
// Standalone vector SVG, RFC 4180 CSV (nodes/edges), and full pretty JSON.

use crate::model::GraphDocument;
use eframe::egui::Pos2;
use std::collections::BTreeMap;
use std::fmt::Write as _;

const DARK_COMMUNITY_PALETTE: &[&str] = &[
    "#38bdf8", // sky
    "#a78bfa", // violet
    "#34d399", // emerald
    "#fbbf24", // amber
    "#f87171", // rose-red
    "#fb7185", // pink
    "#2dd4bf", // teal
    "#f97316", // orange
    "#818cf8", // indigo
    "#a3e635", // lime
];

const LIGHT_COMMUNITY_PALETTE: &[&str] = &[
    "#0284c7", // sky
    "#7c3aed", // violet
    "#059669", // emerald
    "#d97706", // amber
    "#dc2626", // red
    "#e11d48", // rose
    "#0d9488", // teal
    "#ea580c", // orange
    "#4f46e5", // indigo
    "#65a30d", // lime
];

fn community_hex(community: i32, dark_bg: bool) -> &'static str {
    let palette = if dark_bg {
        DARK_COMMUNITY_PALETTE
    } else {
        LIGHT_COMMUNITY_PALETTE
    };
    let idx = community.rem_euclid(palette.len() as i32) as usize;
    palette[idx]
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    let mut chars = input.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}

fn csv_escape(field: &str) -> String {
    // Neutralize spreadsheet formula injection (CWE-1236).
    let needs_formula_guard = field
        .chars()
        .next()
        .is_some_and(|ch| matches!(ch, '=' | '+' | '-' | '@' | '\t' | '\r'));
    let guarded: std::borrow::Cow<'_, str> = if needs_formula_guard {
        std::borrow::Cow::Owned(format!("'{field}"))
    } else {
        std::borrow::Cow::Borrowed(field)
    };

    if guarded.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(guarded.len() + 2);
        out.push('"');
        for ch in guarded.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        guarded.into_owned()
    }
}

fn node_radius(pagerank: f64, total_degree: usize, max_pr: f64, benign_hub: bool) -> f32 {
    let pr_norm = if max_pr > 0.0 {
        (pagerank / max_pr).clamp(0.0, 1.0)
    } else {
        ((total_degree as f64) / 16.0).clamp(0.0, 1.0)
    };
    let base = 7.5 + 9.5 * (pr_norm.sqrt() as f32);
    if benign_hub {
        base + 1.5
    } else {
        base
    }
}

/// Export the visible subgraph as a clean standalone vector SVG.
pub fn export_svg(
    doc: &GraphDocument,
    positions: &[Pos2],
    visible: &[bool],
    dark_bg: bool,
) -> String {
    let (bg, border, edge_color, arrow_color, ring_color, label_color, footer_color) = if dark_bg {
        (
            "#0f172a", "#1e293b", "#94a3b8", "#94a3b8", "#0b1120", "#e2e8f0", "#94a3b8",
        )
    } else {
        (
            "#f8fafc", "#e2e8f0", "#475569", "#64748b", "#ffffff", "#0f172a", "#475569",
        )
    };

    let is_vis = |idx: usize| -> bool {
        visible.get(idx).copied().unwrap_or(false)
            && positions
                .get(idx)
                .map(|p| p.x.is_finite() && p.y.is_finite())
                .unwrap_or(false)
    };

    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    let mut visible_nodes = 0usize;

    for (idx, _node) in doc.nodes.iter().enumerate() {
        if !is_vis(idx) {
            continue;
        }
        let p = positions[idx];
        min_x = min_x.min(p.x);
        min_y = min_y.min(p.y);
        max_x = max_x.max(p.x);
        max_y = max_y.max(p.y);
        visible_nodes += 1;
    }

    let pad_x = 96.0_f32;
    let pad_top = 72.0_f32;
    let pad_bottom = 84.0_f32;

    let (width, height, tx, ty) = if visible_nodes == 0 {
        (800.0_f32, 480.0_f32, 0.0_f32, 0.0_f32)
    } else {
        let span_x = (max_x - min_x).max(240.0);
        let span_y = (max_y - min_y).max(180.0);
        let w = (span_x + pad_x * 2.0).max(800.0);
        let h = (span_y + pad_top + pad_bottom).max(520.0);
        let cx = (min_x + max_x) * 0.5;
        let cy = (min_y + max_y) * 0.5;
        let offset_x = w * 0.5 - cx;
        let offset_y = (h - 24.0) * 0.5 - cy;
        (w, h, offset_x, offset_y)
    };

    let max_pr = doc.max_pagerank();
    let radii: Vec<f32> = doc
        .nodes
        .iter()
        .map(|n| node_radius(n.pagerank, n.total_degree(), max_pr, n.benign_hub))
        .collect();

    let mut svg = String::with_capacity(4096 + doc.nodes.len() * 192 + doc.edges.len() * 160);
    let _ = writeln!(svg, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{w:.0}" height="{h:.0}" viewBox="0 0 {w:.1} {h:.1}" font-family="'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif">"#,
        w = width,
        h = height
    );

    // Defs: arrowhead marker
    let _ = writeln!(svg, "  <defs>");
    let _ = writeln!(
        svg,
        r#"    <marker id="whitedns-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">"#
    );
    let _ = writeln!(
        svg,
        r#"      <path d="M 0 1.4 L 9 5 L 0 8.6 z" fill="{arrow_color}" fill-opacity="0.72"/>"#
    );
    let _ = writeln!(svg, "    </marker>");
    let _ = writeln!(svg, "  </defs>");

    // Crisp background
    let _ = writeln!(
        svg,
        r#"  <rect x="0" y="0" width="{w:.1}" height="{h:.1}" fill="{bg}"/>"#,
        w = width,
        h = height
    );
    let _ = writeln!(
        svg,
        r#"  <rect x="8" y="8" width="{w:.1}" height="{h:.1}" rx="10" fill="none" stroke="{border}" stroke-width="1"/>"#,
        w = width - 16.0,
        h = height - 16.0
    );

    if visible_nodes == 0 {
        let _ = writeln!(
            svg,
            r#"  <text x="{cx:.1}" y="{cy:.1}" text-anchor="middle" font-size="14" fill="{footer_color}">No visible nodes to render</text>"#,
            cx = width * 0.5,
            cy = height * 0.5
        );
    }

    // Track parallel multi-edges per unordered pair so curves fan cleanly.
    let mut pair_totals: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut visible_edges = 0usize;
    for e in &doc.edges {
        if is_vis(e.src) && is_vis(e.dst) {
            let key = (e.src.min(e.dst), e.src.max(e.dst));
            *pair_totals.entry(key).or_default() += 1;
            visible_edges += 1;
        }
    }

    // Edges layer
    let _ = writeln!(
        svg,
        r#"  <g id="edges" fill="none" stroke-linecap="round">"#
    );
    let mut pair_seen: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for e in &doc.edges {
        if !is_vis(e.src) || !is_vis(e.dst) {
            continue;
        }
        let p0 = positions[e.src];
        let p1 = positions[e.dst];
        let x0 = p0.x + tx;
        let y0 = p0.y + ty;
        let x1 = p1.x + tx;
        let y1 = p1.y + ty;

        let pair_key = (e.src.min(e.dst), e.src.max(e.dst));
        let slot = pair_seen.entry(pair_key).or_default();
        let idx_in_pair = *slot;
        *slot += 1;
        let total_in_pair = pair_totals.get(&pair_key).copied().unwrap_or(1);

        let stroke_w = (0.9 + (e.effective_weight.clamp(0.1, 4.0) as f32) * 0.32).min(2.2);
        let opacity = if dark_bg { 0.30 } else { 0.28 };

        if e.src == e.dst {
            let r = radii.get(e.src).copied().unwrap_or(10.0);
            let loop_h = 26.0 + (idx_in_pair as f32) * 14.0;
            let _ = writeln!(
                svg,
                r#"    <path d="M {sx:.1} {sy:.1} Q {cx:.1} {cy:.1} {ex:.1} {ey:.1}" stroke="{edge_color}" stroke-opacity="{opacity:.2}" stroke-width="{stroke_w:.2}" marker-end="url(#whitedns-arrow)"/>"#,
                sx = x0 - r * 0.5,
                sy = y0 - r * 0.85,
                cx = x0,
                cy = y0 - r - loop_h,
                ex = x0 + r * 0.5,
                ey = y0 - r * 0.85,
            );
            continue;
        }

        let dx = x1 - x0;
        let dy = y1 - y0;
        let dist = (dx * dx + dy * dy).sqrt().max(1.0);
        let ux = dx / dist;
        let uy = dy / dist;
        let nx = -uy;
        let ny = ux;

        // Canonical normal direction so opposing edges curve to opposite sides.
        let sign = if e.src < e.dst { 1.0_f32 } else { -1.0_f32 };
        let fan = if total_in_pair == 1 {
            // Slight gentle arc even for single edges for visual polish.
            (dist * 0.08).clamp(8.0, 26.0)
        } else {
            let centered = idx_in_pair as f32 - (total_in_pair as f32 - 1.0) * 0.5;
            centered * 22.0 + if centered == 0.0 { 12.0 } else { 0.0 }
        };

        let r0 = radii.get(e.src).copied().unwrap_or(10.0);
        let r1 = radii.get(e.dst).copied().unwrap_or(10.0) + 2.5;
        let sx = x0 + ux * r0;
        let sy = y0 + uy * r0;
        let ex = x1 - ux * r1;
        let ey = y1 - uy * r1;
        let mx = (x0 + x1) * 0.5 + nx * fan * sign;
        let my = (y0 + y1) * 0.5 + ny * fan * sign;

        let _ = writeln!(
            svg,
            r#"    <path d="M {sx:.1} {sy:.1} Q {mx:.1} {my:.1} {ex:.1} {ey:.1}" stroke="{edge_color}" stroke-opacity="{opacity:.2}" stroke-width="{stroke_w:.2}" marker-end="url(#whitedns-arrow)"/>"#,
        );
    }
    let _ = writeln!(svg, "  </g>");

    // Nodes layer
    let _ = writeln!(svg, r#"  <g id="nodes">"#);
    for (idx, node) in doc.nodes.iter().enumerate() {
        if !is_vis(idx) {
            continue;
        }
        let p = positions[idx];
        let x = p.x + tx;
        let y = p.y + ty;
        let r = radii[idx];
        let fill = community_hex(node.community, dark_bg);
        let ring_w = if node.benign_hub { 2.4 } else { 1.5 };
        let tooltip = xml_escape(&format!(
            "{} [{}] (C{}, LBP={:.3}, PR={:.4})",
            node.key, node.node_type, node.community, node.lbp_risk, node.pagerank
        ));

        let _ = writeln!(
            svg,
            r#"    <g><title>{tooltip}</title><circle cx="{x:.1}" cy="{y:.1}" r="{r:.1}" fill="{fill}" stroke="{ring_color}" stroke-width="{ring_w:.1}"/></g>"#
        );
    }
    let _ = writeln!(svg, "  </g>");

    // Labels layer (>= 11px for legibility)
    let _ = writeln!(
        svg,
        r#"  <g id="labels" text-anchor="middle" font-size="11.5" font-weight="500" fill="{label_color}">"#
    );
    for (idx, node) in doc.nodes.iter().enumerate() {
        if !is_vis(idx) {
            continue;
        }
        let p = positions[idx];
        let x = p.x + tx;
        let y = p.y + ty + radii[idx] + 14.0;
        let text = xml_escape(&truncate_chars(&node.label, 42));
        let _ = writeln!(
            svg,
            r#"    <text x="{x:.1}" y="{y:.1}" stroke="{bg}" stroke-width="3.2" stroke-linejoin="round" paint-order="stroke">{text}</text>"#
        );
    }
    let _ = writeln!(svg, "  </g>");

    // Subtle footer caption
    let title = if doc.title.trim().is_empty() {
        "WhiteDNS Graph"
    } else {
        doc.title.trim()
    };
    let footer = xml_escape(&format!(
        "{title} · {visible_nodes} nodes · {visible_edges} edges · Q={:.3}",
        doc.modularity
    ));
    let _ = writeln!(
        svg,
        r#"  <text x="20" y="{fy:.1}" font-size="11" fill="{footer_color}" fill-opacity="0.88">{footer}</text>"#,
        fy = height - 18.0
    );

    let _ = writeln!(svg, "</svg>");
    svg
}

/// Export all graph nodes as RFC 4180 CSV.
pub fn export_nodes_csv(doc: &GraphDocument) -> String {
    let mut out = String::with_capacity(128 + doc.nodes.len() * 128);
    out.push_str(
        "id,node_type,key,label,community,benign_hub,prior_risk,pagerank,hits_hub,hits_auth,lbp_risk,degree_in,degree_out,epistemic_stage,url\n",
    );
    for n in &doc.nodes {
        let fields = [
            n.id.to_string(),
            csv_escape(&n.node_type),
            csv_escape(&n.key),
            csv_escape(&n.label),
            n.community.to_string(),
            n.benign_hub.to_string(),
            format!("{:.6}", n.prior_risk),
            format!("{:.6}", n.pagerank),
            format!("{:.6}", n.hits_hub),
            format!("{:.6}", n.hits_auth),
            format!("{:.6}", n.lbp_risk),
            n.degree_in.to_string(),
            n.degree_out.to_string(),
            csv_escape(n.epistemic_stage()),
            csv_escape(n.url.as_deref().unwrap_or("")),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

/// Export all graph edges as RFC 4180 CSV.
pub fn export_edges_csv(doc: &GraphDocument) -> String {
    let mut out = String::with_capacity(128 + doc.edges.len() * 112);
    out.push_str(
        "src_id,src_key,dst_id,dst_key,edge_type,weight,confidence,effective_weight,source,note\n",
    );
    for e in &doc.edges {
        let src_key = doc.nodes.get(e.src).map(|n| n.key.as_str()).unwrap_or("");
        let dst_key = doc.nodes.get(e.dst).map(|n| n.key.as_str()).unwrap_or("");
        let fields = [
            e.src.to_string(),
            csv_escape(src_key),
            e.dst.to_string(),
            csv_escape(dst_key),
            csv_escape(&e.edge_type),
            format!("{:.6}", e.weight),
            format!("{:.6}", e.confidence),
            format!("{:.6}", e.effective_weight),
            csv_escape(&e.source),
            csv_escape(&e.note),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

/// Export the full graph document as pretty-printed JSON.
pub fn export_full_json(doc: &GraphDocument) -> Result<String, String> {
    serde_json::to_string_pretty(doc).map_err(|e| format!("Failed to serialize graph JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GraphEdge, GraphNode};
    use std::collections::BTreeMap;

    fn sample_doc() -> GraphDocument {
        let mut doc = GraphDocument::empty("Test <Graph> & \"Demo\"");
        doc.modularity = 0.425;
        doc.nodes.push(GraphNode {
            id: 0,
            node_type: "Domain".to_string(),
            key: "a.example".to_string(),
            label: "a<b>&\"c\"".to_string(),
            community: 0,
            benign_hub: false,
            prior_risk: 0.1,
            pagerank: 0.6,
            hits_hub: 0.2,
            hits_auth: 0.8,
            lbp_risk: 0.15,
            degree_in: 0,
            degree_out: 2,
            url: Some("https://example.com/?a=1&b=2".to_string()),
            meta: BTreeMap::new(),
        });
        doc.nodes.push(GraphNode {
            id: 1,
            node_type: "IP".to_string(),
            key: "198.51.100.1, \"bad\"".to_string(),
            label: "198.51.100.1".to_string(),
            community: 1,
            benign_hub: true,
            prior_risk: 0.0,
            pagerank: 0.4,
            hits_hub: 0.5,
            hits_auth: 0.5,
            lbp_risk: 0.05,
            degree_in: 2,
            degree_out: 0,
            url: None,
            meta: BTreeMap::new(),
        });
        doc.edges.push(GraphEdge {
            src: 0,
            dst: 1,
            edge_type: "RESOLVES_TO".to_string(),
            weight: 1.0,
            confidence: 0.95,
            effective_weight: 0.95,
            source: "dns,live".to_string(),
            note: "line1\nline\"2\"".to_string(),
        });
        doc.edges.push(GraphEdge {
            src: 0,
            dst: 1,
            edge_type: "CO_HOSTED".to_string(),
            weight: 0.8,
            confidence: 0.9,
            effective_weight: 0.72,
            source: "cache".to_string(),
            note: String::new(),
        });
        doc
    }

    #[test]
    fn svg_escapes_xml_and_renders_footer_and_marker() {
        let doc = sample_doc();
        let positions = [Pos2::new(100.0, 100.0), Pos2::new(320.0, 180.0)];
        let visible = [true, true];
        let svg = export_svg(&doc, &positions, &visible, true);

        assert!(svg.contains("<defs>"));
        assert!(svg.contains("<marker id=\"whitedns-arrow\""));
        assert!(svg.contains("a&lt;b&gt;&amp;&quot;c&quot;"));
        assert!(
            svg.contains("Test &lt;Graph&gt; &amp; &quot;Demo&quot; · 2 nodes · 2 edges · Q=0.425")
        );
        assert!(svg.contains("font-size=\"11.5\""));
        assert!(svg.contains("font-size=\"11\""));
        // Two curved quadratic paths for parallel edges.
        assert_eq!(svg.matches(" Q ").count(), 2);
        assert!(!svg.contains("a<b>&\"c\""));
    }

    #[test]
    fn csv_exports_follow_rfc_4180_escaping() {
        let doc = sample_doc();
        let nodes_csv = export_nodes_csv(&doc);
        assert!(nodes_csv.contains("\"a<b>&\"\"c\"\"\""));
        assert!(nodes_csv.contains("\"198.51.100.1, \"\"bad\"\"\""));

        let edges_csv = export_edges_csv(&doc);
        assert!(edges_csv.contains("\"dns,live\""));
        assert!(edges_csv.contains("\"line1\nline\"\"2\"\"\""));
    }

    #[test]
    fn csv_neutralizes_formula_injection() {
        assert_eq!(csv_escape("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(csv_escape("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");
        assert_eq!(csv_escape("-2+3"), "'-2+3");
        assert_eq!(csv_escape("@SUM(1,2)"), "\"'@SUM(1,2)\"");
        assert_eq!(csv_escape("\t=1+1"), "'\t=1+1");
        assert_eq!(csv_escape("\r=1+1"), "\"'\r=1+1\"");
        assert_eq!(csv_escape("normal.example.com"), "normal.example.com");
    }

    #[test]
    fn full_json_roundtrips() {
        let doc = sample_doc();
        let json = export_full_json(&doc).expect("json export succeeds");
        assert!(json.contains("\"RESOLVES_TO\""));
        let decoded: GraphDocument = serde_json::from_str(&json).expect("valid json");
        assert_eq!(decoded.nodes.len(), 2);
        assert_eq!(decoded.edges.len(), 2);
    }
}
