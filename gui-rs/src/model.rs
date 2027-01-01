// WhiteDNS Graph Intelligence Workbench — Core Data Model
// Designed to ingest all three WhiteDNS graph JSON formats cleanly:
//   1. `whitedns kg-live <domain> --format full-json`
//   2. `docs/research/knowledge_graph.json` (`whitedns.knowledge_graph.v1`)
//   3. Compact summary JSON (`whitedns kg-live <domain>`)

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Upper bounds enforced while parsing untrusted graph JSON inputs.
pub const MAX_GRAPH_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_GRAPH_NODES: usize = 100_000;
pub const MAX_GRAPH_EDGES: usize = 500_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: usize,
    pub node_type: String,
    pub key: String,
    pub label: String,
    pub community: i32,
    pub benign_hub: bool,
    pub prior_risk: f64,
    pub pagerank: f64,
    pub hits_hub: f64,
    pub hits_auth: f64,
    pub lbp_risk: f64,
    pub degree_in: usize,
    pub degree_out: usize,
    pub url: Option<String>,
    pub meta: BTreeMap<String, String>,
}

impl GraphNode {
    pub fn total_degree(&self) -> usize {
        self.degree_in + self.degree_out
    }

    pub fn epistemic_stage(&self) -> &'static str {
        if self.benign_hub {
            "BENIGN HUB"
        } else if self.lbp_risk >= 0.70 {
            "ANOMALY"
        } else if self.lbp_risk >= 0.40 {
            "REVIEW"
        } else {
            "OBSERVATION"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub src: usize,
    pub dst: usize,
    pub edge_type: String,
    pub weight: f64,
    pub confidence: f64,
    pub effective_weight: f64,
    pub source: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphDocument {
    pub title: String,
    pub schema: String,
    pub now_sec: i64,
    pub modularity: f64,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub notes: Vec<String>,
}

impl GraphDocument {
    pub fn empty(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            schema: "empty".to_string(),
            now_sec: 0,
            modularity: 0.0,
            nodes: Vec::new(),
            edges: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn recompute_degrees(&mut self) {
        for n in &mut self.nodes {
            n.degree_in = 0;
            n.degree_out = 0;
        }
        for e in &self.edges {
            if let Some(n) = self.nodes.get_mut(e.src) {
                n.degree_out += 1;
            }
            if let Some(n) = self.nodes.get_mut(e.dst) {
                n.degree_in += 1;
            }
        }
    }

    #[allow(dead_code)]
    pub fn node_types(&self) -> Vec<String> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for n in &self.nodes {
            *counts.entry(n.node_type.clone()).or_default() += 1;
        }
        counts.into_keys().collect()
    }

    #[allow(dead_code)]
    pub fn edge_types(&self) -> Vec<String> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for e in &self.edges {
            *counts.entry(e.edge_type.clone()).or_default() += 1;
        }
        counts.into_keys().collect()
    }

    pub fn communities(&self) -> Vec<i32> {
        let mut set: BTreeMap<i32, usize> = BTreeMap::new();
        for n in &self.nodes {
            *set.entry(n.community).or_default() += 1;
        }
        set.into_keys().collect()
    }

    pub fn community_counts(&self) -> BTreeMap<i32, usize> {
        let mut map = BTreeMap::new();
        for n in &self.nodes {
            *map.entry(n.community).or_default() += 1;
        }
        map
    }

    pub fn node_type_counts(&self) -> BTreeMap<String, usize> {
        let mut map = BTreeMap::new();
        for n in &self.nodes {
            *map.entry(n.node_type.clone()).or_default() += 1;
        }
        map
    }

    pub fn edge_type_counts(&self) -> BTreeMap<String, usize> {
        let mut map = BTreeMap::new();
        for e in &self.edges {
            *map.entry(e.edge_type.clone()).or_default() += 1;
        }
        map
    }

    pub fn density(&self) -> f64 {
        let n = self.nodes.len();
        if n < 2 {
            return 0.0;
        }
        let max_edges = (n * (n - 1)) as f64;
        self.edges.len() as f64 / max_edges
    }

    pub fn benign_hub_count(&self) -> usize {
        self.nodes.iter().filter(|n| n.benign_hub).count()
    }

    pub fn max_lbp_risk(&self) -> f64 {
        self.nodes
            .iter()
            .map(|n| n.lbp_risk)
            .fold(0.0_f64, f64::max)
    }

    pub fn max_pagerank(&self) -> f64 {
        self.nodes
            .iter()
            .map(|n| n.pagerank)
            .fold(0.0_f64, f64::max)
    }

    pub fn neighbors(&self, id: usize) -> Vec<(usize, &'static str, &str)> {
        let mut out = Vec::new();
        for e in &self.edges {
            if e.src == id {
                out.push((e.dst, "out", e.edge_type.as_str()));
            } else if e.dst == id {
                out.push((e.src, "in", e.edge_type.as_str()));
            }
        }
        out
    }

    pub fn parse_auto(json_text: &str, fallback_title: &str) -> Result<Self, String> {
        if json_text.len() > MAX_GRAPH_BYTES {
            return Err(format!(
                "Graph JSON exceeds maximum allowed size ({} bytes > {MAX_GRAPH_BYTES} bytes).",
                json_text.len()
            ));
        }

        let val: serde_json::Value =
            serde_json::from_str(json_text).map_err(|e| format!("Invalid JSON: {e}"))?;

        if val.get("schema").and_then(|v| v.as_str()) == Some("whitedns.knowledge_graph.v1") {
            return Self::parse_research_kg(&val, fallback_title);
        }
        if val.get("nodes").is_some() && val.get("edges").is_some() {
            return Self::parse_live_full_json(&val, fallback_title);
        }
        if val.get("top_pagerank").is_some() || val.get("node_count").is_some() {
            return Err(
                "Received compact summary JSON; run `whitedns kg-live <domain> --format full-json` for full nodes & edges."
                    .to_string(),
            );
        }
        Err("Unrecognized graph JSON format.".to_string())
    }

    fn parse_live_full_json(val: &serde_json::Value, fallback_title: &str) -> Result<Self, String> {
        let mut doc = Self::empty(fallback_title);
        doc.schema = "whitedns.kg_live.full_json".to_string();
        doc.now_sec = val.get("now_sec").and_then(|v| v.as_i64()).unwrap_or(0);
        doc.modularity = val
            .get("modularity")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);

        let mut id_map: BTreeMap<usize, usize> = BTreeMap::new();
        if let Some(arr) = val.get("nodes").and_then(|v| v.as_array()) {
            if arr.len() > MAX_GRAPH_NODES {
                return Err(format!(
                    "Graph exceeds maximum node count ({} > {MAX_GRAPH_NODES}).",
                    arr.len()
                ));
            }
            for item in arr {
                let orig_id = item
                    .get("id")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(doc.nodes.len() as u64) as usize;
                let idx = doc.nodes.len();
                let key = item
                    .get("key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let ntype = item
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown")
                    .to_string();
                if doc.title.is_empty() && ntype == "Domain" {
                    doc.title = key.clone();
                }
                id_map.insert(orig_id, idx);
                doc.nodes.push(GraphNode {
                    id: idx,
                    node_type: ntype,
                    label: key.clone(),
                    key,
                    community: item.get("community").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
                    benign_hub: item
                        .get("benign_hub")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    prior_risk: item
                        .get("prior_risk")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0),
                    pagerank: item.get("pagerank").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    hits_hub: item.get("hits_hub").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    hits_auth: item
                        .get("hits_auth")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0),
                    lbp_risk: item.get("lbp_risk").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    degree_in: 0,
                    degree_out: 0,
                    url: None,
                    meta: BTreeMap::new(),
                });
            }
        }

        if let Some(arr) = val.get("edges").and_then(|v| v.as_array()) {
            if arr.len() > MAX_GRAPH_EDGES {
                return Err(format!(
                    "Graph exceeds maximum edge count ({} > {MAX_GRAPH_EDGES}).",
                    arr.len()
                ));
            }
            for item in arr {
                let s_orig = item.get("src").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let d_orig = item.get("dst").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let (Some(&src), Some(&dst)) = (id_map.get(&s_orig), id_map.get(&d_orig)) else {
                    continue;
                };
                doc.edges.push(GraphEdge {
                    src,
                    dst,
                    edge_type: item
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("RelatedTo")
                        .to_string(),
                    weight: item.get("weight").and_then(|v| v.as_f64()).unwrap_or(1.0),
                    confidence: item
                        .get("confidence")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(1.0),
                    effective_weight: item
                        .get("effective_weight")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(1.0),
                    source: item
                        .get("source")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    note: String::new(),
                });
            }
        }

        doc.recompute_degrees();
        if let Some(first_domain) = doc.nodes.iter().find(|n| n.node_type == "Domain") {
            if fallback_title.is_empty() || fallback_title == "untitled" {
                doc.title = first_domain.key.clone();
            }
        }
        Ok(doc)
    }

    fn parse_research_kg(val: &serde_json::Value, fallback_title: &str) -> Result<Self, String> {
        let mut doc = Self::empty(if fallback_title.is_empty() {
            "WhiteDNS Research Knowledge Graph"
        } else {
            fallback_title
        });
        doc.schema = "whitedns.knowledge_graph.v1".to_string();

        let mut str_to_idx: BTreeMap<String, usize> = BTreeMap::new();
        if let Some(arr) = val.get("nodes").and_then(|v| v.as_array()) {
            if arr.len() > MAX_GRAPH_NODES {
                return Err(format!(
                    "Graph exceeds maximum node count ({} > {MAX_GRAPH_NODES}).",
                    arr.len()
                ));
            }
            for item in arr {
                let raw_id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if raw_id.is_empty() {
                    continue;
                }
                let raw_type = item
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("target");
                let node_type = match raw_type {
                    "arxiv_paper" => "ArxivPaper",
                    "module" => "Module",
                    "research_doc" => "ResearchDoc",
                    _ => "Target",
                }
                .to_string();
                let label = item
                    .get("label")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&raw_id)
                    .to_string();
                let url = item.get("url").and_then(|v| v.as_str()).map(String::from);

                let mut meta = BTreeMap::new();
                if let Some(yr) = item.get("year").and_then(|v| v.as_str()) {
                    if !yr.is_empty() {
                        meta.insert("year".to_string(), yr.to_string());
                    }
                }
                if let Some(sub) = item.get("subdomain").and_then(|v| v.as_str()) {
                    if !sub.is_empty() {
                        meta.insert("subdomain".to_string(), sub.to_string());
                    }
                }
                if let Some(method) = item.get("method").and_then(|v| v.as_str()) {
                    if !method.is_empty() {
                        meta.insert("method".to_string(), method.to_string());
                    }
                }
                if let Some(cls) = item.get("clusters").and_then(|v| v.as_array()) {
                    let joined: Vec<&str> = cls.iter().filter_map(|x| x.as_str()).collect();
                    if !joined.is_empty() {
                        meta.insert("clusters".to_string(), joined.join(", "));
                    }
                }

                let idx = doc.nodes.len();
                str_to_idx.insert(raw_id.clone(), idx);
                doc.nodes.push(GraphNode {
                    id: idx,
                    node_type,
                    key: raw_id,
                    label,
                    community: 0,
                    benign_hub: raw_type == "module" || raw_type == "research_doc",
                    prior_risk: 0.0,
                    pagerank: 0.0,
                    hits_hub: 0.0,
                    hits_auth: 0.0,
                    lbp_risk: 0.0,
                    degree_in: 0,
                    degree_out: 0,
                    url,
                    meta,
                });
            }
        }

        if let Some(arr) = val.get("edges").and_then(|v| v.as_array()) {
            if arr.len() > MAX_GRAPH_EDGES {
                return Err(format!(
                    "Graph exceeds maximum edge count ({} > {MAX_GRAPH_EDGES}).",
                    arr.len()
                ));
            }
            for item in arr {
                let s = item.get("source").and_then(|v| v.as_str()).unwrap_or("");
                let d = item.get("target").and_then(|v| v.as_str()).unwrap_or("");
                let (Some(&src), Some(&dst)) = (str_to_idx.get(s), str_to_idx.get(d)) else {
                    continue;
                };
                doc.edges.push(GraphEdge {
                    src,
                    dst,
                    edge_type: item
                        .get("relation")
                        .and_then(|v| v.as_str())
                        .unwrap_or("RELATED")
                        .to_string(),
                    weight: 1.0,
                    confidence: 1.0,
                    effective_weight: 1.0,
                    source: item
                        .get("cluster")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    note: item
                        .get("note")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }

        doc.recompute_degrees();
        doc.notes.push("Loaded WhiteDNS Research Knowledge Graph (111 arXiv papers). Run Analytics -> Recompute to compute PageRank/Louvain/HITS.".to_string());
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_auto_rejects_oversized_payload() {
        let huge = " ".repeat(MAX_GRAPH_BYTES + 1);
        let err = GraphDocument::parse_auto(&huge, "huge").expect_err("must reject oversized JSON");
        assert!(err.contains("maximum allowed size"));
    }

    #[test]
    fn parse_auto_accepts_minimal_live_graph() {
        let raw = r#"{"nodes":[{"id":0,"key":"example.com","type":"Domain"}],"edges":[]}"#;
        let doc = GraphDocument::parse_auto(raw, "example.com").expect("valid graph");
        assert_eq!(doc.nodes.len(), 1);
        assert_eq!(doc.edges.len(), 0);
    }

    #[test]
    fn parse_auto_rejects_excessive_node_count() {
        let mut nodes = String::from(r#"{"nodes":["#);
        for i in 0..=MAX_GRAPH_NODES {
            if i > 0 {
                nodes.push(',');
            }
            nodes.push_str("{}");
        }
        nodes.push_str(r#"],"edges":[]}"#);
        let err = GraphDocument::parse_auto(&nodes, "many").expect_err("must reject node overflow");
        assert!(err.contains("maximum node count"));
    }
}
