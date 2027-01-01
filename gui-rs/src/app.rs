// WhiteDNS Graph Intelligence Workbench — Main Application State & Panels
// Human-crafted, utilitarian analyst UI built with egui/eframe.

use crate::analytics::{self, AnalyticsSummary};
use crate::canvas::{show_graph_canvas, CanvasState};
use crate::export;
use crate::layout::{LayoutMode, LayoutState};
use crate::model::GraphDocument;
use crate::runner::{
    command_exists, detect_docker_host, detect_repo_root, detect_whitedns_binary, is_valid_domain,
    CliRunner, RunnerEvent,
};
use crate::theme::{ColorBy, Palette};
use eframe::egui::{self, Align, Color32, Key, Layout, RichText, Rounding, Stroke, Vec2};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_IO_BYTES: u64 = 32 * 1024 * 1024;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Strict external link check: allows `https://` URLs only (no `http://`, `javascript:`, `file://`).
pub fn is_safe_external_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !host.starts_with('.') && !host.contains('@')
}

fn is_critical_system_path(path: &Path) -> bool {
    let raw = path.to_string_lossy().replace('\\', "/").to_lowercase();
    for prefix in [
        "/etc/",
        "/bin/",
        "/sbin/",
        "/usr/",
        "/boot/",
        "/dev/",
        "/proc/",
        "/sys/",
        "c:/windows/",
        "c:/program files/",
        "c:/program files (x86)/",
    ] {
        if raw.starts_with(prefix) {
            return true;
        }
    }
    false
}

/// Validate a user-supplied file path for open (`must_exist = true`) or save (`must_exist = false`).
pub fn validate_io_path(raw: &str, must_exist: bool) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Path cannot be empty.".to_string());
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
        return Err("Path contains invalid control characters.".to_string());
    }
    let path = PathBuf::from(trimmed);
    if must_exist {
        let meta = fs::metadata(&path).map_err(|e| format!("Cannot access file: {e}"))?;
        if !meta.is_file() {
            return Err("Path is not a regular file.".to_string());
        }
        if meta.len() > MAX_IO_BYTES {
            return Err(format!(
                "File exceeds maximum allowed size ({} > {MAX_IO_BYTES} bytes).",
                meta.len()
            ));
        }
    } else {
        if is_critical_system_path(&path) {
            return Err("Refusing to write inside a critical system directory.".to_string());
        }
        if path.file_name().is_none() {
            return Err("Destination path must include a file name.".to_string());
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if !parent.is_dir() {
            return Err(format!(
                "Parent directory does not exist: {}",
                parent.display()
            ));
        }
    }
    Ok(path)
}

fn read_text_bounded(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("Read failed: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_IO_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Read failed: {e}"))?;
    if buf.len() as u64 > MAX_IO_BYTES {
        return Err(format!(
            "File exceeds maximum allowed size ({MAX_IO_BYTES} bytes)."
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("File is not valid UTF-8: {e}"))
}

fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let stem = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "export".to_string());
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{stem}.tmp-{pid}-{nanos}-{seq}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temp file: {e}"))?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Write failed: {e}"));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Atomic rename failed: {e}"));
    }
    Ok(())
}

const SAMPLE_ACCURE: &str = include_str!("../assets/accure_ai.json");
const SAMPLE_AZURE: &str = include_str!("../assets/azure_ai.json");
const SAMPLE_RESEARCH: &str = include_str!("../assets/research_kg.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftTab {
    Filters,
    Layout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RightTab {
    Inspector,
    Analytics,
    Path,
    Lab,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BottomTab {
    Nodes,
    Edges,
    Console,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortCol {
    Id,
    Key,
    Type,
    Community,
    PageRank,
    Risk,
    Degree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IoDialogKind {
    OpenJson,
    ExportSvg,
    ExportJson,
    ExportNodesCsv,
    ExportEdgesCsv,
}

pub struct WhiteDnsGuiApp {
    doc: GraphDocument,
    summary: AnalyticsSummary,
    layout: LayoutState,
    canvas: CanvasState,
    runner: CliRunner,
    binary_path: Option<PathBuf>,

    dark_mode: bool,
    color_by: ColorBy,
    physics_enabled: bool,
    needs_fit: bool,

    show_left: bool,
    show_right: bool,
    show_bottom: bool,
    left_tab: LeftTab,
    right_tab: RightTab,
    bottom_tab: BottomTab,

    // Inputs & live scan controls
    domain_input: String,
    resolvers_input: String,
    sinkholes_input: String,
    search_query: String,
    edge_search: String,

    // Filters
    hidden_communities: BTreeSet<i32>,
    hidden_node_types: BTreeSet<String>,
    hidden_edge_types: BTreeSet<String>,
    min_pagerank: f64,
    min_risk: f64,
    show_benign_hubs: bool,

    // Analytics params
    louvain_resolution: f64,
    lbp_damping: f64,
    anti_minta_guard: bool,

    // Selection & path tracing
    selected: Option<usize>,
    ego_filter: Option<(usize, usize)>, // (center_node_id, hops)
    path_src: Option<usize>,
    path_dst: Option<usize>,
    active_path: Vec<usize>,

    // Containerlab automation controls
    clab_source: String,
    clab_risk_level: String,
    clab_exclude_benign: bool,
    console_filter: String,

    // Node table sorting
    sort_col: SortCol,
    sort_asc: bool,

    // Inline IO path dialog (zero native-dialog C deps)
    io_dialog: Option<IoDialogKind>,
    io_path_input: String,

    // Console & status
    status_msg: String,
    status_is_err: bool,
    console_log: Vec<String>,
    focus_search_next: bool,
}

impl WhiteDnsGuiApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let palette = Palette::dark();
        palette.apply_to_egui(&cc.egui_ctx);

        let binary_path = detect_whitedns_binary();
        let initial_doc = GraphDocument::parse_auto(SAMPLE_ACCURE, "accure.ai")
            .unwrap_or_else(|_| GraphDocument::empty("accure.ai"));

        let mut app = Self {
            summary: AnalyticsSummary {
                modularity: initial_doc.modularity,
                communities: initial_doc.communities().len(),
                components: analytics::connected_components(&initial_doc),
                density: initial_doc.density(),
                avg_degree: 0.0,
                max_degree: 0,
                top_hub: None,
                top_authority: None,
                top_pagerank: None,
            },
            layout: LayoutState::new(&initial_doc, LayoutMode::HierarchicalDns),
            canvas: CanvasState::default(),
            runner: CliRunner::new(),
            binary_path,
            doc: initial_doc,
            dark_mode: true,
            color_by: ColorBy::Community,
            physics_enabled: false,
            needs_fit: true,
            show_left: true,
            show_right: true,
            show_bottom: true,
            left_tab: LeftTab::Filters,
            right_tab: RightTab::Inspector,
            bottom_tab: BottomTab::Nodes,
            domain_input: "accure.ai".to_string(),
            resolvers_input: "8.8.8.8,1.1.1.1,9.9.9.9".to_string(),
            sinkholes_input: String::new(),
            search_query: String::new(),
            edge_search: String::new(),
            hidden_communities: BTreeSet::new(),
            hidden_node_types: BTreeSet::new(),
            hidden_edge_types: BTreeSet::new(),
            min_pagerank: 0.0,
            min_risk: 0.0,
            show_benign_hubs: true,
            louvain_resolution: 1.0,
            lbp_damping: 0.5,
            anti_minta_guard: true,
            selected: Some(0),
            ego_filter: None,
            path_src: Some(0),
            path_dst: None,
            active_path: Vec::new(),
            clab_source: "all_live".to_string(),
            clab_risk_level: "all".to_string(),
            clab_exclude_benign: false,
            console_filter: String::new(),
            sort_col: SortCol::PageRank,
            sort_asc: false,
            io_dialog: None,
            io_path_input: String::new(),
            status_msg: "Ready. Loaded embedded accure.ai live capture.".to_string(),
            status_is_err: false,
            console_log: vec![
                "WhiteDNS Graph Intelligence workbench initialized.".to_string(),
                "Loaded embedded sample: accure.ai (9 nodes, 27 edges, 2 communities).".to_string(),
            ],
            focus_search_next: false,
        };

        if let Some(ref bin) = app.binary_path {
            app.console_log
                .push(format!("Detected whitedns binary: {}", bin.display()));
        } else {
            app.console_log.push(
                "Note: whitedns CLI not detected on PATH; embedded/JSON mode active (set WHITEDNS_BIN for live scans)."
                    .to_string(),
            );
        }
        app.recompute_summary_only();
        app
    }

    fn set_status(&mut self, msg: impl Into<String>, is_err: bool) {
        let s = msg.into();
        self.console_log.push(s.clone());
        if self.console_log.len() > 600 {
            let drain = self.console_log.len() - 600;
            self.console_log.drain(0..drain);
        }
        self.status_msg = s;
        self.status_is_err = is_err;
    }

    fn recompute_summary_only(&mut self) {
        self.summary.modularity = self.doc.modularity;
        self.summary.communities = self.doc.communities().len();
        self.summary.components = analytics::connected_components(&self.doc);
        self.summary.density = self.doc.density();
        let n = self.doc.nodes.len();
        self.summary.avg_degree = if n > 0 {
            self.doc
                .nodes
                .iter()
                .map(|x| x.total_degree())
                .sum::<usize>() as f64
                / n as f64
        } else {
            0.0
        };
        self.summary.max_degree = self
            .doc
            .nodes
            .iter()
            .map(|x| x.total_degree())
            .max()
            .unwrap_or(0);
        self.summary.top_pagerank = self
            .doc
            .nodes
            .iter()
            .max_by(|a, b| {
                a.pagerank
                    .partial_cmp(&b.pagerank)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|x| x.id);
        self.summary.top_hub = self
            .doc
            .nodes
            .iter()
            .max_by(|a, b| {
                a.hits_hub
                    .partial_cmp(&b.hits_hub)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|x| x.id);
        self.summary.top_authority = self
            .doc
            .nodes
            .iter()
            .max_by(|a, b| {
                a.hits_auth
                    .partial_cmp(&b.hits_auth)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|x| x.id);
    }

    fn load_document(&mut self, mut doc: GraphDocument, mode: LayoutMode, run_analytics: bool) {
        if run_analytics && !doc.nodes.is_empty() {
            self.summary = analytics::recompute_all(
                &mut doc,
                self.louvain_resolution,
                self.lbp_damping,
                self.anti_minta_guard,
            );
        }
        let n = doc.nodes.len();
        let e = doc.edges.len();
        let title = doc.title.clone();
        self.doc = doc;
        self.hidden_communities.clear();
        self.hidden_node_types.clear();
        self.hidden_edge_types.clear();
        self.min_pagerank = 0.0;
        self.min_risk = 0.0;
        self.show_benign_hubs = true;
        self.selected = if n > 0 { Some(0) } else { None };
        self.ego_filter = None;
        self.path_src = if n > 0 { Some(0) } else { None };
        self.path_dst = None;
        self.active_path.clear();
        self.layout = LayoutState::new(&self.doc, mode);
        self.physics_enabled = mode == LayoutMode::ForceDirected;
        self.needs_fit = true;
        if !run_analytics {
            self.recompute_summary_only();
        }
        self.set_status(format!("Loaded '{title}' ({n} nodes, {e} edges)."), false);
    }

    fn visibility_masks(&self) -> (Vec<bool>, Vec<bool>) {
        let q = self.search_query.trim().to_lowercase();
        let ego_set = self
            .ego_filter
            .map(|(center, hops)| analytics::ego_subgraph(&self.doc, center, hops));
        let mut vis_nodes = vec![true; self.doc.nodes.len()];
        for (i, n) in self.doc.nodes.iter().enumerate() {
            if let Some(ref set) = ego_set {
                if !set.contains(&i) {
                    vis_nodes[i] = false;
                    continue;
                }
            }
            if self.hidden_communities.contains(&n.community)
                || self.hidden_node_types.contains(&n.node_type)
                || (!self.show_benign_hubs && n.benign_hub)
                || n.pagerank < self.min_pagerank
                || n.lbp_risk < self.min_risk
            {
                vis_nodes[i] = false;
                continue;
            }
            if !q.is_empty() {
                let hit = n.key.to_lowercase().contains(&q)
                    || n.label.to_lowercase().contains(&q)
                    || n.node_type.to_lowercase().contains(&q);
                if !hit {
                    vis_nodes[i] = false;
                }
            }
        }
        let mut vis_edges = vec![true; self.doc.edges.len()];
        for (i, e) in self.doc.edges.iter().enumerate() {
            if self.hidden_edge_types.contains(&e.edge_type) {
                vis_edges[i] = false;
            }
        }
        (vis_nodes, vis_edges)
    }

    fn handle_runner_events(&mut self) {
        let events = self.runner.poll();
        for ev in events {
            match ev {
                RunnerEvent::Log(line) => self.set_status(line, false),
                RunnerEvent::GraphLoaded(Ok(doc)) => {
                    let mode = if doc.nodes.len() > 60 {
                        LayoutMode::CommunityGrid
                    } else {
                        LayoutMode::HierarchicalDns
                    };
                    self.domain_input = doc.title.clone();
                    self.load_document(doc, mode, false);
                }
                RunnerEvent::GraphLoaded(Err(err)) => {
                    self.set_status(format!("Live scan failed: {err}"), true);
                }
                RunnerEvent::CommandOutput { cmd, text } => {
                    self.console_log.push(format!("--- $ whitedns {cmd} ---"));
                    for line in text.lines() {
                        self.console_log.push(line.to_string());
                    }
                    self.bottom_tab = BottomTab::Console;
                    self.show_bottom = true;
                    self.set_status(format!("Command '{cmd}' finished."), false);
                }
                RunnerEvent::Finished => {}
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            return;
        }
        if ctx.input(|i| i.key_pressed(Key::F)) {
            self.needs_fit = true;
        }
        if ctx.input(|i| i.key_pressed(Key::Space)) {
            self.physics_enabled = !self.physics_enabled;
            if self.physics_enabled {
                self.layout.mode = LayoutMode::ForceDirected;
                self.layout.reheat();
            }
        }
        if ctx.input(|i| i.key_pressed(Key::Slash)) {
            self.show_left = true;
            self.left_tab = LeftTab::Filters;
            self.focus_search_next = true;
        }
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.io_dialog = None;
            self.active_path.clear();
        }
    }

    fn trigger_live_scan(&mut self) {
        let domain = self.domain_input.trim().to_string();
        if !is_valid_domain(&domain) {
            self.set_status(
                "Invalid domain name (must be a valid RFC 1035 hostname).",
                true,
            );
            return;
        }
        match self.runner.spawn_live_kg(
            domain.clone(),
            self.resolvers_input.trim().to_string(),
            self.sinkholes_input.trim().to_string(),
        ) {
            Ok(()) => self.set_status(format!("Running live kg-live on {domain}..."), false),
            Err(err) => self.set_status(err, true),
        }
    }

    fn execute_io_dialog(&mut self) {
        let Some(kind) = self.io_dialog else {
            return;
        };
        let raw_path = self.io_path_input.trim().to_string();
        let must_exist = matches!(kind, IoDialogKind::OpenJson);
        let validated_path = match validate_io_path(&raw_path, must_exist) {
            Ok(p) => p,
            Err(err) => {
                self.set_status(err, true);
                return;
            }
        };
        let path_display = validated_path.display().to_string();
        let (vis_n, _) = self.visibility_masks();
        let res: Result<String, String> = match kind {
            IoDialogKind::OpenJson => read_text_bounded(&validated_path)
                .and_then(|txt| GraphDocument::parse_auto(&txt, &path_display))
                .map(|doc| {
                    let mode = if doc.nodes.len() > 60 {
                        LayoutMode::CommunityGrid
                    } else {
                        LayoutMode::HierarchicalDns
                    };
                    let run_a = doc.schema == "whitedns.knowledge_graph.v1";
                    self.load_document(doc, mode, run_a);
                    format!("Opened {path_display}")
                }),
            IoDialogKind::ExportSvg => {
                let svg =
                    export::export_svg(&self.doc, &self.layout.positions, &vis_n, self.dark_mode);
                write_atomic(&validated_path, &svg)
                    .map(|_| format!("Exported SVG to {path_display}"))
            }
            IoDialogKind::ExportJson => export::export_full_json(&self.doc).and_then(|txt| {
                write_atomic(&validated_path, &txt)
                    .map(|_| format!("Exported JSON to {path_display}"))
            }),
            IoDialogKind::ExportNodesCsv => {
                let csv = export::export_nodes_csv(&self.doc);
                write_atomic(&validated_path, &csv)
                    .map(|_| format!("Exported nodes CSV to {path_display}"))
            }
            IoDialogKind::ExportEdgesCsv => {
                let csv = export::export_edges_csv(&self.doc);
                write_atomic(&validated_path, &csv)
                    .map(|_| format!("Exported edges CSV to {path_display}"))
            }
        };
        match res {
            Ok(msg) => {
                self.set_status(msg, false);
                self.io_dialog = None;
            }
            Err(err) => self.set_status(err, true),
        }
    }

    fn draw_top_bar(&mut self, ctx: &egui::Context, palette: &Palette) {
        egui::TopBottomPanel::top("top_bar")
            .min_height(42.0)
            .frame(
                egui::Frame::none()
                    .fill(palette.panel_bg)
                    .inner_margin(egui::Margin::symmetric(12.0, 6.0))
                    .stroke(Stroke::new(1.0_f32, palette.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.label(
                        RichText::new("WhiteDNS")
                            .strong()
                            .size(14.5)
                            .color(palette.text),
                    );
                    ui.label(RichText::new("Graph").size(13.5).color(palette.accent));
                    ui.separator();

                    // Live domain scan input
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.domain_input)
                            .hint_text("domain.tld")
                            .desired_width(145.0),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        self.trigger_live_scan();
                    }
                    ui.add_enabled_ui(!self.runner.busy, |ui| {
                        let scan_btn = ui.button(if self.runner.busy {
                            "Scanning..."
                        } else {
                            "Scan Live"
                        });
                        if scan_btn.clicked() {
                            self.trigger_live_scan();
                        }
                    });

                    ui.separator();

                    ui.menu_button("Samples", |ui| {
                        if ui.button("accure.ai (live capture)").clicked() {
                            if let Ok(doc) = GraphDocument::parse_auto(SAMPLE_ACCURE, "accure.ai") {
                                self.domain_input = "accure.ai".to_string();
                                self.load_document(doc, LayoutMode::HierarchicalDns, false);
                            }
                            ui.close_menu();
                        }
                        if ui.button("azure.ai (live capture)").clicked() {
                            if let Ok(doc) = GraphDocument::parse_auto(SAMPLE_AZURE, "azure.ai") {
                                self.domain_input = "azure.ai".to_string();
                                self.load_document(doc, LayoutMode::RadialHub, false);
                            }
                            ui.close_menu();
                        }
                        if ui.button("Research KG (111 arXiv papers)").clicked() {
                            if let Ok(doc) =
                                GraphDocument::parse_auto(SAMPLE_RESEARCH, "WhiteDNS Research KG")
                            {
                                self.load_document(doc, LayoutMode::CommunityGrid, true);
                            }
                            ui.close_menu();
                        }
                        ui.separator();
                        for (label, src) in [
                            ("Containerlab: All Labs + Live", "all_live"),
                            ("Containerlab: All WhiteDNS Labs", "all"),
                            ("Containerlab: SR Linux Fabric", "fabric"),
                            ("Containerlab: DNS Attack Lab", "dns"),
                            ("Containerlab: SOAR Loop", "soar"),
                            ("Containerlab: Live Runtime Only", "live"),
                        ] {
                            if ui.button(label).clicked() {
                                self.clab_source = src.to_string();
                                match self.runner.spawn_clab_graph(
                                    src,
                                    self.min_risk,
                                    &self.clab_risk_level,
                                    self.clab_exclude_benign,
                                ) {
                                    Ok(()) => {
                                        self.set_status(format!("Generating {label}..."), false)
                                    }
                                    Err(e) => self.set_status(e, true),
                                }
                                ui.close_menu();
                            }
                        }
                    });

                    if ui.button("Open JSON").clicked() {
                        self.io_dialog = Some(IoDialogKind::OpenJson);
                        self.io_path_input = "graph.json".to_string();
                    }

                    ui.menu_button("Export", |ui| {
                        if ui.button("SVG Vector Diagram").clicked() {
                            self.io_dialog = Some(IoDialogKind::ExportSvg);
                            self.io_path_input =
                                format!("{}.svg", self.doc.title.replace(' ', "_"));
                            ui.close_menu();
                        }
                        if ui.button("Full JSON").clicked() {
                            self.io_dialog = Some(IoDialogKind::ExportJson);
                            self.io_path_input =
                                format!("{}.json", self.doc.title.replace(' ', "_"));
                            ui.close_menu();
                        }
                        if ui.button("Nodes CSV").clicked() {
                            self.io_dialog = Some(IoDialogKind::ExportNodesCsv);
                            self.io_path_input =
                                format!("{}_nodes.csv", self.doc.title.replace(' ', "_"));
                            ui.close_menu();
                        }
                        if ui.button("Edges CSV").clicked() {
                            self.io_dialog = Some(IoDialogKind::ExportEdgesCsv);
                            self.io_path_input =
                                format!("{}_edges.csv", self.doc.title.replace(' ', "_"));
                            ui.close_menu();
                        }
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.selectable_label(self.show_right, "Right").clicked() {
                            self.show_right = !self.show_right;
                        }
                        if ui.selectable_label(self.show_bottom, "Table").clicked() {
                            self.show_bottom = !self.show_bottom;
                        }
                        if ui.selectable_label(self.show_left, "Left").clicked() {
                            self.show_left = !self.show_left;
                        }
                        ui.separator();
                        if ui
                            .button(if self.dark_mode { "Light" } else { "Dark" })
                            .clicked()
                        {
                            self.dark_mode = !self.dark_mode;
                        }
                        if ui
                            .button("Fit")
                            .on_hover_text("Fit graph to viewport (F)")
                            .clicked()
                        {
                            self.needs_fit = true;
                        }
                    });
                });
            });
    }

    fn draw_status_bar(&mut self, ctx: &egui::Context, palette: &Palette) {
        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(24.0)
            .frame(
                egui::Frame::none()
                    .fill(palette.panel_bg)
                    .inner_margin(egui::Margin::symmetric(12.0, 3.0))
                    .stroke(Stroke::new(1.0_f32, palette.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let msg_col = if self.status_is_err {
                        palette.risk
                    } else {
                        palette.muted
                    };
                    ui.label(RichText::new(&self.status_msg).size(11.0).color(msg_col));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let cli_label = if self.binary_path.is_some() {
                            "CLI: connected"
                        } else {
                            "CLI: offline"
                        };
                        let cli_col = if self.binary_path.is_some() {
                            palette.ok
                        } else {
                            palette.warn
                        };
                        ui.label(
                            RichText::new(cli_label)
                                .size(11.0)
                                .monospace()
                                .color(cli_col),
                        );
                        ui.separator();
                        ui.label(
                            RichText::new(format!(
                                "{}  |  Q={:.3}  |  C={}",
                                self.doc.title, self.summary.modularity, self.summary.communities
                            ))
                            .size(11.0)
                            .monospace()
                            .color(palette.muted),
                        );
                    });
                });
            });
    }

    fn draw_left_panel(&mut self, ctx: &egui::Context, palette: &Palette) {
        if !self.show_left {
            return;
        }
        egui::SidePanel::left("left_panel")
            .default_width(248.0)
            .min_width(210.0)
            .max_width(340.0)
            .frame(
                egui::Frame::none()
                    .fill(palette.panel_bg)
                    .inner_margin(egui::Margin::same(10.0))
                    .stroke(Stroke::new(1.0_f32, palette.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.left_tab, LeftTab::Filters, "Filters");
                    ui.selectable_value(&mut self.left_tab, LeftTab::Layout, "Layout");
                });
                ui.separator();

                egui::ScrollArea::vertical().show(ui, |ui| match self.left_tab {
                    LeftTab::Filters => self.draw_filters_tab(ui, palette),
                    LeftTab::Layout => self.draw_layout_tab(ui, palette),
                });
            });
    }

    fn draw_filters_tab(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        ui.label(
            RichText::new("Search Nodes")
                .size(11.0)
                .color(palette.muted),
        );
        let search_resp = ui.add(
            egui::TextEdit::singleline(&mut self.search_query)
                .hint_text("Filter key, label, type (/)")
                .desired_width(f32::INFINITY),
        );
        if self.focus_search_next {
            search_resp.request_focus();
            self.focus_search_next = false;
        }
        ui.add_space(6.0);

        ui.checkbox(&mut self.show_benign_hubs, "Show benign hubs (resolvers)");
        ui.add_space(4.0);
        ui.label(
            RichText::new(format!("Min PageRank: {:.3}", self.min_pagerank))
                .size(11.0)
                .color(palette.muted),
        );
        ui.add(
            egui::Slider::new(
                &mut self.min_pagerank,
                0.0..=self.doc.max_pagerank().max(0.1),
            )
            .show_value(false),
        );
        ui.label(
            RichText::new(format!("Min LBP Risk: {:.2}", self.min_risk))
                .size(11.0)
                .color(palette.muted),
        );
        ui.add(egui::Slider::new(&mut self.min_risk, 0.0..=1.0).show_value(false));

        ui.add_space(8.0);
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("Communities").strong().size(12.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("None").clicked() {
                    self.hidden_communities = self.doc.communities().into_iter().collect();
                }
                if ui.small_button("All").clicked() {
                    self.hidden_communities.clear();
                }
            });
        });
        let comm_counts = self.doc.community_counts();
        for (cid, count) in comm_counts {
            let mut shown = !self.hidden_communities.contains(&cid);
            ui.horizontal(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
                ui.painter()
                    .circle_filled(dot_r.center(), 4.5, palette.community_color(cid));
                if ui
                    .checkbox(&mut shown, format!("C{cid}  ({count})"))
                    .changed()
                {
                    if shown {
                        self.hidden_communities.remove(&cid);
                    } else {
                        self.hidden_communities.insert(cid);
                    }
                }
            });
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Node Types").strong().size(12.0));
        let nt_counts = self.doc.node_type_counts();
        for (nt, count) in nt_counts {
            let mut shown = !self.hidden_node_types.contains(&nt);
            ui.horizontal(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
                ui.painter()
                    .circle_filled(dot_r.center(), 4.0, palette.node_type_color(&nt));
                if ui
                    .checkbox(&mut shown, format!("{nt}  ({count})"))
                    .changed()
                {
                    if shown {
                        self.hidden_node_types.remove(&nt);
                    } else {
                        self.hidden_node_types.insert(nt);
                    }
                }
            });
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Edge Types").strong().size(12.0));
        let et_counts = self.doc.edge_type_counts();
        for (et, count) in et_counts {
            let mut shown = !self.hidden_edge_types.contains(&et);
            if ui
                .checkbox(&mut shown, format!("{et}  ({count})"))
                .changed()
            {
                if shown {
                    self.hidden_edge_types.remove(&et);
                } else {
                    self.hidden_edge_types.insert(et);
                }
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.collapsing("Live Scan Options", |ui| {
            ui.label(
                RichText::new("Resolvers (CSV)")
                    .size(11.0)
                    .color(palette.muted),
            );
            ui.text_edit_singleline(&mut self.resolvers_input);
            ui.label(
                RichText::new("Authorized Sinkhole IPs")
                    .size(11.0)
                    .color(palette.muted),
            );
            ui.text_edit_singleline(&mut self.sinkholes_input);
        });
    }

    fn draw_layout_tab(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        ui.label(RichText::new("Layout Algorithm").strong().size(12.0));
        ui.add_space(2.0);
        for mode in LayoutMode::ALL {
            let selected = self.layout.mode == mode;
            if ui.selectable_label(selected, mode.label()).clicked() {
                self.layout.apply_mode(&self.doc, mode);
                self.physics_enabled = mode == LayoutMode::ForceDirected;
                self.needs_fit = true;
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Color Nodes By").strong().size(12.0));
        for cb in ColorBy::ALL {
            if ui
                .selectable_label(self.color_by == cb, cb.label())
                .clicked()
            {
                self.color_by = cb;
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Physics & View").strong().size(12.0));
        if ui
            .checkbox(&mut self.physics_enabled, "Force simulation (Space)")
            .changed()
            && self.physics_enabled
        {
            self.layout.mode = LayoutMode::ForceDirected;
            self.layout.reheat();
        }
        ui.horizontal(|ui| {
            if ui.button("Reheat").clicked() {
                self.physics_enabled = true;
                self.layout.mode = LayoutMode::ForceDirected;
                self.layout.reheat();
            }
            if ui.button("Unpin All").clicked() {
                self.layout.unpin_all();
                self.layout.reheat();
            }
            if ui.button("Fit").clicked() {
                self.needs_fit = true;
            }
        });

        ui.add_space(4.0);
        ui.label(RichText::new("Repulsion").size(11.0).color(palette.muted));
        if ui
            .add(
                egui::Slider::new(&mut self.layout.params.repulsion, 10_000.0..=350_000.0)
                    .show_value(true),
            )
            .changed()
        {
            self.layout.reheat();
        }
        ui.label(
            RichText::new("Spring Length")
                .size(11.0)
                .color(palette.muted),
        );
        if ui
            .add(
                egui::Slider::new(&mut self.layout.params.spring_len, 40.0..=280.0)
                    .show_value(true),
            )
            .changed()
        {
            self.layout.reheat();
        }
        ui.label(RichText::new("Gravity").size(11.0).color(palette.muted));
        if ui
            .add(egui::Slider::new(&mut self.layout.params.gravity, 0.0..=0.12).show_value(true))
            .changed()
        {
            self.layout.reheat();
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Rendering").strong().size(12.0));
        ui.checkbox(&mut self.canvas.show_labels, "Show node labels");
        ui.checkbox(&mut self.canvas.show_edge_labels, "Show edge labels");
        ui.checkbox(&mut self.canvas.curved_edges, "Curved Bezier edges");
        ui.checkbox(&mut self.canvas.show_grid, "Subtle dot grid");
    }

    fn draw_right_panel(&mut self, ctx: &egui::Context, palette: &Palette) {
        if !self.show_right {
            return;
        }
        egui::SidePanel::right("right_panel")
            .default_width(292.0)
            .min_width(240.0)
            .max_width(420.0)
            .frame(
                egui::Frame::none()
                    .fill(palette.panel_bg)
                    .inner_margin(egui::Margin::same(10.0))
                    .stroke(Stroke::new(1.0_f32, palette.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.right_tab, RightTab::Inspector, "Inspector");
                    ui.selectable_value(&mut self.right_tab, RightTab::Analytics, "Analytics");
                    ui.selectable_value(&mut self.right_tab, RightTab::Path, "Path");
                    ui.selectable_value(&mut self.right_tab, RightTab::Lab, "Lab");
                });
                ui.separator();

                egui::ScrollArea::vertical().show(ui, |ui| match self.right_tab {
                    RightTab::Inspector => self.draw_inspector_tab(ui, palette),
                    RightTab::Analytics => self.draw_analytics_tab(ui, palette),
                    RightTab::Path => self.draw_path_tab(ui, palette),
                    RightTab::Lab => self.draw_lab_tab(ui, palette),
                });
            });
    }

    fn draw_inspector_tab(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        let Some(sel) = self.selected.filter(|&id| id < self.doc.nodes.len()) else {
            ui.label(
                RichText::new("Click any node on the canvas or table to inspect its attributes and 1-hop neighborhood.")
                    .color(palette.muted)
                    .size(12.0),
            );
            return;
        };
        let n = self.doc.nodes[sel].clone();
        let max_pr = self.doc.max_pagerank().max(1e-6);

        ui.horizontal(|ui| {
            let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(12.0), egui::Sense::hover());
            ui.painter()
                .circle_filled(dot_r.center(), 5.5, palette.node_type_color(&n.node_type));
            ui.label(
                RichText::new(&n.node_type)
                    .monospace()
                    .size(11.5)
                    .color(palette.muted),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let stage = n.epistemic_stage();
                let scol = match stage {
                    "ANOMALY" => palette.risk,
                    "REVIEW" => palette.warn,
                    "BENIGN HUB" => palette.ok,
                    _ => palette.muted,
                };
                ui.label(RichText::new(stage).monospace().size(10.5).color(scol));
            });
        });

        ui.add_space(2.0);
        ui.label(
            RichText::new(&n.label)
                .strong()
                .size(14.0)
                .color(palette.text),
        );
        if n.label != n.key {
            ui.label(
                RichText::new(&n.key)
                    .monospace()
                    .size(11.0)
                    .color(palette.muted),
            );
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.small_button("Copy key").clicked() {
                ui.output_mut(|o| o.copied_text = n.key.clone());
                self.set_status(format!("Copied '{}'.", n.key), false);
            }
            let mut is_pinned = self.layout.pinned.get(sel).copied().unwrap_or(false);
            if ui.checkbox(&mut is_pinned, "Pinned").changed() {
                if let Some(p) = self.layout.pinned.get_mut(sel) {
                    *p = is_pinned;
                }
            }
            if ui.small_button("Center").clicked() {
                if let Some(&pos) = self.layout.positions.get(sel) {
                    self.canvas.center_on(pos, self.canvas.zoom.max(1.1));
                }
            }
        });
        ui.horizontal(|ui| {
            let ego_1 = self.ego_filter == Some((sel, 1));
            let ego_2 = self.ego_filter == Some((sel, 2));
            if ui.selectable_label(ego_1, "1-hop ego").clicked() {
                self.ego_filter = if ego_1 { None } else { Some((sel, 1)) };
                self.needs_fit = true;
            }
            if ui.selectable_label(ego_2, "2-hop ego").clicked() {
                self.ego_filter = if ego_2 { None } else { Some((sel, 2)) };
                self.needs_fit = true;
            }
            if self.ego_filter.is_some() && ui.small_button("Clear ego").clicked() {
                self.ego_filter = None;
                self.needs_fit = true;
            }
        });

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Centrality & Risk").strong().size(12.0));
        self.metric_bar(ui, "PageRank", n.pagerank, max_pr, palette.accent, palette);
        self.metric_bar(ui, "HITS Hub", n.hits_hub, 1.0, palette.series[4], palette);
        self.metric_bar(
            ui,
            "HITS Auth",
            n.hits_auth,
            1.0,
            palette.series[7],
            palette,
        );
        self.metric_bar(ui, "LBP Risk", n.lbp_risk, 1.0, palette.risk, palette);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Community: C{}", n.community))
                    .monospace()
                    .size(11.0),
            );
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "Deg: {} ({} in / {} out)",
                    n.total_degree(),
                    n.degree_in,
                    n.degree_out
                ))
                .monospace()
                .size(11.0),
            );
        });

        if !n.meta.is_empty() || n.url.is_some() {
            ui.add_space(8.0);
            ui.separator();
            ui.label(RichText::new("Metadata").strong().size(12.0));
            for (k, v) in &n.meta {
                ui.label(
                    RichText::new(format!("{k}: {v}"))
                        .size(11.5)
                        .color(palette.text),
                );
            }
            if let Some(ref url) = n.url {
                if is_safe_external_url(url) {
                    ui.hyperlink_to(RichText::new(url).size(11.0).color(palette.accent), url);
                } else {
                    ui.label(
                        RichText::new(format!("[blocked non-https link] {url}"))
                            .size(10.5)
                            .color(palette.muted),
                    );
                }
            }
        }

        ui.add_space(8.0);
        ui.separator();
        let neighbors = self.doc.neighbors(sel);
        let mut seen = BTreeSet::new();
        let unique_nb: Vec<(usize, &str, String)> = neighbors
            .into_iter()
            .filter(|(nid, _, et)| seen.insert((*nid, *et)))
            .map(|(nid, dir, et)| (nid, dir, et.to_string()))
            .collect();

        ui.label(
            RichText::new(format!("Neighbors ({})", unique_nb.len()))
                .strong()
                .size(12.0),
        );
        for (nid, dir, et) in unique_nb.into_iter().take(40) {
            let nk = self.doc.nodes[nid].key.clone();
            let arrow = if dir == "out" { "->" } else { "<-" };
            if ui
                .selectable_label(
                    false,
                    RichText::new(format!("{arrow} [{et}] {nk}"))
                        .monospace()
                        .size(11.0),
                )
                .clicked()
            {
                self.selected = Some(nid);
                if let Some(&pos) = self.layout.positions.get(nid) {
                    self.canvas.center_on(pos, self.canvas.zoom.max(1.0));
                }
            }
        }
    }

    fn metric_bar(
        &self,
        ui: &mut egui::Ui,
        label: &str,
        value: f64,
        max_val: f64,
        color: Color32,
        palette: &Palette,
    ) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(label).size(11.0).color(palette.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("{value:.4}")).monospace().size(11.0));
            });
        });
        let frac = if max_val > 0.0 {
            (value / max_val).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        let (r, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 5.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(r, Rounding::same(2.0), palette.raised_bg);
        let fill_r = egui::Rect::from_min_size(r.min, Vec2::new(r.width() * frac, r.height()));
        ui.painter().rect_filled(fill_r, Rounding::same(2.0), color);
        ui.add_space(3.0);
    }

    fn draw_analytics_tab(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        let (u_ip, u_sn, disp) = analytics::fast_flux_summary(&self.doc);
        ui.label(RichText::new("Structure Summary").strong().size(12.0));
        egui::Grid::new("analytics_grid")
            .num_columns(2)
            .spacing([14.0, 4.0])
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Modularity Q")
                        .color(palette.muted)
                        .size(11.5),
                );
                ui.label(
                    RichText::new(format!("{:.4}", self.summary.modularity))
                        .monospace()
                        .size(11.5),
                );
                ui.end_row();
                ui.label(RichText::new("Communities").color(palette.muted).size(11.5));
                ui.label(
                    RichText::new(format!("{}", self.summary.communities))
                        .monospace()
                        .size(11.5),
                );
                ui.end_row();
                ui.label(RichText::new("Components").color(palette.muted).size(11.5));
                ui.label(
                    RichText::new(format!("{}", self.summary.components))
                        .monospace()
                        .size(11.5),
                );
                ui.end_row();
                ui.label(RichText::new("Density").color(palette.muted).size(11.5));
                ui.label(
                    RichText::new(format!("{:.4}", self.summary.density))
                        .monospace()
                        .size(11.5),
                );
                ui.end_row();
                ui.label(
                    RichText::new("Avg / Max Degree")
                        .color(palette.muted)
                        .size(11.5),
                );
                ui.label(
                    RichText::new(format!(
                        "{:.2} / {}",
                        self.summary.avg_degree, self.summary.max_degree
                    ))
                    .monospace()
                    .size(11.5),
                );
                ui.end_row();
                ui.label(
                    RichText::new("IPv4 / /24 / Disp.")
                        .color(palette.muted)
                        .size(11.5),
                );
                ui.label(
                    RichText::new(format!("{u_ip} / {u_sn} / {disp:.2}"))
                        .monospace()
                        .size(11.5),
                );
                ui.end_row();
                ui.label(
                    RichText::new("Benign Hubs / Max Risk")
                        .color(palette.muted)
                        .size(11.5),
                );
                ui.label(
                    RichText::new(format!(
                        "{} / {:.3}",
                        self.doc.benign_hub_count(),
                        self.doc.max_lbp_risk()
                    ))
                    .monospace()
                    .size(11.5),
                );
                ui.end_row();
            });

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Recompute in Rust").strong().size(12.0));
        ui.label(
            RichText::new(format!(
                "Louvain Resolution: {:.2}",
                self.louvain_resolution
            ))
            .size(11.0)
            .color(palette.muted),
        );
        ui.add(egui::Slider::new(&mut self.louvain_resolution, 0.2..=2.5).show_value(false));
        ui.label(
            RichText::new(format!("LBP Damping: {:.2}", self.lbp_damping))
                .size(11.0)
                .color(palette.muted),
        );
        ui.add(egui::Slider::new(&mut self.lbp_damping, 0.1..=0.95).show_value(false));
        ui.checkbox(
            &mut self.anti_minta_guard,
            "Anti-MintA multi-relation guard",
        );
        if ui.button("Recompute Analytics").clicked() {
            self.summary = analytics::recompute_all(
                &mut self.doc,
                self.louvain_resolution,
                self.lbp_damping,
                self.anti_minta_guard,
            );
            self.set_status(
                format!(
                    "Recomputed PageRank, HITS, Louvain (Q={:.4}, {} comms), and LBP.",
                    self.summary.modularity, self.summary.communities
                ),
                false,
            );
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Top PageRank Nodes").strong().size(12.0));
        let mut ranked: Vec<(usize, f64, String)> = self
            .doc
            .nodes
            .iter()
            .map(|n| (n.id, n.pagerank, n.key.clone()))
            .collect();
        ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        for (id, score, key) in ranked.into_iter().take(6) {
            if ui
                .selectable_label(
                    self.selected == Some(id),
                    RichText::new(format!("{score:.4}  {key}"))
                        .monospace()
                        .size(11.0),
                )
                .clicked()
            {
                self.selected = Some(id);
                if let Some(&pos) = self.layout.positions.get(id) {
                    self.canvas.center_on(pos, self.canvas.zoom.max(1.0));
                }
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(
            RichText::new("Quick WhiteDNS CLI Probes")
                .strong()
                .size(12.0),
        );
        let probes = [
            "summary",
            "intel",
            "poison",
            "dnssec-path",
            "deep",
            "oracle-check",
            "fabric-check",
            "route-check",
            "audit",
            "security",
            "scale",
            "traffic",
            "dga",
            "homograph",
            "pqc-dnssec",
            "tda-demo",
            "auto-check",
            "drift-check",
            "faults",
            "controls",
            "trace",
            "report",
        ];
        ui.add_enabled_ui(!self.runner.busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                for cmd in probes {
                    if ui.small_button(cmd).clicked() {
                        let target = self.domain_input.trim().to_string();
                        match self.runner.spawn_domain_command(cmd, target.clone()) {
                            Ok(()) => {
                                self.set_status(format!("Running {cmd} on {target}..."), false)
                            }
                            Err(e) => self.set_status(e, true),
                        }
                    }
                }
            });
        });
    }

    fn draw_lab_tab(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        let has_clab = command_exists("containerlab");
        let has_docker = command_exists("docker");
        let dhost = detect_docker_host();
        let repo_root = detect_repo_root();

        ui.label(RichText::new("Containerlab & SR Linux").strong().size(12.0));
        egui::Grid::new("lab_env_grid")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(
                    RichText::new("whitedns CLI")
                        .size(11.0)
                        .color(palette.muted),
                );
                let bin_txt = if self.binary_path.is_some() {
                    "ready"
                } else {
                    "missing"
                };
                ui.label(RichText::new(bin_txt).monospace().size(11.0));
                ui.end_row();
                ui.label(
                    RichText::new("containerlab")
                        .size(11.0)
                        .color(palette.muted),
                );
                ui.label(
                    RichText::new(if has_clab { "installed" } else { "not found" })
                        .monospace()
                        .size(11.0),
                );
                ui.end_row();
                ui.label(RichText::new("docker").size(11.0).color(palette.muted));
                ui.label(
                    RichText::new(if has_docker { "installed" } else { "not found" })
                        .monospace()
                        .size(11.0),
                );
                ui.end_row();
                ui.label(RichText::new("DOCKER_HOST").size(11.0).color(palette.muted));
                let dh_label = dhost
                    .as_deref()
                    .map(|s| s.strip_prefix("unix:///run/").unwrap_or(s))
                    .unwrap_or("missing");
                ui.label(RichText::new(dh_label).monospace().size(10.5).color(
                    if dhost.is_some() {
                        palette.ok
                    } else {
                        palette.warn
                    },
                ));
                ui.end_row();
                ui.label(
                    RichText::new("SR Linux image")
                        .size(11.0)
                        .color(palette.muted),
                );
                ui.label(RichText::new("srlinux:25.3.3").monospace().size(11.0));
                ui.end_row();
                ui.label(
                    RichText::new("Isolated range")
                        .size(11.0)
                        .color(palette.muted),
                );
                ui.label(RichText::new("172.31.250-254/24").monospace().size(11.0));
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.separator();
        ui.label(
            RichText::new("Auto-Generate Network Graph")
                .strong()
                .size(12.0),
        );
        egui::ComboBox::from_label("Source")
            .width(175.0)
            .selected_text(match self.clab_source.as_str() {
                "all_live" => "All Labs + Live Clab",
                "all" => "All WhiteDNS Labs",
                "fabric" => "SR Linux Fabric",
                "dns" => "DNS Attack Lab",
                "soar" => "SOAR Loop Lab",
                "base" => "Base Clab Lab",
                "live" => "Live Clab Only",
                _ => "All Labs + Live Clab",
            })
            .show_ui(ui, |ui| {
                for (val, lbl) in [
                    ("all_live", "All Labs + Live Clab"),
                    ("all", "All WhiteDNS Labs"),
                    ("fabric", "SR Linux Fabric"),
                    ("dns", "DNS Attack Lab"),
                    ("soar", "SOAR Loop Lab"),
                    ("base", "Base Clab Lab"),
                    ("live", "Live Clab Only"),
                ] {
                    ui.selectable_value(&mut self.clab_source, val.to_string(), lbl);
                }
            });
        ui.horizontal(|ui| {
            for (val, lbl) in [("all", "All"), ("review", "Review"), ("high", "High")] {
                ui.selectable_value(&mut self.clab_risk_level, val.to_string(), lbl);
            }
            ui.checkbox(&mut self.clab_exclude_benign, "No benign");
        });
        ui.add_enabled_ui(!self.runner.busy, |ui| {
            if ui.button("Generate & Load Graph").clicked() {
                let src = self.clab_source.clone();
                let lvl = self.clab_risk_level.clone();
                let ex = self.clab_exclude_benign;
                match self.runner.spawn_clab_graph(&src, self.min_risk, &lvl, ex) {
                    Ok(()) => {
                        self.set_status(format!("Generating {src} graph (risk={lvl})..."), false)
                    }
                    Err(e) => self.set_status(e, true),
                }
            }
        });

        let (mut hi, mut rev, mut low) = (0usize, 0usize, 0usize);
        for n in &self.doc.nodes {
            if n.lbp_risk >= 0.70 || n.prior_risk >= 0.70 {
                hi += 1;
            } else if n.lbp_risk >= 0.40 || n.prior_risk >= 0.40 {
                rev += 1;
            } else {
                low += 1;
            }
        }
        ui.label(
            RichText::new(format!(
                "Active graph risk: high={hi}  review={rev}  low={low}"
            ))
            .monospace()
            .size(10.5)
            .color(if hi > 0 { palette.risk } else { palette.muted }),
        );

        ui.add_space(6.0);
        ui.separator();
        ui.label(RichText::new("Integrated Checks").strong().size(12.0));
        ui.add_enabled_ui(!self.runner.busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                let target = self.domain_input.trim().to_string();
                if ui.small_button("Oracle Check").clicked() {
                    match self
                        .runner
                        .spawn_domain_command("oracle-check", target.clone())
                    {
                        Ok(()) => {
                            self.set_status(format!("Running oracle-check on {target}..."), false)
                        }
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("Fabric Check").clicked() {
                    match self.runner.spawn_lab_action("clab_graph_hint") {
                        Ok(()) => self.set_status("Running 15-module fabric-check...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("Route Check").clicked() {
                    match self
                        .runner
                        .spawn_domain_command("route-check", String::new())
                    {
                        Ok(()) => self.set_status("Running RouteGuard BGP checks...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("Policy Verify").clicked() {
                    match self.runner.spawn_lab_action("policy_check") {
                        Ok(()) => self.set_status("Verifying SR Linux cpm-filter ACL...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("Policer Calc").clicked() {
                    match self.runner.spawn_lab_action("policer_calc") {
                        Ok(()) => self.set_status("Sizing M/M/1/K policer...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("DNS Oracle Fixt.").clicked() {
                    match self.runner.spawn_lab_action("oracle_fixture") {
                        Ok(()) => self.set_status("Checking paired DNSSEC fixture...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("SOAR Dry-Run").clicked() {
                    match self.runner.spawn_lab_action("soar_dry_run") {
                        Ok(()) => self.set_status("Running SOAR responder dry-run...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("Clab Inspect").clicked() {
                    match self.runner.spawn_lab_action("clab_inspect") {
                        Ok(()) => self.set_status("Inspecting running Containerlab labs...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
                if ui.small_button("Docker Images").clicked() {
                    match self.runner.spawn_lab_action("docker_status") {
                        Ok(()) => self.set_status("Listing cached Docker images...", false),
                        Err(e) => self.set_status(e, true),
                    }
                }
            });
        });

        ui.add_space(6.0);
        ui.separator();
        ui.label(
            RichText::new("Topologies (Zero Nexyora Overlap)")
                .strong()
                .size(12.0),
        );
        for (name, path, net) in [
            ("Base Compose", "docker-compose.yml", "172.31.251.0/24"),
            ("Base Clab", "labs/lab.clab.yml", "172.31.250.0/24"),
            ("DNS Attack", "labs/dns/dns.clab.yml", "172.31.252.0/24"),
            (
                "SR Linux Fabric",
                "labs/fabric/fabric.clab.yml",
                "172.31.253.0/24",
            ),
            ("SOAR Loop", "labs/soar/soar.clab.yml", "172.31.254.0/24"),
        ] {
            ui.label(
                RichText::new(format!("{name}: {path}"))
                    .monospace()
                    .size(10.5),
            );
            ui.label(
                RichText::new(format!("  subnet {net}"))
                    .monospace()
                    .size(10.0)
                    .color(palette.muted),
            );
        }

        ui.add_space(6.0);
        ui.separator();
        ui.label(RichText::new("Research & Math Modules").strong().size(12.0));
        ui.label(
            RichText::new("docs/labs/ : 104 arXiv papers (emulation, telemetry, control)")
                .size(10.5)
                .color(palette.muted),
        );
        ui.label(
            RichText::new("docs/research/ : 111 arXiv papers (KG, DNSSEC, DGA, ops)")
                .size(10.5)
                .color(palette.muted),
        );
        ui.add_space(3.0);
        for mod_line in [
            "TwinChecks · RouteGuard · DnsOracle · ChaosGate",
            "SketchPack · ChangeDetect · TransportMetrics",
            "NetCalculus · SpectralGraph · FabricMath",
            "StabilityCtrl · PolicyVerify · BanditProbe",
            "BayesDefense · TemporalTda · LabBridge",
        ] {
            ui.label(RichText::new(mod_line).monospace().size(10.0));
        }
        if let Some(root) = repo_root {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Repo: {}", root.display()))
                    .monospace()
                    .size(10.0)
                    .color(palette.muted),
            );
        }
        ui.add_space(4.0);
        if ui.small_button("Copy full lab run command").clicked() {
            let cmd = format!(
                "./labs/fabric/scripts/run-all.sh {}",
                self.domain_input.trim()
            );
            ui.output_mut(|o| o.copied_text = cmd.clone());
            self.set_status(format!("Copied: {cmd}"), false);
        }
    }

    fn draw_path_tab(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        ui.label(
            RichText::new(
                "Trace undirected shortest path (or Shift+Click a second node on the canvas).",
            )
            .size(11.5)
            .color(palette.muted),
        );
        ui.add_space(6.0);

        let src_label = self
            .path_src
            .and_then(|i| self.doc.nodes.get(i))
            .map(|n| n.key.as_str())
            .unwrap_or("(none)");
        egui::ComboBox::from_label("Source")
            .width(190.0)
            .selected_text(src_label)
            .show_ui(ui, |ui| {
                for n in &self.doc.nodes {
                    ui.selectable_value(&mut self.path_src, Some(n.id), &n.key);
                }
            });

        let dst_label = self
            .path_dst
            .and_then(|i| self.doc.nodes.get(i))
            .map(|n| n.key.as_str())
            .unwrap_or("(none)");
        egui::ComboBox::from_label("Target")
            .width(190.0)
            .selected_text(dst_label)
            .show_ui(ui, |ui| {
                for n in &self.doc.nodes {
                    ui.selectable_value(&mut self.path_dst, Some(n.id), &n.key);
                }
            });

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("Find Path").clicked() {
                if let (Some(s), Some(d)) = (self.path_src, self.path_dst) {
                    if let Some(p) = analytics::shortest_path_bfs(&self.doc, s, d) {
                        self.set_status(
                            format!("Path found: {} hops.", p.len().saturating_sub(1)),
                            false,
                        );
                        self.active_path = p;
                    } else {
                        self.active_path.clear();
                        self.set_status("No path exists between selected nodes.", true);
                    }
                }
            }
            if ui.button("Clear").clicked() {
                self.active_path.clear();
            }
        });

        if !self.active_path.is_empty() {
            ui.add_space(8.0);
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "Route ({} hops)",
                    self.active_path.len().saturating_sub(1)
                ))
                .strong()
                .size(12.0),
            );
            for (i, &nid) in self.active_path.iter().enumerate() {
                if let Some(n) = self.doc.nodes.get(nid) {
                    if i > 0 {
                        ui.label(
                            RichText::new("  |")
                                .monospace()
                                .size(11.0)
                                .color(palette.path_highlight),
                        );
                    }
                    if ui
                        .selectable_label(
                            self.selected == Some(nid),
                            RichText::new(format!("{}. [{}] {}", i, n.node_type, n.key))
                                .monospace()
                                .size(11.0),
                        )
                        .clicked()
                    {
                        self.selected = Some(nid);
                    }
                }
            }
        }
    }

    fn draw_bottom_panel(&mut self, ctx: &egui::Context, palette: &Palette, vis_n: &[bool]) {
        if !self.show_bottom {
            return;
        }
        egui::TopBottomPanel::bottom("bottom_panel")
            .resizable(true)
            .default_height(190.0)
            .min_height(110.0)
            .max_height(380.0)
            .frame(
                egui::Frame::none()
                    .fill(palette.panel_bg)
                    .inner_margin(egui::Margin::same(8.0))
                    .stroke(Stroke::new(1.0_f32, palette.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.bottom_tab,
                        BottomTab::Nodes,
                        format!("Nodes ({})", self.doc.nodes.len()),
                    );
                    ui.selectable_value(
                        &mut self.bottom_tab,
                        BottomTab::Edges,
                        format!("Edges ({})", self.doc.edges.len()),
                    );
                    ui.selectable_value(
                        &mut self.bottom_tab,
                        BottomTab::Console,
                        format!("Console ({})", self.console_log.len()),
                    );
                    if self.bottom_tab == BottomTab::Edges {
                        ui.separator();
                        ui.add(
                            egui::TextEdit::singleline(&mut self.edge_search)
                                .hint_text("Filter edges...")
                                .desired_width(180.0),
                        );
                    }
                    if self.bottom_tab == BottomTab::Console {
                        ui.separator();
                        ui.add(
                            egui::TextEdit::singleline(&mut self.console_filter)
                                .hint_text("Filter console...")
                                .desired_width(160.0),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Clear").clicked() {
                                self.console_log.clear();
                            }
                            if ui.small_button("Copy All").clicked() {
                                ui.output_mut(|o| o.copied_text = self.console_log.join("\n"));
                                self.set_status("Copied console output to clipboard.", false);
                            }
                        });
                    }
                });
                ui.separator();

                match self.bottom_tab {
                    BottomTab::Nodes => self.draw_nodes_table(ui, palette, vis_n),
                    BottomTab::Edges => self.draw_edges_table(ui, palette),
                    BottomTab::Console => self.draw_console(ui, palette),
                }
            });
    }

    fn draw_nodes_table(&mut self, ui: &mut egui::Ui, palette: &Palette, vis_n: &[bool]) {
        let mut indices: Vec<usize> = (0..self.doc.nodes.len())
            .filter(|&i| vis_n.get(i).copied().unwrap_or(false))
            .collect();
        let asc = self.sort_asc;
        let col = self.sort_col;
        indices.sort_by(|&a, &b| {
            let na = &self.doc.nodes[a];
            let nb = &self.doc.nodes[b];
            let ord = match col {
                SortCol::Id => na.id.cmp(&nb.id),
                SortCol::Key => na.key.cmp(&nb.key),
                SortCol::Type => na.node_type.cmp(&nb.node_type),
                SortCol::Community => na.community.cmp(&nb.community),
                SortCol::PageRank => na
                    .pagerank
                    .partial_cmp(&nb.pagerank)
                    .unwrap_or(std::cmp::Ordering::Equal),
                SortCol::Risk => na
                    .lbp_risk
                    .partial_cmp(&nb.lbp_risk)
                    .unwrap_or(std::cmp::Ordering::Equal),
                SortCol::Degree => na.total_degree().cmp(&nb.total_degree()),
            };
            if asc {
                ord
            } else {
                ord.reverse()
            }
        });

        let mut header = |ui: &mut egui::Ui, label: &str, sc: SortCol| {
            let active = self.sort_col == sc;
            let text = if active {
                format!("{label} {}", if self.sort_asc { "^" } else { "v" })
            } else {
                label.to_string()
            };
            if ui
                .button(RichText::new(text).size(11.0).color(if active {
                    palette.accent
                } else {
                    palette.muted
                }))
                .clicked()
            {
                if self.sort_col == sc {
                    self.sort_asc = !self.sort_asc;
                } else {
                    self.sort_col = sc;
                    self.sort_asc = sc == SortCol::Id || sc == SortCol::Key || sc == SortCol::Type;
                }
            }
        };

        egui::ScrollArea::both()
            .id_salt("nodes_scroll")
            .show(ui, |ui| {
                egui::Grid::new("nodes_table")
                    .striped(true)
                    .min_col_width(56.0)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        header(ui, "ID", SortCol::Id);
                        header(ui, "Type", SortCol::Type);
                        header(ui, "Key", SortCol::Key);
                        header(ui, "Comm", SortCol::Community);
                        header(ui, "PageRank", SortCol::PageRank);
                        header(ui, "LBP Risk", SortCol::Risk);
                        header(ui, "Degree", SortCol::Degree);
                        ui.end_row();

                        for idx in indices {
                            let n = &self.doc.nodes[idx];
                            let sel = self.selected == Some(idx);
                            if ui
                                .selectable_label(
                                    sel,
                                    RichText::new(format!("#{}", n.id)).monospace().size(11.0),
                                )
                                .clicked()
                            {
                                self.selected = Some(idx);
                                if let Some(&pos) = self.layout.positions.get(idx) {
                                    self.canvas.center_on(pos, self.canvas.zoom.max(1.0));
                                }
                            }
                            ui.label(
                                RichText::new(&n.node_type)
                                    .monospace()
                                    .size(11.0)
                                    .color(palette.node_type_color(&n.node_type)),
                            );
                            if ui
                                .selectable_label(sel, RichText::new(&n.key).monospace().size(11.0))
                                .clicked()
                            {
                                self.selected = Some(idx);
                                if let Some(&pos) = self.layout.positions.get(idx) {
                                    self.canvas.center_on(pos, self.canvas.zoom.max(1.0));
                                }
                            }
                            ui.label(
                                RichText::new(format!("C{}", n.community))
                                    .monospace()
                                    .size(11.0)
                                    .color(palette.community_color(n.community)),
                            );
                            ui.label(
                                RichText::new(format!("{:.4}", n.pagerank))
                                    .monospace()
                                    .size(11.0),
                            );
                            ui.label(
                                RichText::new(format!("{:.3}", n.lbp_risk))
                                    .monospace()
                                    .size(11.0)
                                    .color(if n.lbp_risk >= 0.5 {
                                        palette.risk
                                    } else {
                                        palette.ok
                                    }),
                            );
                            ui.label(
                                RichText::new(format!("{}", n.total_degree()))
                                    .monospace()
                                    .size(11.0),
                            );
                            ui.end_row();
                        }
                    });
            });
    }

    fn draw_edges_table(&self, ui: &mut egui::Ui, palette: &Palette) {
        let q = self.edge_search.trim().to_lowercase();
        egui::ScrollArea::both()
            .id_salt("edges_scroll")
            .show(ui, |ui| {
                egui::Grid::new("edges_table")
                    .striped(true)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        for h in [
                            "#",
                            "Source",
                            "Relation",
                            "Target",
                            "Eff. Weight",
                            "Source / Note",
                        ] {
                            ui.label(RichText::new(h).size(11.0).color(palette.muted));
                        }
                        ui.end_row();

                        let mut shown = 0usize;
                        for (i, e) in self.doc.edges.iter().enumerate() {
                            let sk = self
                                .doc
                                .nodes
                                .get(e.src)
                                .map(|n| n.key.as_str())
                                .unwrap_or("?");
                            let dk = self
                                .doc
                                .nodes
                                .get(e.dst)
                                .map(|n| n.key.as_str())
                                .unwrap_or("?");
                            if !q.is_empty()
                                && !sk.to_lowercase().contains(&q)
                                && !dk.to_lowercase().contains(&q)
                                && !e.edge_type.to_lowercase().contains(&q)
                                && !e.source.to_lowercase().contains(&q)
                            {
                                continue;
                            }
                            shown += 1;
                            if shown > 300 {
                                break;
                            }
                            ui.label(
                                RichText::new(format!("{}", i + 1))
                                    .monospace()
                                    .size(11.0)
                                    .color(palette.muted),
                            );
                            ui.label(RichText::new(sk).monospace().size(11.0));
                            ui.label(
                                RichText::new(&e.edge_type)
                                    .monospace()
                                    .size(11.0)
                                    .color(palette.accent),
                            );
                            ui.label(RichText::new(dk).monospace().size(11.0));
                            ui.label(
                                RichText::new(format!("{:.4}", e.effective_weight))
                                    .monospace()
                                    .size(11.0),
                            );
                            let extra = if e.note.is_empty() {
                                &e.source
                            } else {
                                &e.note
                            };
                            ui.label(
                                RichText::new(extra)
                                    .monospace()
                                    .size(10.5)
                                    .color(palette.muted),
                            );
                            ui.end_row();
                        }
                    });
            });
    }

    fn draw_console(&self, ui: &mut egui::Ui, palette: &Palette) {
        let q = self.console_filter.trim().to_lowercase();
        egui::ScrollArea::both()
            .id_salt("console_scroll")
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &self.console_log {
                    if !q.is_empty() && !line.to_lowercase().contains(&q) {
                        continue;
                    }
                    ui.label(
                        RichText::new(line)
                            .monospace()
                            .size(11.0)
                            .color(palette.text),
                    );
                }
            });
    }

    fn draw_io_modal(&mut self, ctx: &egui::Context) {
        let Some(kind) = self.io_dialog else {
            return;
        };
        let title = match kind {
            IoDialogKind::OpenJson => "Open Graph JSON",
            IoDialogKind::ExportSvg => "Export Vector SVG",
            IoDialogKind::ExportJson => "Export Full Graph JSON",
            IoDialogKind::ExportNodesCsv => "Export Nodes CSV",
            IoDialogKind::ExportEdgesCsv => "Export Edges CSV",
        };
        let mut open = true;
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label("File path:");
                let resp = ui
                    .add(egui::TextEdit::singleline(&mut self.io_path_input).desired_width(360.0));
                if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.execute_io_dialog();
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Confirm").clicked() {
                        self.execute_io_dialog();
                    }
                    if ui.button("Cancel").clicked() {
                        self.io_dialog = None;
                    }
                });
            });
        if !open {
            self.io_dialog = None;
        }
    }
}

impl eframe::App for WhiteDnsGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let palette = if self.dark_mode {
            Palette::dark()
        } else {
            Palette::light()
        };
        palette.apply_to_egui(ctx);

        self.handle_runner_events();
        self.handle_shortcuts(ctx);

        if self.runner.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        if self.physics_enabled && !self.layout.is_settled() {
            let dt = ctx.input(|i| i.unstable_dt).clamp(0.008, 0.05);
            self.layout.step_force(&self.doc, dt);
            ctx.request_repaint();
        }

        let (vis_n, vis_e) = self.visibility_masks();

        self.draw_top_bar(ctx, &palette);
        self.draw_status_bar(ctx, &palette);
        self.draw_left_panel(ctx, &palette);
        self.draw_right_panel(ctx, &palette);
        self.draw_bottom_panel(ctx, &palette, &vis_n);

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(palette.canvas_bg))
            .show(ctx, |ui| {
                if self.needs_fit {
                    let rect = ui.available_rect_before_wrap();
                    self.canvas.fit_to_rect(&self.layout, &vis_n, rect);
                    self.needs_fit = false;
                }
                let actions = show_graph_canvas(
                    ui,
                    &self.doc,
                    &mut self.layout,
                    &mut self.canvas,
                    &vis_n,
                    &vis_e,
                    self.selected,
                    &self.active_path,
                    &palette,
                    self.color_by,
                    self.physics_enabled,
                );
                self.selected = actions.selected;
                if let Some(target) = actions.shift_clicked {
                    if let Some(src) = self.selected {
                        self.path_src = Some(src);
                        self.path_dst = Some(target);
                        if let Some(p) = analytics::shortest_path_bfs(&self.doc, src, target) {
                            self.set_status(
                                format!("Shortest path: {} hops.", p.len().saturating_sub(1)),
                                false,
                            );
                            self.active_path = p;
                            self.right_tab = RightTab::Path;
                            self.show_right = true;
                        } else {
                            self.active_path.clear();
                            self.set_status("Selected nodes are in disconnected components.", true);
                        }
                    }
                }
                if let Some(dbl) = actions.double_clicked {
                    if let Some(p) = self.layout.pinned.get_mut(dbl) {
                        *p = false;
                    }
                    self.layout.reheat();
                }
            });

        self.draw_io_modal(ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_scheme_validation_allows_https_only() {
        assert!(is_safe_external_url("https://arxiv.org/abs/2310.03202"));
        assert!(is_safe_external_url("https://example.com/path?a=1#frag"));
        assert!(!is_safe_external_url("http://example.com"));
        assert!(!is_safe_external_url("javascript:alert(1)"));
        assert!(!is_safe_external_url("file:///etc/passwd"));
        assert!(!is_safe_external_url("https://"));
        assert!(!is_safe_external_url("https://user@example.com"));
        assert!(!is_safe_external_url("https://example.com/bad\nurl"));
        assert!(!is_safe_external_url(""));
    }

    #[test]
    fn io_path_validation_rejects_unsafe_paths() {
        assert!(validate_io_path("", false).is_err());
        assert!(validate_io_path("foo\0bar.json", false).is_err());
        assert!(validate_io_path("foo\nbar.json", false).is_err());
        assert!(validate_io_path("/nonexistent_dir_xyz/out.json", false).is_err());
        assert!(validate_io_path("/etc/passwd", false).is_err());
        assert!(validate_io_path("graph.json", false).is_ok());
    }
}
