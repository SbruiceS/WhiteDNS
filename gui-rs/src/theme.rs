// Handcrafted analyst workbench palettes (Dark Charcoal & Light Paper Stone).
// Intentionally restrained, utilitarian colors inspired by Wireshark / Gephi / Obsidian:
// color encodes meaning (node type, community, risk), never decoration.

use eframe::egui::{self, Color32, Rounding, Stroke, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorBy {
    Community,
    NodeType,
    PageRank,
    LbpRisk,
}

impl ColorBy {
    pub const ALL: [ColorBy; 4] = [
        ColorBy::Community,
        ColorBy::NodeType,
        ColorBy::PageRank,
        ColorBy::LbpRisk,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ColorBy::Community => "Community",
            ColorBy::NodeType => "Node Type",
            ColorBy::PageRank => "PageRank",
            ColorBy::LbpRisk => "LBP Risk",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Palette {
    pub dark: bool,
    pub canvas_bg: Color32,
    pub canvas_grid: Color32,
    pub panel_bg: Color32,
    pub raised_bg: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub risk: Color32,
    pub edge_default: Color32,
    pub edge_dim: Color32,
    pub path_highlight: Color32,
    pub label_pill: Color32,
    pub series: [Color32; 8],
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            dark: true,
            canvas_bg: Color32::from_rgb(20, 22, 26),
            canvas_grid: Color32::from_rgba_unmultiplied(130, 140, 158, 16),
            panel_bg: Color32::from_rgb(27, 30, 36),
            raised_bg: Color32::from_rgb(35, 39, 47),
            border: Color32::from_rgb(47, 53, 64),
            text: Color32::from_rgb(220, 225, 232),
            muted: Color32::from_rgb(139, 148, 163),
            accent: Color32::from_rgb(78, 143, 217),
            accent_soft: Color32::from_rgba_unmultiplied(78, 143, 217, 38),
            ok: Color32::from_rgb(88, 168, 126),
            warn: Color32::from_rgb(209, 160, 74),
            risk: Color32::from_rgb(204, 98, 86),
            edge_default: Color32::from_rgba_unmultiplied(148, 158, 176, 118),
            edge_dim: Color32::from_rgba_unmultiplied(110, 118, 132, 28),
            path_highlight: Color32::from_rgb(228, 179, 76),
            label_pill: Color32::from_rgba_unmultiplied(20, 22, 26, 218),
            series: [
                Color32::from_rgb(78, 143, 217),  // steel blue
                Color32::from_rgb(92, 168, 132),  // sage green
                Color32::from_rgb(209, 154, 84),  // warm ochre
                Color32::from_rgb(196, 108, 102), // muted terracotta
                Color32::from_rgb(136, 152, 186), // slate blue-grey
                Color32::from_rgb(154, 172, 104), // olive
                Color32::from_rgb(186, 132, 112), // sandstone
                Color32::from_rgb(112, 162, 172), // muted teal
            ],
        }
    }

    pub fn light() -> Self {
        Self {
            dark: false,
            canvas_bg: Color32::from_rgb(245, 246, 248),
            canvas_grid: Color32::from_rgba_unmultiplied(100, 110, 128, 22),
            panel_bg: Color32::from_rgb(255, 255, 255),
            raised_bg: Color32::from_rgb(238, 240, 244),
            border: Color32::from_rgb(214, 220, 229),
            text: Color32::from_rgb(31, 36, 45),
            muted: Color32::from_rgb(92, 102, 118),
            accent: Color32::from_rgb(35, 100, 170),
            accent_soft: Color32::from_rgba_unmultiplied(35, 100, 170, 28),
            ok: Color32::from_rgb(36, 128, 84),
            warn: Color32::from_rgb(174, 116, 24),
            risk: Color32::from_rgb(178, 58, 48),
            edge_default: Color32::from_rgba_unmultiplied(92, 102, 118, 110),
            edge_dim: Color32::from_rgba_unmultiplied(140, 148, 162, 34),
            path_highlight: Color32::from_rgb(196, 122, 18),
            label_pill: Color32::from_rgba_unmultiplied(255, 255, 255, 232),
            series: [
                Color32::from_rgb(35, 100, 170),
                Color32::from_rgb(42, 130, 92),
                Color32::from_rgb(178, 116, 36),
                Color32::from_rgb(172, 68, 62),
                Color32::from_rgb(88, 106, 142),
                Color32::from_rgb(112, 130, 56),
                Color32::from_rgb(148, 92, 72),
                Color32::from_rgb(44, 124, 138),
            ],
        }
    }

    pub fn community_color(&self, c: i32) -> Color32 {
        let idx = (c.max(0) as usize) % self.series.len();
        self.series[idx]
    }

    pub fn node_type_color(&self, t: &str) -> Color32 {
        match t {
            "Domain" | "DnsAuth" => self.series[0],
            "Resolver" | "DnsResolver" => self.series[1],
            "Nameserver" | "SrLinux" => self.series[4],
            "MailExchange" | "Soar" => self.series[2],
            "CnameTarget" | "Router" => self.series[6],
            "IPv4" | "IPv6" | "AnycastVip" => self.series[7],
            "Subnet24" | "AutonomousSystem" | "MgmtSubnet" | "Asn" => self.series[5],
            "Telemetry" => self.ok,
            "Probe" => self.muted,
            "Rule" | "Indicator" | "RogueNode" | "PolicyRule" => self.risk,
            "ArxivPaper" => self.series[0],
            "Module" => self.series[1],
            "ResearchDoc" => self.series[2],
            "Target" => self.series[4],
            _ => self.muted,
        }
    }

    pub fn heat_color(&self, t: f64, is_risk: bool) -> Color32 {
        let t = t.clamp(0.0, 1.0) as f32;
        let (a, b) = if is_risk {
            (self.ok, self.risk)
        } else {
            (self.muted, self.accent)
        };
        let r = (a.r() as f32 + (b.r() as f32 - a.r() as f32) * t) as u8;
        let g = (a.g() as f32 + (b.g() as f32 - a.g() as f32) * t) as u8;
        let bl = (a.b() as f32 + (b.b() as f32 - a.b() as f32) * t) as u8;
        Color32::from_rgb(r, g, bl)
    }

    pub fn apply_to_egui(&self, ctx: &egui::Context) {
        let mut v = if self.dark {
            Visuals::dark()
        } else {
            Visuals::light()
        };
        v.panel_fill = self.panel_bg;
        v.window_fill = self.panel_bg;
        v.extreme_bg_color = self.canvas_bg;
        v.faint_bg_color = self.raised_bg;
        v.code_bg_color = self.raised_bg;
        v.window_rounding = Rounding::same(6.0);
        v.menu_rounding = Rounding::same(5.0);
        v.widgets.noninteractive.bg_fill = self.panel_bg;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.border);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, self.text);
        v.widgets.inactive.bg_fill = self.raised_bg;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border);
        v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, self.text);
        v.widgets.inactive.rounding = Rounding::same(4.0);
        v.widgets.hovered.bg_fill = self.accent_soft;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.accent);
        v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, self.text);
        v.widgets.hovered.rounding = Rounding::same(4.0);
        v.widgets.active.bg_fill = self.accent;
        v.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
        v.widgets.active.rounding = Rounding::same(4.0);
        v.selection.bg_fill = self.accent_soft;
        v.selection.stroke = Stroke::new(1.0_f32, self.accent);
        ctx.set_visuals(v);
    }
}
