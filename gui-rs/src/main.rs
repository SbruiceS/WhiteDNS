// WhiteDNS Graph Intelligence — Native Rust GUI Entrypoint
// Launches an eframe/egui desktop workbench loaded with real embedded DNS
// captures and optional live integration with the `whitedns` C++17 CLI.

mod analytics;
mod app;
mod canvas;
mod export;
mod layout;
mod model;
mod runner;
mod theme;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("WhiteDNS — Graph Intelligence")
            .with_inner_size([1360.0, 840.0])
            .with_min_inner_size([860.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "WhiteDNS — Graph Intelligence",
        options,
        Box::new(|cc| Ok(Box::new(app::WhiteDnsGuiApp::new(cc)))),
    )
}
