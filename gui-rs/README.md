# WhiteDNS Graph Intelligence (Rust GUI)

Native desktop graph workbench for WhiteDNS, built with Rust and `eframe`/`egui` (`glow` backend). Runs on Linux/WSLg, Windows, and macOS with zero WebView runtime and zero shell invocation.

## What it does

- **Ingests all WhiteDNS graph formats:**
  - `whitedns kg-live <domain> --format full-json`
  - `docs/research/knowledge_graph.json` (`whitedns.knowledge_graph.v1`)
- **Ships with 3 real embedded captures** (works offline immediately): `accure.ai`, `azure.ai`, and the 111-paper WhiteDNS Research Knowledge Graph.
- **Interactive 60fps canvas:** pan, cursor-anchored zoom, drag-to-pin (double-click to unpin), hover ego-network highlight, curved Bézier multi-edges with arrowheads and multiplicity badges, and `Shift+Click` shortest-path tracing.
- **5 deterministic layouts:** Hierarchical DNS, Radial Hub, Community Grid, Circular, and stabilized Fruchterman-Reingold force physics.
- **Pure-Rust graph analytics:** weighted PageRank, L2-normalized HITS, Louvain modularity `Q`, damped LBP risk propagation with the anti-*MintA* multi-relation guard, BFS shortest path, connected components, and fast-flux `/24` dispersion.
- **Live WhiteDNS CLI integration:** scans any valid RFC 1035 domain on a background thread via direct `Command::new` (no shell) and provides read-only quick probes (`summary`, `intel`, `poison`, `dnssec-path`, `deep`, `dga`, `drift-check`, `faults`, `trace`, `report`).
- **Exports:** standalone vector SVG, full JSON, nodes CSV, and edges CSV.
- **Keyboard shortcuts:** `F` fit view · `Space` toggle force physics · `/` focus search · `Esc` close dialog / clear path.

## Build & Run

```bash
cd gui-rs
cargo test
cargo build --release
./target/release/whitedns-gui
```

Optional: point to a custom `whitedns` binary if it isn't on `PATH` or in `~/.cache/whitedns-build/whitedns`:

```bash
WHITEDNS_BIN=/path/to/whitedns ./target/release/whitedns-gui
```

On Windows, the same crate builds natively with `cargo build --release` (MSVC or GNU toolchain).
