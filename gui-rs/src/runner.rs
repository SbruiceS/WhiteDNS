// WhiteDNS Graph Intelligence Workbench — Safe Live CLI Runner
// Executes the `whitedns` binary directly via `std::process::Command` with ZERO shell invocation.

use crate::model::GraphDocument;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

/// Strict allowlist of safe, read-only `whitedns` domain subcommands.
pub const ALLOWED_SUBCOMMANDS: &[&str] = &[
    "summary",
    "intel",
    "poison",
    "dnssec-path",
    "deep",
    "dga",
    "drift-check",
    "faults",
    "trace",
    "report",
    "oracle-check",
    "fabric-check",
    "route-check",
    "assess",
    "controls",
    "security",
    "scale",
    "traffic",
    "audit",
    "homograph",
    "pqc-dnssec",
    "tda-demo",
    "auto-check",
    "kg-demo",
];

/// Domain-independent built-in `whitedns` diagnostics.
pub fn is_no_domain_subcommand(subcmd: &str) -> bool {
    matches!(
        subcmd,
        "fabric-check" | "route-check" | "tda-demo" | "auto-check" | "kg-demo" | "doctor"
    )
}

/// Detect repository root containing `labs/` for local Containerlab/SR Linux tools.
pub fn detect_repo_root() -> Option<PathBuf> {
    if let Some(env_root) = std::env::var_os("WHITEDNS_ROOT") {
        let p = PathBuf::from(env_root);
        if p.join("labs").is_dir() {
            return Some(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for cand in [cwd.clone(), cwd.join("..")] {
            if cand.join("labs").is_dir() {
                return Some(cand);
            }
        }
    }
    for fixed in ["/mnt/e/WhiteDNS", "E:\\WhiteDNS"] {
        let p = PathBuf::from(fixed);
        if p.join("labs").is_dir() {
            return Some(p);
        }
    }
    None
}

/// Detect Docker host socket, preferring dedicated Containerlab daemon when present.
pub fn detect_docker_host() -> Option<String> {
    if let Ok(env_host) = std::env::var("DOCKER_HOST") {
        let trimmed = env_host.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    for sock in ["/run/docker-containerlab.sock", "/var/run/docker.sock"] {
        if std::path::Path::new(sock).exists() {
            return Some(format!("unix://{sock}"));
        }
    }
    None
}

/// Check whether a CLI helper exists on PATH.
pub fn command_exists(name: &str) -> bool {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(name).is_file() {
                return true;
            }
            if cfg!(windows) && dir.join(format!("{name}.exe")).is_file() {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `subcmd` is in the read-only allowlist.
pub fn is_allowed_subcommand(subcmd: &str) -> bool {
    ALLOWED_SUBCOMMANDS.contains(&subcmd)
}

/// Strict RFC 1035 hostname validator:
/// - Total length `1..=253`
/// - Labels length `1..=63`
/// - ASCII LDH only (`A-Z`, `a-z`, `0-9`, `-`)
/// - No leading or trailing `-` in any label
/// - Rejects whitespace, shell metacharacters, paths, and flag-like inputs
pub fn is_valid_domain(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 {
        return false;
    }

    for label in name.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return false;
        }
        if lb[0] == b'-' || lb[lb.len() - 1] == b'-' {
            return false;
        }
        if !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    true
}

fn validate_resolvers(raw: &str) -> Result<String, String> {
    let mut cleaned = Vec::new();
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err("Resolver list contains an empty entry.".to_string());
        }
        let ok = item.parse::<IpAddr>().is_ok()
            || item.parse::<SocketAddr>().is_ok()
            || is_valid_domain(item);
        if !ok {
            return Err(format!("Invalid resolver address: '{item}'"));
        }
        cleaned.push(item);
    }
    Ok(cleaned.join(","))
}

fn validate_ip_list(raw: &str, label: &str) -> Result<String, String> {
    let mut cleaned = Vec::new();
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err(format!("{label} contains an empty entry."));
        }
        if item.parse::<IpAddr>().is_err() {
            return Err(format!("Invalid IP in {label}: '{item}'"));
        }
        cleaned.push(item);
    }
    Ok(cleaned.join(","))
}

/// Detect the local `whitedns` CLI binary using safe standard locations.
pub fn detect_whitedns_binary() -> Option<PathBuf> {
    if let Some(env_bin) = std::env::var_os("WHITEDNS_BIN") {
        if !env_bin.is_empty() {
            let candidate = PathBuf::from(env_bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for exe in ["whitedns", "whitedns.exe"] {
                let candidate = dir.join(exe);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    let mut fallbacks = Vec::new();
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        fallbacks.push(
            PathBuf::from(home)
                .join(".cache")
                .join("whitedns-build")
                .join("whitedns"),
        );
    }
    fallbacks.push(PathBuf::from("/tmp/whitedns-build/whitedns"));
    fallbacks.push(PathBuf::from("./build/whitedns"));
    fallbacks.push(PathBuf::from("../build/whitedns"));
    fallbacks.push(PathBuf::from("../build/Release/whitedns.exe"));

    fallbacks.into_iter().find(|p| p.is_file())
}

#[derive(Debug)]
pub enum RunnerEvent {
    Log(String),
    GraphLoaded(Result<GraphDocument, String>),
    CommandOutput { cmd: String, text: String },
    Finished,
}

struct FinishGuard {
    tx: Sender<RunnerEvent>,
}

impl Drop for FinishGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(RunnerEvent::Finished);
    }
}

pub struct CliRunner {
    tx: Sender<RunnerEvent>,
    rx: Receiver<RunnerEvent>,
    pub busy: bool,
    pub active_label: String,
}

impl Default for CliRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl CliRunner {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            busy: false,
            active_label: String::new(),
        }
    }

    /// Spawn `whitedns kg-live <domain> --format full-json` on a background thread.
    pub fn spawn_live_kg(
        &mut self,
        domain: String,
        resolvers: String,
        sinkholes: String,
    ) -> Result<(), String> {
        if self.busy {
            return Err("A WhiteDNS CLI command is already running.".to_string());
        }

        let domain = domain.trim().to_string();
        if !is_valid_domain(&domain) {
            return Err(format!("Invalid domain name: '{domain}'"));
        }

        let resolvers = resolvers.trim();
        let validated_resolvers = if resolvers.is_empty() {
            None
        } else {
            Some(validate_resolvers(resolvers)?)
        };

        let sinkholes = sinkholes.trim();
        let validated_sinkholes = if sinkholes.is_empty() {
            None
        } else {
            Some(validate_ip_list(sinkholes, "sinkhole IP list")?)
        };

        let bin = detect_whitedns_binary().ok_or_else(|| {
            "Could not locate `whitedns` binary (checked WHITEDNS_BIN, PATH, cache, and build dirs)."
                .to_string()
        })?;

        let mut args = vec![
            "kg-live".to_string(),
            domain.clone(),
            "--format".to_string(),
            "full-json".to_string(),
        ];
        if let Some(res) = validated_resolvers {
            args.push("-S".to_string());
            args.push(res);
        }
        if let Some(sink) = validated_sinkholes {
            args.push("--sinkhole-ips".to_string());
            args.push(sink);
        }

        let label = format!("kg-live {domain}");
        self.busy = true;
        self.active_label = label.clone();

        let tx = self.tx.clone();
        thread::spawn(move || {
            let _guard = FinishGuard { tx: tx.clone() };
            let _ = tx.send(RunnerEvent::Log(format!(
                "Running: {} {}",
                bin.display(),
                args.join(" ")
            )));

            match Command::new(&bin).args(&args).output() {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

                    if !stderr.is_empty() {
                        let _ = tx.send(RunnerEvent::Log(format!("stderr: {stderr}")));
                    }

                    if !output.status.success() {
                        let code = output
                            .status
                            .code()
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "terminated".to_string());
                        let detail = if !stderr.is_empty() {
                            stderr
                        } else {
                            stdout.trim().to_string()
                        };
                        let msg = if detail.is_empty() {
                            format!("{label} exited with status {code}")
                        } else {
                            format!("{label} exited with status {code}: {detail}")
                        };
                        let _ = tx.send(RunnerEvent::Log(msg.clone()));
                        let _ = tx.send(RunnerEvent::GraphLoaded(Err(msg)));
                        return;
                    }

                    match GraphDocument::parse_auto(&stdout, &domain) {
                        Ok(doc) => {
                            let _ = tx.send(RunnerEvent::Log(format!(
                                "Loaded live graph for {domain}: {} nodes, {} edges (Q={:.3})",
                                doc.nodes.len(),
                                doc.edges.len(),
                                doc.modularity
                            )));
                            let _ = tx.send(RunnerEvent::GraphLoaded(Ok(doc)));
                        }
                        Err(err) => {
                            let _ = tx.send(RunnerEvent::Log(format!(
                                "Failed to parse live graph JSON: {err}"
                            )));
                            let _ = tx.send(RunnerEvent::GraphLoaded(Err(err)));
                        }
                    }
                }
                Err(err) => {
                    let msg = format!("Failed to spawn {}: {err}", bin.display());
                    let _ = tx.send(RunnerEvent::Log(msg.clone()));
                    let _ = tx.send(RunnerEvent::GraphLoaded(Err(msg)));
                }
            }
        });

        Ok(())
    }

    /// Spawn an allowlisted read-only `whitedns <subcmd> <domain>` command on a background thread.
    pub fn spawn_domain_command(&mut self, subcmd: &str, domain: String) -> Result<(), String> {
        if self.busy {
            return Err("A WhiteDNS CLI command is already running.".to_string());
        }

        if !is_allowed_subcommand(subcmd) {
            return Err(format!(
                "Disallowed subcommand '{subcmd}'. Allowed: {}",
                ALLOWED_SUBCOMMANDS.join(", ")
            ));
        }

        let domain = domain.trim().to_string();
        if !is_no_domain_subcommand(subcmd) && !is_valid_domain(&domain) {
            return Err(format!("Invalid domain name: '{domain}'"));
        }

        let bin = detect_whitedns_binary().ok_or_else(|| {
            "Could not locate `whitedns` binary (checked WHITEDNS_BIN, PATH, cache, and build dirs)."
                .to_string()
        })?;

        let subcmd_owned = subcmd.to_string();
        let mut args = vec![subcmd_owned.clone()];
        let cmd_label = if is_no_domain_subcommand(&subcmd_owned) {
            subcmd_owned.clone()
        } else {
            args.push(domain.clone());
            format!("{subcmd_owned} {domain}")
        };

        self.busy = true;
        self.active_label = cmd_label.clone();

        let tx = self.tx.clone();
        thread::spawn(move || {
            let _guard = FinishGuard { tx: tx.clone() };
            let _ = tx.send(RunnerEvent::Log(format!(
                "Running: {} {}",
                bin.display(),
                args.join(" ")
            )));

            match Command::new(&bin).args(&args).output() {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                    let mut combined = String::new();
                    if !stdout.is_empty() {
                        combined.push_str(&stdout);
                    }
                    if !stderr.trim().is_empty() {
                        if !combined.is_empty() && !combined.ends_with('\n') {
                            combined.push('\n');
                        }
                        combined.push_str("--- stderr ---\n");
                        combined.push_str(&stderr);
                    }

                    if !output.status.success() {
                        let code = output
                            .status
                            .code()
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "terminated".to_string());
                        let _ = tx.send(RunnerEvent::Log(format!(
                            "{cmd_label} exited with status {code}"
                        )));
                        if combined.trim().is_empty() {
                            combined = format!("Command exited with status {code}");
                        }
                    } else {
                        let _ = tx.send(RunnerEvent::Log(format!("Completed: {cmd_label}")));
                    }

                    let _ = tx.send(RunnerEvent::CommandOutput {
                        cmd: cmd_label,
                        text: combined,
                    });
                }
                Err(err) => {
                    let msg = format!("Failed to spawn {}: {err}", bin.display());
                    let _ = tx.send(RunnerEvent::Log(msg.clone()));
                    let _ = tx.send(RunnerEvent::CommandOutput {
                        cmd: cmd_label,
                        text: msg,
                    });
                }
            }
        });

        Ok(())
    }

    /// Generate a Containerlab network graph with automated risk scoring & filtering
    /// via `labs/fabric/scripts/clab-graph.py` and load it directly onto the canvas.
    pub fn spawn_clab_graph(
        &mut self,
        source: &str,
        min_risk: f64,
        risk_level: &str,
        exclude_benign: bool,
    ) -> Result<(), String> {
        if self.busy {
            return Err("A WhiteDNS command is already running.".to_string());
        }
        let repo = detect_repo_root()
            .ok_or_else(|| "Could not locate WhiteDNS repo root with labs/ directory.".to_string())?;
        let script = repo.join("labs/fabric/scripts/clab-graph.py");
        if !script.is_file() {
            return Err(format!("Missing generator script: {}", script.display()));
        }

        let mut args = vec![
            script.display().to_string(),
            "--repo-root".to_string(),
            repo.display().to_string(),
            "--min-risk".to_string(),
            format!("{:.2}", min_risk.clamp(0.0, 1.0)),
            "--risk-level".to_string(),
            match risk_level {
                "review" | "high" | "critical" => risk_level.to_string(),
                _ => "all".to_string(),
            },
        ];
        let title = match source {
            "all" => {
                args.push("--all-labs".to_string());
                "WhiteDNS All Labs"
            }
            "all_live" => {
                args.push("--all-labs".to_string());
                args.push("--live".to_string());
                "All Labs + Live Clab"
            }
            "live" => {
                args.push("--live".to_string());
                "Live Containerlab"
            }
            "base" => {
                args.push("--topo".to_string());
                args.push("labs/lab.clab.yml".to_string());
                "Base Clab Lab"
            }
            "dns" => {
                args.push("--topo".to_string());
                args.push("labs/dns/dns.clab.yml".to_string());
                "DNS Attack Lab"
            }
            "fabric" => {
                args.push("--topo".to_string());
                args.push("labs/fabric/fabric.clab.yml".to_string());
                "SR Linux Fabric Lab"
            }
            "soar" => {
                args.push("--topo".to_string());
                args.push("labs/soar/soar.clab.yml".to_string());
                "SOAR Loop Lab"
            }
            other => return Err(format!("Unknown Containerlab graph source: '{other}'")),
        };
        if exclude_benign {
            args.push("--exclude-benign".to_string());
        }

        let dhost = detect_docker_host();
        let label = format!("clab-graph {source}");
        self.busy = true;
        self.active_label = label.clone();
        let tx = self.tx.clone();
        let title_owned = title.to_string();
        thread::spawn(move || {
            let _guard = FinishGuard { tx: tx.clone() };
            let mut cmd = Command::new("python3");
            cmd.args(&args);
            if let Some(ref dh) = dhost {
                cmd.env("DOCKER_HOST", dh);
            }
            let _ = tx.send(RunnerEvent::Log(format!("Generating graph: {label}")));
            match cmd.output() {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    if !stderr.is_empty() {
                        let _ = tx.send(RunnerEvent::Log(format!("stderr: {stderr}")));
                    }
                    if !output.status.success() {
                        let msg = if stderr.is_empty() {
                            format!("{label} exited with {}", output.status)
                        } else {
                            format!("{label} failed: {stderr}")
                        };
                        let _ = tx.send(RunnerEvent::GraphLoaded(Err(msg)));
                        return;
                    }
                    match GraphDocument::parse_auto(&stdout, &title_owned) {
                        Ok(doc) => {
                            let _ = tx.send(RunnerEvent::Log(format!(
                                "Loaded {title_owned}: {} nodes, {} edges",
                                doc.nodes.len(),
                                doc.edges.len()
                            )));
                            let _ = tx.send(RunnerEvent::GraphLoaded(Ok(doc)));
                        }
                        Err(err) => {
                            let _ = tx.send(RunnerEvent::GraphLoaded(Err(format!(
                                "Failed to parse clab-graph JSON: {err}"
                            ))));
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(RunnerEvent::GraphLoaded(Err(format!(
                        "Failed to run python3 clab-graph.py: {err}"
                    ))));
                }
            }
        });
        Ok(())
    }

    /// Spawn an allowlisted safe Containerlab / SR Linux lab inspection action (no shell).
    pub fn spawn_lab_action(&mut self, action: &str) -> Result<(), String> {
        if self.busy {
            return Err("A WhiteDNS command is already running.".to_string());
        }
        let repo = detect_repo_root()
            .ok_or_else(|| "Could not locate WhiteDNS repo root with labs/ directory.".to_string())?;

        let (program, args, label): (PathBuf, Vec<String>, String) = match action {
            "policy_check" => {
                let bin = detect_whitedns_binary()
                    .ok_or_else(|| "Could not locate `whitedns` binary.".to_string())?;
                let rules = repo.join("labs/soar/fixtures/cpm-rules.json");
                (
                    bin,
                    vec![
                        "policy-check".to_string(),
                        rules.display().to_string(),
                        "--format".to_string(),
                        "json".to_string(),
                    ],
                    "policy-check cpm-rules.json".to_string(),
                )
            }
            "oracle_fixture" => (
                PathBuf::from("python3"),
                vec![
                    repo.join("labs/dns/scripts/check-oracle.py")
                        .display()
                        .to_string(),
                    "--input".to_string(),
                    repo.join("labs/dns/fixtures/dnssec-paired.json")
                        .display()
                        .to_string(),
                ],
                "check-oracle dnssec-paired.json".to_string(),
            ),
            "policer_calc" => (
                PathBuf::from("python3"),
                vec![
                    repo.join("labs/fabric/scripts/policer-calc.py")
                        .display()
                        .to_string(),
                    "--lambda-pps".to_string(),
                    "1400".to_string(),
                    "--mu-pps".to_string(),
                    "2000".to_string(),
                    "--queue-k".to_string(),
                    "64".to_string(),
                    "--burst".to_string(),
                    "400".to_string(),
                    "--window".to_string(),
                    "1.0".to_string(),
                ],
                "policer-calc leaf1 cp-dns".to_string(),
            ),
            "soar_dry_run" => (
                PathBuf::from("python3"),
                vec![
                    repo.join("labs/soar/respond.py").display().to_string(),
                    "--config".to_string(),
                    repo.join("labs/soar/policy.example.json")
                        .display()
                        .to_string(),
                    "--input".to_string(),
                    repo.join("labs/soar/fixtures/findings.json")
                        .display()
                        .to_string(),
                ],
                "soar respond.py (dry-run)".to_string(),
            ),
            "clab_inspect" => (
                PathBuf::from("containerlab"),
                vec!["inspect".to_string(), "--all".to_string()],
                "containerlab inspect --all".to_string(),
            ),
            "docker_status" => (
                PathBuf::from("docker"),
                vec![
                    "images".to_string(),
                    "--format".to_string(),
                    "{{.Repository}}:{{.Tag}} ({{.Size}})".to_string(),
                ],
                "docker images (auto DOCKER_HOST)".to_string(),
            ),
            "clab_graph_hint" => {
                let bin = detect_whitedns_binary()
                    .ok_or_else(|| "Could not locate `whitedns` binary.".to_string())?;
                (
                    bin,
                    vec!["fabric-check".to_string(), "--format".to_string(), "json".to_string()],
                    "fabric-check --format json".to_string(),
                )
            }
            other => return Err(format!("Disallowed lab action: '{other}'")),
        };

        let dhost = detect_docker_host();
        self.busy = true;
        self.active_label = label.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _guard = FinishGuard { tx: tx.clone() };
            let mut cmd = Command::new(&program);
            cmd.args(&args);
            if let Some(ref dh) = dhost {
                cmd.env("DOCKER_HOST", dh);
            }
            let _ = tx.send(RunnerEvent::Log(format!(
                "Lab action: {} {} (DOCKER_HOST={})",
                program.display(),
                args.join(" "),
                dhost.as_deref().unwrap_or("default")
            )));
            match cmd.output() {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                    let mut combined = stdout;
                    if !stderr.trim().is_empty() {
                        if !combined.is_empty() && !combined.ends_with('\n') {
                            combined.push('\n');
                        }
                        combined.push_str("--- stderr ---\n");
                        combined.push_str(&stderr);
                    }
                    if combined.trim().is_empty() {
                        combined = format!("Exited with status {}", output.status);
                    }
                    let _ = tx.send(RunnerEvent::CommandOutput {
                        cmd: label,
                        text: combined,
                    });
                }
                Err(err) => {
                    let msg = format!("Failed to run {}: {err}", program.display());
                    let _ = tx.send(RunnerEvent::Log(msg.clone()));
                    let _ = tx.send(RunnerEvent::CommandOutput {
                        cmd: label,
                        text: msg,
                    });
                }
            }
        });
        Ok(())
    }

    /// Non-blocking drain of all queued runner events.
    pub fn poll(&mut self) -> Vec<RunnerEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            if matches!(ev, RunnerEvent::Finished) {
                self.busy = false;
                self.active_label.clear();
            }
            events.push(ev);
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_domains_pass_rfc1035_check() {
        assert!(is_valid_domain("example.com"));
        assert!(is_valid_domain("sub-1.example.co.uk"));
        assert!(is_valid_domain("localhost"));
        assert!(is_valid_domain("EXAMPLE.ORG"));
        assert!(is_valid_domain("a.b.c.d.e"));
        let max_label = "a".repeat(63);
        assert!(is_valid_domain(&format!("{max_label}.com")));
        let max_total = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_total.len(), 253);
        assert!(is_valid_domain(&max_total));
    }

    #[test]
    fn invalid_and_injection_domains_are_rejected() {
        let bad = [
            "",
            "-example.com",
            "example-.com",
            "example..com",
            ".example.com",
            "example.com.",
            "example.com;id",
            "example.com && whoami",
            "example.com | cat /etc/passwd",
            "$(whoami).example.com",
            "`id`.example.com",
            "example.com\nrm -rf /",
            "../../etc/passwd",
            "http://example.com",
            "example com",
            "under_score.example.com",
            "--help",
            "example.com' OR '1'='1",
            "example.com\"test",
        ];
        for sample in bad {
            assert!(!is_valid_domain(sample), "expected rejection for {sample:?}");
        }

        let too_long_label = format!("{}.com", "a".repeat(64));
        assert!(!is_valid_domain(&too_long_label));

        let too_long_total = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(too_long_total.len(), 254);
        assert!(!is_valid_domain(&too_long_total));
    }

    #[test]
    fn subcommand_allowlist_blocks_unlisted_commands() {
        for ok in ALLOWED_SUBCOMMANDS {
            assert!(is_allowed_subcommand(ok), "expected {ok} to be allowed");
        }
        let blocked = [
            "kg-live",
            "exec",
            "sh",
            "cmd",
            "summary;id",
            "delete",
            "config-set",
            "",
            "SUMMARY",
        ];
        for bad in blocked {
            assert!(!is_allowed_subcommand(bad), "expected {bad} to be blocked");
        }

        let mut runner = CliRunner::new();
        let err = runner
            .spawn_domain_command("rm", "example.com".to_string())
            .expect_err("disallowed subcommand must fail");
        assert!(err.contains("Disallowed subcommand"));
        assert!(!runner.busy);
    }

    #[test]
    fn resolver_and_ip_validation_reject_injection() {
        assert_eq!(
            validate_resolvers("1.1.1.1, 8.8.8.8:53").unwrap(),
            "1.1.1.1,8.8.8.8:53"
        );
        assert!(validate_resolvers("1.1.1.1;id").is_err());
        assert!(validate_resolvers("1.1.1.1,").is_err());
        assert!(validate_ip_list("0.0.0.0, 127.0.0.1", "sinkhole").is_ok());
        assert!(validate_ip_list("not-an-ip", "sinkhole").is_err());
    }
}
