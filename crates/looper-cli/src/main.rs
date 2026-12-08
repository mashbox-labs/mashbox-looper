#![forbid(unsafe_code)]

mod bench;
mod features;
mod serve;
mod ui;

use clap::{Parser, Subcommand, ValueEnum};
use looper_analyze::{
    analyze_exchange, build_sitemap, decompress_body, extract_js_endpoints, infer_openapi,
    trace_provenance,
};
use looper_core::{HistoryFilter, LooperError, Result};
use looper_proxy::{CertificateAuthority, ProxyConfig, ProxyServer};
use looper_replay::{diff_exchanges, run_repro_suite, ReplayClient, ReproSuite};
use looper_store::{export_burp_xml, export_curl, export_markdown, export_raw_http, LooperStore};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "mashbox-looper",
    version,
    about = "Local MITM HTTP/HTTPS proxy, SQLite/FTS5 recorder, replayer, and analyzer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, ValueEnum)]
enum AnalyzeKind {
    Passive,
    Sitemap,
    #[value(name = "js-endpoints")]
    JsEndpoints,
    Openapi,
    Tree,
    Expand,
}

#[derive(Debug, Clone, ValueEnum)]
enum ImportFormat {
    Har,
    #[value(name = "burp-xml")]
    BurpXml,
}

#[derive(Debug, Subcommand)]
enum ExportCommand {
    /// Export all exchanges to HAR JSON file
    Har { file: PathBuf },
    /// Export all exchanges to Burp Suite XML file
    #[command(name = "burp-xml")]
    BurpXml { file: PathBuf },
    /// Export a single exchange as a copy-pasteable curl command
    Curl { id: i64 },
    /// Export a single exchange as raw HTTP/1.1 request and response
    Http { id: i64 },
    /// Export a single exchange as a triager-friendly Markdown repro block
    Markdown { id: i64 },
}

#[derive(Debug, clap::Args)]
struct ReplayArgs {
    #[arg(long)]
    project: Option<PathBuf>,
    /// Optional captured exchange ID to replay
    id: Option<i64>,
    /// Read raw HTTP/1.1 request from file path (or '-' for stdin)
    #[arg(long)]
    raw: Option<String>,
    /// Full http(s):// URL for structured replay
    #[arg(long)]
    url: Option<String>,
    /// HTTP method override (default GET for --url)
    #[arg(long)]
    method: Option<String>,
    /// Path override (e.g. /api/v1/stores/102)
    #[arg(long)]
    path: Option<String>,
    /// Extra header in 'Name: Value' format (repeatable)
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,
    /// Request body string
    #[arg(long)]
    body: Option<String>,
    /// JSON request body (sets Content-Type: application/json)
    #[arg(long = "json-body")]
    json_body: Option<String>,
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    #[arg(long)]
    use_tls: Option<bool>,
    /// Session profile name
    #[arg(long)]
    profile: Option<String>,
    /// Comma-separated session profile names for mutation-matrix replay
    #[arg(long, value_delimiter = ',')]
    profiles: Vec<String>,
    /// Comma-separated IDs/values for path-ID mutation-matrix replay
    #[arg(long = "mutate-ids", value_delimiter = ',')]
    mutate_ids: Vec<String>,
    /// Optional exact substring in path to replace during --mutate-ids
    #[arg(long = "mutate-target")]
    mutate_target: Option<String>,
    #[arg(long = "max-requests")]
    max_requests: Option<usize>,
    #[arg(long = "rate-limit-ms")]
    rate_limit_ms: Option<u64>,
    #[arg(long = "follow-redirects")]
    follow_redirects: bool,
    #[arg(long, alias = "record")]
    save: bool,
    #[arg(long)]
    accept_invalid_certs: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start live MITM proxy and record traffic into SQLite
    Proxy {
        #[arg(long)]
        project: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        #[arg(long)]
        accept_invalid_upstream_certs: bool,
    },
    /// Query captured HTTP history
    History {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        status: Option<u16>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a single captured exchange
    Inspect {
        #[arg(long)]
        project: PathBuf,
        id: i64,
        #[arg(long)]
        json: bool,
    },
    /// Replay a captured exchange, raw HTTP/1.1 file/stdin, URL, or path-ID mutation matrix
    Replay(Box<ReplayArgs>),
    /// Diff two captured exchanges
    Diff {
        #[arg(long)]
        project: PathBuf,
        baseline_id: i64,
        candidate_id: i64,
        #[arg(long)]
        json: bool,
    },
    /// Run passive analysis, live API tree, guarded expand, sitemap, JS endpoint extraction, or OpenAPI inference
    Analyze {
        #[arg(long)]
        project: PathBuf,
        #[arg(value_enum)]
        kind: AnalyzeKind,
        #[arg(long)]
        id: Option<i64>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long = "max-requests")]
        max_requests: Option<usize>,
        #[arg(long = "rate-limit-ms")]
        rate_limit_ms: Option<u64>,
        #[arg(long)]
        accept_invalid_certs: bool,
        #[arg(long)]
        json: bool,
    },
    /// Import exchanges from HAR or Burp XML
    Import {
        #[arg(long)]
        project: PathBuf,
        #[arg(value_enum)]
        format: ImportFormat,
        file: PathBuf,
    },
    /// Export exchanges (har, burp-xml, curl, http, markdown)
    Export {
        #[arg(long)]
        project: PathBuf,
        #[command(subcommand)]
        format: ExportCommand,
    },
    /// Trace where tokens, cookies, or IDs in an exchange originated
    Trace {
        #[arg(long)]
        project: PathBuf,
        id: i64,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Run a JSON regression/repro test suite
    Test {
        suite: PathBuf,
        #[arg(long)]
        accept_invalid_certs: bool,
        #[arg(long)]
        json: bool,
    },
    /// Start MITM proxy and launch an isolated Chromium/Chrome/Brave browser configured to use it
    Launch {
        #[arg(long)]
        project: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        accept_invalid_upstream_certs: bool,
    },
    /// Live ANSI terminal viewer for captured exchanges
    Ui {
        #[arg(long)]
        project: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run local SQLite/FTS5, passive analysis, sitemap, and diff benchmark
    Bench {
        #[arg(long, default_value_t = 1000)]
        count: usize,
    },
    /// Run resident newline-delimited JSON-RPC daemon on stdin/stdout
    Serve {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        ca_dir: Option<PathBuf>,
    },
}

fn default_project_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("mashbox-looper")
            .join("default.db");
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        p
    } else {
        PathBuf::from("default.db")
    }
}

fn default_ca_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".mashbox-looper").join("ca")
    } else {
        PathBuf::from(".mashbox-looper-ca")
    }
}

fn detect_chromium_browser() -> Option<PathBuf> {
    let candidates = [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "brave",
        "brave-browser",
    ];
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for bin in candidates {
                let full = dir.join(bin);
                if full.is_file() {
                    return Some(full);
                }
            }
        }
    }
    let macos_paths = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ];
    for p in macos_paths {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Proxy {
            project,
            listen,
            ca_dir,
            accept_invalid_upstream_certs,
        } => {
            let bind_addr: SocketAddr = listen.parse().map_err(|e| {
                LooperError::InvalidInput(format!("invalid listen address '{listen}': {e}"))
            })?;
            let store = Arc::new(LooperStore::open(&project)?);
            let ca_dir = ca_dir.unwrap_or_else(default_ca_dir);
            let ca = Arc::new(CertificateAuthority::load_or_generate(&ca_dir)?);
            let ca_cert_path = ca
                .ca_cert_path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<in-memory>".to_string());

            let scope_rules = Arc::new(RwLock::new(store.load_scope_rules()?));
            let match_rules = Arc::new(RwLock::new(store.load_match_rules()?));

            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let recorder = serve::spawn_recorder(Arc::clone(&store), event_rx);

            let server = ProxyServer::new(
                ProxyConfig {
                    bind_addr,
                    accept_invalid_upstream_certs,
                },
                ca,
                event_tx,
                scope_rules,
                match_rules,
            );

            let handle = server.start().await?;
            println!("mashbox-looper proxy listening on {}", handle.addr());
            println!("CA certificate: {ca_cert_path}");
            println!("Project database: {}", project.display());
            println!("Press Ctrl-C to stop.");

            tokio::signal::ctrl_c().await?;
            println!("\nShutting down proxy...");
            handle.shutdown().await;
            let _ = recorder.await;
            Ok(())
        }
        Commands::History {
            project,
            host,
            method,
            status,
            search,
            limit,
            json,
        } => {
            let store = LooperStore::open(&project)?;
            let filter = HistoryFilter {
                host,
                method,
                status,
                search,
                limit: Some(limit),
                ..Default::default()
            };
            let rows = store.query_history(&filter)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!(
                    "{:<6} {:<6} {:<6} {:<8} {:<28} PATH",
                    "ID", "STATUS", "METHOD", "MS", "HOST"
                );
                for r in rows {
                    let st = r
                        .status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "{:<6} {:<6} {:<6} {:<8} {:<28} {}",
                        r.id, st, r.method, r.duration_ms, r.host, r.path
                    );
                }
            }
            Ok(())
        }
        Commands::Inspect { project, id, json } => {
            let store = LooperStore::open(&project)?;
            let ex = store
                .get_exchange(id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {id} not found")))?;
            let ws = store.list_ws_messages(id)?;
            if json {
                let val = serve::build_inspect_json(&ex, &ws, true, 64 * 1024);
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("Exchange #{} ({})", ex.id, ex.source);
                println!("{} {} {}", ex.method, ex.full_url(), ex.http_version);
                println!(
                    "Status: {} | Duration: {}ms | Content-Type: {}",
                    ex.status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    ex.duration_ms,
                    ex.content_type.as_deref().unwrap_or("-")
                );
                println!("\n--- Request Headers ---");
                for h in &ex.req_headers {
                    println!("{}: {}", h.name, h.value);
                }
                if !ex.req_body.is_empty() {
                    let body = decompress_body(&ex.req_body, ex.req_header("content-encoding"));
                    println!("\n--- Request Body ({} bytes) ---", body.len());
                    println!("{}", String::from_utf8_lossy(&body));
                }
                println!("\n--- Response Headers ---");
                for h in &ex.res_headers {
                    println!("{}: {}", h.name, h.value);
                }
                if !ex.res_body.is_empty() {
                    let body = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
                    println!("\n--- Response Body ({} bytes) ---", body.len());
                    println!("{}", String::from_utf8_lossy(&body));
                }
            }
            Ok(())
        }
        Commands::Replay(args) => {
            let ReplayArgs {
                project,
                id,
                raw,
                url,
                method,
                path,
                headers,
                body,
                json_body,
                host,
                port,
                use_tls,
                profile,
                profiles,
                mutate_ids,
                mutate_target,
                max_requests,
                rate_limit_ms,
                follow_redirects,
                save,
                accept_invalid_certs,
                json,
            } = *args;
            let project_path = project.unwrap_or_else(default_project_path);
            let store = Arc::new(LooperStore::open(&project_path)?);
            let mut daemon = serve::DaemonState::new(store, default_ca_dir());

            let mut params = Map::new();
            if let Some(id) = id {
                params.insert("id".to_string(), json!(id));
            }
            if let Some(raw_src) = raw {
                let raw_text = if raw_src == "-" {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf
                } else {
                    std::fs::read_to_string(&raw_src)?
                };
                params.insert("raw".to_string(), json!(raw_text));
            }
            if let Some(url) = url {
                params.insert("url".to_string(), json!(url));
            }
            if let Some(method) = method {
                params.insert("method".to_string(), json!(method));
            }
            if let Some(path) = path {
                params.insert("path".to_string(), json!(path));
            }
            if !headers.is_empty() {
                params.insert("headers".to_string(), json!(headers));
            }
            if let Some(body) = body {
                params.insert("body".to_string(), json!(body));
            }
            if let Some(jb) = json_body {
                let parsed: Value = serde_json::from_str(&jb)?;
                params.insert("json".to_string(), parsed);
            }
            if let Some(host) = host {
                params.insert("host".to_string(), json!(host));
            }
            if let Some(port) = port {
                params.insert("port".to_string(), json!(port));
            }
            if let Some(use_tls) = use_tls {
                params.insert("use_tls".to_string(), json!(use_tls));
            }
            if let Some(profile) = profile {
                params.insert("profile".to_string(), json!(profile));
            }
            if !profiles.is_empty() {
                params.insert("profiles".to_string(), json!(profiles));
            }
            if !mutate_ids.is_empty() {
                params.insert("mutate_ids".to_string(), json!(mutate_ids));
            }
            if let Some(target) = mutate_target {
                params.insert("mutate_target".to_string(), json!(target));
            }
            if let Some(mr) = max_requests {
                params.insert("max_requests".to_string(), json!(mr));
            }
            if let Some(rl) = rate_limit_ms {
                params.insert("rate_limit_ms".to_string(), json!(rl));
            }
            params.insert("follow_redirects".to_string(), json!(follow_redirects));
            params.insert("save".to_string(), json!(save));
            params.insert(
                "accept_invalid_certs".to_string(),
                json!(accept_invalid_certs),
            );

            let resp = daemon
                .handle_request(serve::RpcRequest {
                    id: json!(1),
                    op: "replay".to_string(),
                    params: Value::Object(params),
                })
                .await;
            if !resp.ok {
                return Err(LooperError::Replay(
                    resp.error.unwrap_or_else(|| "replay failed".to_string()),
                ));
            }
            let result = resp.result.unwrap_or(Value::Null);
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else if result.get("mode").and_then(Value::as_str) == Some("mutation_matrix") {
                println!(
                    "Mutation matrix ({} requests):",
                    result["count"].as_u64().unwrap_or(0)
                );
                if let Some(rows) = result["results"].as_array() {
                    for row in rows {
                        println!(
                            "  val={} profile={} {} -> status={} len={} sim={:.3}{}",
                            row["value"].as_str().unwrap_or("-"),
                            row["profile"].as_str().unwrap_or("-"),
                            row["path"].as_str().unwrap_or("-"),
                            row["status"]
                                .as_u64()
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                            row["body_len"].as_u64().unwrap_or(0),
                            row["similarity_to_baseline"].as_f64().unwrap_or(0.0),
                            row["exchange_id"]
                                .as_i64()
                                .map(|eid| format!(" [saved as #{eid}]"))
                                .unwrap_or_default(),
                        );
                    }
                }
            } else {
                let ex = &result["exchange"];
                println!(
                    "Replayed {} {} -> status {} ({}ms){}",
                    ex["method"].as_str().unwrap_or("?"),
                    ex["url"].as_str().unwrap_or("?"),
                    ex["status"]
                        .as_u64()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    ex["duration_ms"].as_u64().unwrap_or(0),
                    if result["saved"].as_bool().unwrap_or(false) {
                        format!(" [saved as #{}]", ex["id"].as_i64().unwrap_or(0))
                    } else {
                        String::new()
                    }
                );
            }
            Ok(())
        }
        Commands::Diff {
            project,
            baseline_id,
            candidate_id,
            json,
        } => {
            let store = LooperStore::open(&project)?;
            let baseline = store
                .get_exchange(baseline_id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {baseline_id} not found")))?;
            let candidate = store
                .get_exchange(candidate_id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {candidate_id} not found")))?;
            let diff = diff_exchanges(&baseline, &candidate);
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                println!(
                    "Diff #{baseline_id} vs #{candidate_id} | similarity={:.3} | status_changed={}",
                    diff.similarity, diff.status_changed
                );
                println!(
                    "Headers: +{} -{} ~{}",
                    diff.headers.added.len(),
                    diff.headers.removed.len(),
                    diff.headers.changed.len()
                );
                println!("{}", serde_json::to_string_pretty(&diff.body)?);
            }
            Ok(())
        }
        Commands::Analyze {
            project,
            kind,
            id,
            host,
            limit,
            profile,
            method,
            max_requests,
            rate_limit_ms,
            accept_invalid_certs,
            json,
        } => {
            if matches!(kind, AnalyzeKind::Tree | AnalyzeKind::Expand) {
                let store = Arc::new(LooperStore::open(&project)?);
                let mut daemon = serve::DaemonState::new(store, default_ca_dir());
                let action = match kind {
                    AnalyzeKind::Tree => "tree",
                    AnalyzeKind::Expand => "expand",
                    _ => unreachable!(),
                };
                let mut params = Map::new();
                params.insert("action".to_string(), json!(action));
                if let Some(h) = host {
                    params.insert("host".to_string(), json!(h));
                }
                if let Some(l) = limit {
                    params.insert("limit".to_string(), json!(l));
                }
                if let Some(p) = profile {
                    params.insert("profile".to_string(), json!(p));
                }
                if let Some(m) = method {
                    params.insert("method".to_string(), json!(m));
                }
                if let Some(mr) = max_requests {
                    params.insert("max_requests".to_string(), json!(mr));
                }
                if let Some(rl) = rate_limit_ms {
                    params.insert("rate_limit_ms".to_string(), json!(rl));
                }
                params.insert(
                    "accept_invalid_certs".to_string(),
                    json!(accept_invalid_certs),
                );
                let resp = daemon
                    .handle_request(serve::RpcRequest {
                        id: json!(1),
                        op: "analyze".to_string(),
                        params: Value::Object(params),
                    })
                    .await;
                if !resp.ok {
                    return Err(LooperError::Analyze(
                        resp.error.unwrap_or_else(|| "analyze failed".to_string()),
                    ));
                }
                let result = resp.result.unwrap_or(Value::Null);
                if json {
                    println!("{}", serde_json::to_string_pretty(&result)?);
                } else if action == "tree" {
                    println!("{}", result["tree_text"].as_str().unwrap_or("(empty tree)"));
                    println!(
                        "\nStats: endpoints={} visited={} frontier={} id_bearing={} auth_boundary={} cross_profile_200={}",
                        result["stats"]["total_endpoints"],
                        result["stats"]["visited_endpoints"],
                        result["stats"]["unvisited_frontier_count"],
                        result["stats"]["id_bearing_count"],
                        result["stats"]["auth_boundary_count"],
                        result["stats"]["cross_profile_200_count"],
                    );
                } else {
                    println!(
                        "Expanded {} frontier node(s) ({} -> {} remaining):",
                        result["probed_count"], result["frontier_before"], result["frontier_after"]
                    );
                    if let Some(probed) = result["probed"].as_array() {
                        for item in probed {
                            if let Some(err) = item.get("error").and_then(Value::as_str) {
                                println!("  ERR {} -> {err}", item["url"].as_str().unwrap_or("?"));
                            } else {
                                println!(
                                    "  {} {} -> status={}",
                                    item["method"].as_str().unwrap_or("GET"),
                                    item["url"].as_str().unwrap_or("?"),
                                    item["status"]
                                );
                            }
                        }
                    }
                }
                return Ok(());
            }

            let store = LooperStore::open(&project)?;
            let exchanges = serve::load_exchanges_for_analysis(&store, id, host.clone(), limit)?;
            match kind {
                AnalyzeKind::Passive => {
                    let mut findings = Vec::new();
                    for ex in &exchanges {
                        findings.extend(analyze_exchange(ex));
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&findings)?);
                    } else {
                        for f in &findings {
                            println!(
                                "[{:?}] ({}) {} - {}",
                                f.severity, f.category, f.title, f.detail
                            );
                        }
                        println!("Total findings: {}", findings.len());
                    }
                }
                AnalyzeKind::Sitemap => {
                    let sm = build_sitemap(&exchanges);
                    if json {
                        println!("{}", serde_json::to_string_pretty(&sm)?);
                    } else {
                        for (h, paths) in &sm.hosts {
                            println!("{h}:");
                            for (p, entry) in paths {
                                let methods: Vec<&str> =
                                    entry.methods.iter().map(String::as_str).collect();
                                println!("  {} [{}]", p, methods.join(", "));
                            }
                        }
                    }
                }
                AnalyzeKind::JsEndpoints => {
                    let mut endpoints = BTreeSet::new();
                    for ex in &exchanges {
                        let body = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
                        let text = String::from_utf8_lossy(&body);
                        for ep in extract_js_endpoints(&text) {
                            endpoints.insert(ep);
                        }
                    }
                    let list: Vec<String> = endpoints.into_iter().collect();
                    if json {
                        println!("{}", serde_json::to_string_pretty(&list)?);
                    } else {
                        for ep in &list {
                            println!("{ep}");
                        }
                    }
                }
                AnalyzeKind::Openapi => {
                    let target_host = host
                        .or_else(|| exchanges.first().map(|e| e.host.clone()))
                        .unwrap_or_else(|| "unknown".to_string());
                    let spec = infer_openapi(&exchanges, &target_host);
                    println!("{}", serde_json::to_string_pretty(&spec)?);
                }
                AnalyzeKind::Tree | AnalyzeKind::Expand => unreachable!(),
            }
            Ok(())
        }
        Commands::Import {
            project,
            format,
            file,
        } => {
            let store = LooperStore::open(&project)?;
            let content = std::fs::read_to_string(&file)?;
            let count = match format {
                ImportFormat::Har => store.import_har(&content)?,
                ImportFormat::BurpXml => store.import_burp_xml(&content)?,
            };
            println!("Imported {count} exchanges from {}", file.display());
            Ok(())
        }
        Commands::Export { project, format } => {
            let store = LooperStore::open(&project)?;
            match format {
                ExportCommand::Har { file } => {
                    let har = store.export_har(&HistoryFilter::default())?;
                    std::fs::write(&file, &har)?;
                    println!("Exported HAR ({} bytes) to {}", har.len(), file.display());
                }
                ExportCommand::BurpXml { file } => {
                    let exchanges = serve::load_exchanges_for_analysis(&store, None, None, None)?;
                    let xml = export_burp_xml(&exchanges);
                    std::fs::write(&file, &xml)?;
                    println!(
                        "Exported {} exchanges to Burp XML ({} bytes) at {}",
                        exchanges.len(),
                        xml.len(),
                        file.display()
                    );
                }
                ExportCommand::Curl { id } => {
                    let ex = store
                        .get_exchange(id)?
                        .ok_or_else(|| LooperError::Store(format!("exchange {id} not found")))?;
                    println!("{}", export_curl(&ex));
                }
                ExportCommand::Http { id } => {
                    let ex = store
                        .get_exchange(id)?
                        .ok_or_else(|| LooperError::Store(format!("exchange {id} not found")))?;
                    let (req, res) = export_raw_http(&ex);
                    println!("{req}");
                    if !res.is_empty() {
                        println!("--- RESPONSE ---\n{res}");
                    }
                }
                ExportCommand::Markdown { id } => {
                    let ex = store
                        .get_exchange(id)?
                        .ok_or_else(|| LooperError::Store(format!("exchange {id} not found")))?;
                    print!("{}", export_markdown(&ex));
                }
            }
            Ok(())
        }
        Commands::Trace {
            project,
            id,
            value,
            json,
        } => {
            let store = LooperStore::open(&project)?;
            let exchanges = serve::load_exchanges_for_analysis(&store, None, None, None)?;
            if !exchanges.iter().any(|e| e.id == id) {
                return Err(LooperError::Store(format!("exchange {id} not found")));
            }
            let report = trace_provenance(&exchanges, id, value.as_deref());
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Provenance trace for exchange #{} (searched {} value(s), {} hit(s))",
                    report.target_exchange_id,
                    report.searched_values.len(),
                    report.hits.len()
                );
                for hit in &report.hits {
                    println!(
                        "  #{} [{}] -> {}",
                        hit.source_exchange_id, hit.location, hit.matched_value
                    );
                }
            }
            Ok(())
        }
        Commands::Test {
            suite,
            accept_invalid_certs,
            json,
        } => {
            let raw = std::fs::read_to_string(&suite)?;
            let repro_suite: ReproSuite = serde_json::from_str(&raw)?;
            let client = ReplayClient::new(accept_invalid_certs);
            let report = run_repro_suite(&client, &repro_suite).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Suite '{}': {}/{} passed",
                    report.suite_name,
                    report.passed,
                    report.passed + report.failed
                );
                for case in &report.results {
                    let badge = if case.passed { "PASS" } else { "FAIL" };
                    println!("  [{badge}] {} ({}ms)", case.name, case.duration_ms);
                    for f in &case.failures {
                        println!("         - {:?}: {}", f.assertion, f.message);
                    }
                }
            }
            if !report.all_passed {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::Launch {
            project,
            listen,
            ca_dir,
            url,
            accept_invalid_upstream_certs,
        } => {
            let bind_addr: SocketAddr = listen.parse().map_err(|e| {
                LooperError::InvalidInput(format!("invalid listen address '{listen}': {e}"))
            })?;
            let store = Arc::new(LooperStore::open(&project)?);
            let ca_dir = ca_dir.unwrap_or_else(default_ca_dir);
            let ca = Arc::new(CertificateAuthority::load_or_generate(&ca_dir)?);
            let spki = ca.ca_spki_sha256_b64()?;

            let scope_rules = Arc::new(RwLock::new(store.load_scope_rules()?));
            let match_rules = Arc::new(RwLock::new(store.load_match_rules()?));

            let (event_tx, event_rx) = mpsc::unbounded_channel();
            let recorder = serve::spawn_recorder(Arc::clone(&store), event_rx);

            let server = ProxyServer::new(
                ProxyConfig {
                    bind_addr,
                    accept_invalid_upstream_certs,
                },
                ca,
                event_tx,
                scope_rules,
                match_rules,
            );
            let handle = server.start().await?;
            let addr = handle.addr();

            let profile_dir =
                std::env::temp_dir().join(format!("mashbox-looper-browser-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&profile_dir);

            let mut args = vec![
                format!("--user-data-dir={}", profile_dir.display()),
                format!("--proxy-server=http://{addr}"),
                format!("--ignore-certificate-errors-spki-list={spki}"),
                "--no-first-run".to_string(),
                "--no-default-browser-check".to_string(),
            ];
            if let Some(ref target_url) = url {
                args.push(target_url.clone());
            }

            println!("mashbox-looper proxy listening on http://{addr}");
            println!("SPKI SHA-256: {spki}");
            println!("Project database: {}", project.display());

            let mut child = if let Some(browser_bin) = detect_chromium_browser() {
                println!("Launching browser: {}", browser_bin.display());
                match std::process::Command::new(&browser_bin).args(&args).spawn() {
                    Ok(c) => Some(c),
                    Err(e) => {
                        eprintln!("warning: failed to launch {}: {e}", browser_bin.display());
                        None
                    }
                }
            } else {
                println!("No Chromium/Chrome/Brave binary detected on this host.");
                println!("Run this command on a machine with a browser:");
                println!("  chromium {}", args.join(" "));
                None
            };

            println!("Recording traffic. Press Ctrl-C to stop.");
            tokio::signal::ctrl_c().await?;
            println!("\nShutting down proxy...");
            if let Some(ref mut c) = child {
                let _ = c.kill();
                let _ = c.wait();
            }
            handle.shutdown().await;
            let _ = recorder.await;
            let _ = std::fs::remove_dir_all(&profile_dir);
            Ok(())
        }
        Commands::Ui { project, limit } => ui::run_ui(&project, limit).await,
        Commands::Bench { count } => {
            let report = bench::run_bench(count)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Commands::Serve { project, ca_dir } => {
            let store = Arc::new(LooperStore::open(&project)?);
            let ca_dir = ca_dir.unwrap_or_else(default_ca_dir);
            serve::run_serve(store, ca_dir).await
        }
    }
}
