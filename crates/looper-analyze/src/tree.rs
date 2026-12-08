use crate::decode::decompress_body;
use crate::sitemap::extract_js_endpoints;
use looper_core::{is_in_scope, HttpExchange, ScopeRule, SessionProfile};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use url::Url;

const MAX_OBSERVED_IDS: usize = 8;
const MAX_SAMPLE_PATHS: usize = 3;
const MAX_SAMPLE_EXCHANGES: usize = 5;
const MAX_MINE_BODY_BYTES: usize = 512 * 1024;
const MAX_JSON_WALK_DEPTH: usize = 10;
const MAX_JSON_WALK_NODES: usize = 2000;

const STATIC_ASSET_EXTS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp", ".woff", ".woff2",
    ".ttf", ".eot", ".otf", ".css", ".map", ".mp4", ".webm", ".mp3", ".wav", ".pdf",
];

const SENSITIVE_KEYWORDS: &[&str] = &[
    "admin",
    "internal",
    "billing",
    "invoice",
    "payment",
    "payout",
    "user",
    "users",
    "account",
    "accounts",
    "tenant",
    "tenants",
    "org",
    "orgs",
    "organization",
    "store",
    "stores",
    "website",
    "websites",
    "member",
    "members",
    "role",
    "roles",
    "permission",
    "permissions",
    "token",
    "secret",
    "key",
    "keys",
    "auth",
    "oauth",
    "session",
    "export",
    "import",
    "upload",
    "graphql",
    "debug",
    "config",
    "settings",
    "webhook",
    "webhooks",
];

const LINK_JSON_KEYS: &[&str] = &[
    "href",
    "url",
    "uri",
    "link",
    "next",
    "prev",
    "previous",
    "self",
    "endpoint",
    "path",
    "redirect",
    "redirect_uri",
    "callback_url",
    "location",
    "action",
];

const ID_JSON_KEYS: &[&str] = &[
    "id",
    "uuid",
    "tenant_id",
    "org_id",
    "organization_id",
    "account_id",
    "user_id",
    "store_id",
    "website_id",
    "project_id",
    "workspace_id",
    "order_id",
    "customer_id",
];

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("valid uuid regex")
    })
}

fn hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{16,}$").expect("valid hex regex"))
}

fn html_link_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:href|action|data-url|data-endpoint)\s*=\s*["']([^"'#]+)["']"#)
            .expect("valid html link regex")
    })
}

fn link_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"<([^>]+)>"#).expect("valid link header regex"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservedParam {
    pub kind: String,
    pub value: String,
    pub segment_index: usize,
}

/// Canonicalizes dynamic path segments into `{uuid}`, `{id}`, `{hex}`, or `{param}`
/// while returning all concrete observed ID values extracted from the path.
pub fn canonicalize_path_with_params(path: &str) -> (String, Vec<ObservedParam>) {
    let clean = path.split('?').next().unwrap_or(path).trim();
    if clean.is_empty() || clean == "/" {
        return ("/".to_string(), Vec::new());
    }

    let mut params = Vec::new();
    let mut segments = Vec::new();

    for (idx, seg) in clean.split('/').enumerate() {
        if seg.is_empty() {
            if idx == 0 {
                segments.push(String::new());
            }
            continue;
        }
        if uuid_re().is_match(seg) {
            params.push(ObservedParam {
                kind: "uuid".to_string(),
                value: seg.to_string(),
                segment_index: idx,
            });
            segments.push("{uuid}".to_string());
        } else if seg.chars().all(|c| c.is_ascii_digit()) {
            params.push(ObservedParam {
                kind: "id".to_string(),
                value: seg.to_string(),
                segment_index: idx,
            });
            segments.push("{id}".to_string());
        } else if hex_re().is_match(seg) {
            params.push(ObservedParam {
                kind: "hex".to_string(),
                value: seg.to_string(),
                segment_index: idx,
            });
            segments.push("{hex}".to_string());
        } else if (seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2)
            || (seg.starts_with(':') && seg.len() > 1)
        {
            segments.push("{param}".to_string());
        } else {
            segments.push(seg.to_string());
        }
    }

    let joined = segments.join("/");
    let canonical = if joined.is_empty() {
        "/".to_string()
    } else if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    };
    (canonical, params)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEndpointNode {
    pub host: String,
    pub scheme: String,
    pub port: u16,
    pub canonical_path: String,
    pub visited: bool,
    pub hit_count: u64,
    pub methods: BTreeSet<String>,
    pub statuses: BTreeSet<u16>,
    /// profile_label (never raw secrets) -> observed HTTP statuses
    pub profile_statuses: BTreeMap<String, BTreeSet<u16>>,
    pub observed_ids: Vec<String>,
    pub response_ids: Vec<String>,
    pub sample_paths: Vec<String>,
    pub sample_exchange_ids: Vec<i64>,
    pub query_params: BTreeSet<String>,
    pub discovered_from: BTreeSet<String>,
    pub flags: Vec<String>,
    pub score: u32,
}

impl ApiEndpointNode {
    fn new(host: String, scheme: String, port: u16, canonical_path: String) -> Self {
        Self {
            host,
            scheme,
            port,
            canonical_path,
            visited: false,
            hit_count: 0,
            methods: BTreeSet::new(),
            statuses: BTreeSet::new(),
            profile_statuses: BTreeMap::new(),
            observed_ids: Vec::new(),
            response_ids: Vec::new(),
            sample_paths: Vec::new(),
            sample_exchange_ids: Vec::new(),
            query_params: BTreeSet::new(),
            discovered_from: BTreeSet::new(),
            flags: Vec::new(),
            score: 0,
        }
    }

    pub fn is_id_bearing(&self) -> bool {
        self.canonical_path.contains("{id}")
            || self.canonical_path.contains("{uuid}")
            || self.canonical_path.contains("{hex}")
            || self.canonical_path.contains("{param}")
    }

    pub fn concrete_url(&self) -> Option<String> {
        let path = if let Some(sample) = self.sample_paths.first() {
            sample.clone()
        } else if !self.canonical_path.contains('{') {
            self.canonical_path.clone()
        } else {
            return None;
        };
        let default_port = (self.scheme == "http" && self.port == 80)
            || (self.scheme == "https" && self.port == 443);
        let authority = if default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        Some(format!("{}://{}{}", self.scheme, authority, path))
    }

    pub fn recompute_signals(&mut self) {
        let mut flags = Vec::new();
        let mut score: u32 = 0;

        let id_bearing = self.is_id_bearing();
        let lower_path = self.canonical_path.to_ascii_lowercase();
        let sensitive = SENSITIVE_KEYWORDS.iter().any(|kw| {
            lower_path
                .split(['/', '-', '_', '.'])
                .any(|part| part == *kw)
        });
        let mutating = self
            .methods
            .iter()
            .any(|m| matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE"));

        let profiles_with_2xx: Vec<&String> = self
            .profile_statuses
            .iter()
            .filter(|(_, sts)| sts.iter().any(|s| (200..300).contains(s)))
            .map(|(p, _)| p)
            .collect();
        let profiles_with_auth_err: Vec<&String> = self
            .profile_statuses
            .iter()
            .filter(|(_, sts)| sts.iter().any(|s| *s == 401 || *s == 403))
            .map(|(p, _)| p)
            .collect();
        let unauth_200 = self
            .profile_statuses
            .get("unauth")
            .is_some_and(|sts| sts.iter().any(|s| (200..300).contains(s)));

        let cross_profile_200 = profiles_with_2xx.len() >= 2;
        let auth_boundary = !profiles_with_2xx.is_empty() && !profiles_with_auth_err.is_empty();

        if !self.visited {
            flags.push("unvisited_frontier".to_string());
            score += if sensitive || id_bearing { 35 } else { 25 };
        }
        if id_bearing {
            flags.push("id_bearing".to_string());
            score += 20;
        }
        if cross_profile_200 {
            flags.push("cross_profile_200".to_string());
            score += if id_bearing { 45 } else { 30 };
        }
        if auth_boundary {
            flags.push("auth_boundary".to_string());
            score += if id_bearing { 35 } else { 20 };
        }
        if unauth_200 {
            flags.push("unauth_200".to_string());
            if id_bearing || sensitive {
                score += 20;
            }
        }
        if mutating {
            flags.push("mutating".to_string());
            score += 10;
        }
        if sensitive {
            flags.push("sensitive_path".to_string());
            score += 15;
        }
        if !self.response_ids.is_empty() {
            flags.push("emits_ids".to_string());
            score += 5;
        }

        self.flags = flags;
        self.score = score;
    }

    pub fn suggested_replay(&self, default_profile: Option<&str>) -> Option<Value> {
        let url = self.concrete_url()?;
        let method = if self.methods.contains("GET") || self.methods.is_empty() {
            "GET".to_string()
        } else {
            self.methods
                .iter()
                .next()
                .cloned()
                .unwrap_or_else(|| "GET".to_string())
        };
        let mut call = serde_json::Map::new();
        call.insert("url".to_string(), json!(url));
        call.insert("method".to_string(), json!(method));
        if let Some(prof) = default_profile {
            call.insert("profile".to_string(), json!(prof));
        }
        call.insert("record".to_string(), json!(true));
        Some(Value::Object(call))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeBranch {
    pub segment: String,
    pub full_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visited: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub statuses: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<TreeBranch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedTarget {
    pub host: String,
    pub canonical_path: String,
    pub visited: bool,
    pub score: u32,
    pub flags: Vec<String>,
    pub methods: Vec<String>,
    pub statuses: Vec<u16>,
    pub profiles: BTreeMap<String, Vec<u16>>,
    pub observed_ids: Vec<String>,
    pub discovered_from: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_exchange_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_replay: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeSnapshot {
    pub stats: TreeStats,
    pub hosts: BTreeMap<String, Vec<TreeBranch>>,
    pub tree_text: String,
    pub top_targets: Vec<RankedTarget>,
    pub unvisited_frontier: Vec<RankedTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TreeStats {
    pub exchanges_ingested: u64,
    pub host_count: usize,
    pub total_endpoints: usize,
    pub visited_endpoints: usize,
    pub unvisited_frontier_count: usize,
    pub id_bearing_count: usize,
    pub auth_boundary_count: usize,
    pub cross_profile_200_count: usize,
}

#[derive(Debug, Clone)]
pub struct FrontierCandidate {
    pub host: String,
    pub scheme: String,
    pub port: u16,
    pub canonical_path: String,
    pub concrete_path: String,
    pub url: String,
    pub score: u32,
    pub flags: Vec<String>,
}

/// Continuously updated live API surface tree backed by captured proxy & replay exchanges.
#[derive(Debug, Clone, Default)]
pub struct LiveApiTree {
    /// (host_lower, canonical_path) -> ApiEndpointNode
    nodes: BTreeMap<(String, String), ApiEndpointNode>,
    known_hosts: BTreeMap<String, (String, u16)>,
    pub last_ingested_exchange_id: i64,
    pub exchanges_ingested: u64,
}

impl LiveApiTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Incrementally ingests a single HTTP exchange (from proxy capture, replay, or import):
    /// updates visited endpoint metadata, profile attribution (never storing raw secrets),
    /// and passively mines response headers/JSON/HTML/JS/OpenAPI for new unvisited frontier nodes.
    pub fn ingest_exchange(
        &mut self,
        ex: &HttpExchange,
        explicit_profile: Option<&str>,
        sessions: &[SessionProfile],
        scope_rules: &[ScopeRule],
    ) {
        let host = ex.host.to_ascii_lowercase();
        let scheme = if ex.scheme.is_empty() {
            if ex.port == 443 {
                "https".to_string()
            } else {
                "http".to_string()
            }
        } else {
            ex.scheme.to_ascii_lowercase()
        };
        let port = if ex.port == 0 {
            if scheme == "https" {
                443
            } else {
                80
            }
        } else {
            ex.port
        };

        self.known_hosts
            .entry(host.clone())
            .or_insert_with(|| (scheme.clone(), port));

        let (canonical_path, observed_params) = canonicalize_path_with_params(&ex.path);
        let profile_label = explicit_profile
            .map(str::to_string)
            .unwrap_or_else(|| infer_profile_label(ex, sessions));

        let key = (host.clone(), canonical_path.clone());
        let node = self.nodes.entry(key).or_insert_with(|| {
            ApiEndpointNode::new(host.clone(), scheme.clone(), port, canonical_path.clone())
        });

        node.visited = true;
        node.hit_count += 1;
        node.scheme = scheme.clone();
        node.port = port;
        node.methods.insert(ex.method.to_ascii_uppercase());
        node.discovered_from.insert("captured".to_string());

        if let Some(status) = ex.status {
            node.statuses.insert(status);
            node.profile_statuses
                .entry(profile_label)
                .or_default()
                .insert(status);
        } else {
            node.profile_statuses.entry(profile_label).or_default();
        }

        for param in observed_params {
            if node.observed_ids.len() < MAX_OBSERVED_IDS
                && !node.observed_ids.contains(&param.value)
            {
                node.observed_ids.push(param.value);
            }
        }

        let clean_concrete = ex.path.split('?').next().unwrap_or(&ex.path).to_string();
        if !clean_concrete.is_empty()
            && node.sample_paths.len() < MAX_SAMPLE_PATHS
            && !node.sample_paths.contains(&clean_concrete)
        {
            node.sample_paths.push(clean_concrete);
        }

        if ex.id > 0
            && node.sample_exchange_ids.len() < MAX_SAMPLE_EXCHANGES
            && !node.sample_exchange_ids.contains(&ex.id)
        {
            node.sample_exchange_ids.push(ex.id);
        }

        if let Some(ref q) = ex.query {
            for pair in q.split('&') {
                let name = pair.split('=').next().unwrap_or("").trim();
                if !name.is_empty() {
                    node.query_params.insert(name.to_string());
                }
            }
        }

        // Passively mine response for links, endpoints, OpenAPI specs, and emitted IDs
        let mined = mine_response(ex);
        for rid in mined.emitted_ids {
            if node.response_ids.len() < MAX_OBSERVED_IDS && !node.response_ids.contains(&rid) {
                node.response_ids.push(rid);
            }
        }
        node.recompute_signals();

        // Register passively discovered endpoints as unvisited frontier nodes (scope-gated!)
        for disc in mined.endpoints {
            self.add_discovered_endpoint(disc, scope_rules);
        }

        if ex.id > self.last_ingested_exchange_id {
            self.last_ingested_exchange_id = ex.id;
        }
        self.exchanges_ingested += 1;
    }

    fn add_discovered_endpoint(&mut self, disc: DiscoveredEndpoint, scope_rules: &[ScopeRule]) {
        if is_static_asset_path(&disc.path) {
            return;
        }
        let host_lower = disc.host.to_ascii_lowercase();
        let has_scope = !scope_rules.is_empty();
        let allowed = if has_scope {
            is_in_scope(scope_rules, &host_lower, &disc.path)
        } else {
            // Without explicit scope rules, stay strictly on already-observed hosts
            self.known_hosts.contains_key(&host_lower)
        };
        if !allowed {
            return;
        }

        let (canonical_path, observed_params) = canonicalize_path_with_params(&disc.path);
        let key = (host_lower.clone(), canonical_path.clone());
        let node = self.nodes.entry(key).or_insert_with(|| {
            ApiEndpointNode::new(host_lower, disc.scheme, disc.port, canonical_path)
        });
        node.discovered_from.insert(disc.source);
        for m in disc.methods {
            node.methods.insert(m);
        }
        for p in observed_params {
            if node.observed_ids.len() < MAX_OBSERVED_IDS && !node.observed_ids.contains(&p.value) {
                node.observed_ids.push(p.value);
            }
        }
        let clean_concrete = disc
            .path
            .split('?')
            .next()
            .unwrap_or(&disc.path)
            .to_string();
        if !clean_concrete.is_empty()
            && !clean_concrete.contains('{')
            && node.sample_paths.len() < MAX_SAMPLE_PATHS
            && !node.sample_paths.contains(&clean_concrete)
        {
            node.sample_paths.push(clean_concrete);
        }
        node.recompute_signals();
    }

    /// Returns ranked unvisited frontier candidates eligible for guarded active probing.
    pub fn frontier_candidates(
        &self,
        host_filter: Option<&str>,
        scope_rules: &[ScopeRule],
        limit: usize,
    ) -> Vec<FrontierCandidate> {
        let mut out: Vec<FrontierCandidate> = self
            .nodes
            .values()
            .filter(|n| !n.visited)
            .filter(|n| {
                host_filter
                    .map(|h| n.host.eq_ignore_ascii_case(h))
                    .unwrap_or(true)
            })
            .filter_map(|n| {
                let concrete_path = if let Some(s) = n.sample_paths.first() {
                    s.clone()
                } else if !n.canonical_path.contains('{') {
                    n.canonical_path.clone()
                } else {
                    return None;
                };
                if !is_in_scope(scope_rules, &n.host, &concrete_path) {
                    return None;
                }
                let url = n.concrete_url()?;
                Some(FrontierCandidate {
                    host: n.host.clone(),
                    scheme: n.scheme.clone(),
                    port: n.port,
                    canonical_path: n.canonical_path.clone(),
                    concrete_path,
                    url,
                    score: n.score,
                    flags: n.flags.clone(),
                })
            })
            .collect();

        out.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.canonical_path.cmp(&b.canonical_path))
        });
        out.truncate(limit);
        out
    }

    /// Builds a structured + compact-text snapshot of the live API tree.
    pub fn snapshot(
        &self,
        host_filter: Option<&str>,
        limit: usize,
        default_profile: Option<&str>,
    ) -> TreeSnapshot {
        let filtered: Vec<&ApiEndpointNode> = self
            .nodes
            .values()
            .filter(|n| {
                host_filter
                    .map(|h| n.host.eq_ignore_ascii_case(h))
                    .unwrap_or(true)
            })
            .collect();

        let mut stats = TreeStats {
            exchanges_ingested: self.exchanges_ingested,
            total_endpoints: filtered.len(),
            ..Default::default()
        };

        let mut by_host: BTreeMap<String, Vec<&ApiEndpointNode>> = BTreeMap::new();
        for node in &filtered {
            if node.visited {
                stats.visited_endpoints += 1;
            } else {
                stats.unvisited_frontier_count += 1;
            }
            if node.flags.iter().any(|f| f == "id_bearing") {
                stats.id_bearing_count += 1;
            }
            if node.flags.iter().any(|f| f == "auth_boundary") {
                stats.auth_boundary_count += 1;
            }
            if node.flags.iter().any(|f| f == "cross_profile_200") {
                stats.cross_profile_200_count += 1;
            }
            by_host.entry(node.host.clone()).or_default().push(*node);
        }
        stats.host_count = by_host.len();

        let mut hosts_tree: BTreeMap<String, Vec<TreeBranch>> = BTreeMap::new();
        for (host, nodes) in &by_host {
            hosts_tree.insert(host.clone(), build_host_branches(nodes));
        }

        let tree_text = render_tree_text(&hosts_tree, 80);

        let to_ranked = |n: &&ApiEndpointNode| RankedTarget {
            host: n.host.clone(),
            canonical_path: n.canonical_path.clone(),
            visited: n.visited,
            score: n.score,
            flags: n.flags.clone(),
            methods: n.methods.iter().cloned().collect(),
            statuses: n.statuses.iter().copied().collect(),
            profiles: n
                .profile_statuses
                .iter()
                .map(|(k, v)| (k.clone(), v.iter().copied().collect()))
                .collect(),
            observed_ids: n.observed_ids.clone(),
            discovered_from: n.discovered_from.iter().cloned().collect(),
            sample_exchange_id: n.sample_exchange_ids.first().copied(),
            suggested_replay: n.suggested_replay(default_profile),
        };

        let mut all_ranked: Vec<RankedTarget> = filtered.iter().map(to_ranked).collect();
        all_ranked.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.visited.cmp(&b.visited))
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.canonical_path.cmp(&b.canonical_path))
        });

        let mut unvisited_frontier: Vec<RankedTarget> = filtered
            .iter()
            .filter(|n| !n.visited)
            .map(to_ranked)
            .collect();
        unvisited_frontier.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.host.cmp(&b.host))
                .then_with(|| a.canonical_path.cmp(&b.canonical_path))
        });

        all_ranked.truncate(limit);
        unvisited_frontier.truncate(limit);

        TreeSnapshot {
            stats,
            hosts: hosts_tree,
            tree_text,
            top_targets: all_ranked,
            unvisited_frontier,
        }
    }
}

/// Attributes an exchange to a named `SessionProfile` (if headers match), `"unauth"` if no
/// auth headers are present, or a non-reversible opaque fingerprint `"auth#<8hex>"`.
/// NEVER stores or exposes raw credentials, cookies, or tokens.
fn infer_profile_label(ex: &HttpExchange, sessions: &[SessionProfile]) -> String {
    for prof in sessions {
        if prof.set_headers.is_empty() {
            continue;
        }
        let all_match = prof.set_headers.iter().all(|(k, v)| {
            ex.req_header(k)
                .is_some_and(|actual| actual.trim() == v.trim())
        });
        if all_match {
            return prof.name.clone();
        }
    }

    let auth = ex.req_header("authorization").map(str::trim).unwrap_or("");
    let cookie = ex.req_header("cookie").map(str::trim).unwrap_or("");
    let api_key = ex.req_header("x-api-key").map(str::trim).unwrap_or("");

    if auth.is_empty() && cookie.is_empty() && api_key.is_empty() {
        return "unauth".to_string();
    }

    // Non-reversible 32-bit FNV-1a fingerprint so distinct sessions group cleanly without leaking secrets
    let mut hash: u32 = 0x811c_9dc5;
    for part in [auth, "|", cookie, "|", api_key] {
        for b in part.as_bytes() {
            hash ^= u32::from(*b);
            hash = hash.wrapping_mul(0x0100_0193);
        }
    }
    format!("auth#{hash:08x}")
}

struct DiscoveredEndpoint {
    host: String,
    scheme: String,
    port: u16,
    path: String,
    methods: Vec<String>,
    source: String,
}

struct MinedResponse {
    endpoints: Vec<DiscoveredEndpoint>,
    emitted_ids: Vec<String>,
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    STATIC_ASSET_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn resolve_candidate_url(
    raw: &str,
    base_scheme: &str,
    base_host: &str,
    base_port: u16,
    base_path: &str,
) -> Option<(String, String, u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("javascript:")
        || trimmed.starts_with("mailto:")
        || trimmed.starts_with("data:")
        || trimmed.starts_with('#')
    {
        return None;
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = Url::parse(trimmed).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let host = parsed.host_str()?.to_ascii_lowercase();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path = if parsed.path().is_empty() {
            "/".to_string()
        } else {
            parsed.path().to_string()
        };
        return Some((scheme, host, port, path));
    }

    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        let path = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
        if path.len() > 256 || path.contains(' ') {
            return None;
        }
        return Some((
            base_scheme.to_string(),
            base_host.to_ascii_lowercase(),
            base_port,
            path.to_string(),
        ));
    }

    // Relative path with Location/Link headers
    let default_port =
        (base_scheme == "http" && base_port == 80) || (base_scheme == "https" && base_port == 443);
    let authority = if default_port {
        base_host.to_string()
    } else {
        format!("{base_host}:{base_port}")
    };
    let base_url = Url::parse(&format!("{base_scheme}://{authority}{base_path}")).ok()?;
    let joined = base_url.join(trimmed).ok()?;
    let scheme = joined.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = joined.host_str()?.to_ascii_lowercase();
    let port = joined
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some((scheme, host, port, joined.path().to_string()))
}

fn mine_response(ex: &HttpExchange) -> MinedResponse {
    let mut endpoints = Vec::new();
    let mut emitted_ids = Vec::new();

    let base_scheme = if ex.scheme.is_empty() {
        "https"
    } else {
        ex.scheme.as_str()
    };
    let base_host = ex.host.as_str();
    let base_port = if ex.port == 0 {
        if base_scheme == "https" {
            443
        } else {
            80
        }
    } else {
        ex.port
    };

    // 1. Location & Link headers
    for hdr in &ex.res_headers {
        if hdr.name.eq_ignore_ascii_case("location") {
            if let Some((scheme, host, port, path)) =
                resolve_candidate_url(&hdr.value, base_scheme, base_host, base_port, &ex.path)
            {
                endpoints.push(DiscoveredEndpoint {
                    host,
                    scheme,
                    port,
                    path,
                    methods: vec!["GET".to_string()],
                    source: "location_header".to_string(),
                });
            }
        } else if hdr.name.eq_ignore_ascii_case("link") {
            for cap in link_header_re().captures_iter(&hdr.value) {
                if let Some(m) = cap.get(1) {
                    if let Some((scheme, host, port, path)) = resolve_candidate_url(
                        m.as_str(),
                        base_scheme,
                        base_host,
                        base_port,
                        &ex.path,
                    ) {
                        endpoints.push(DiscoveredEndpoint {
                            host,
                            scheme,
                            port,
                            path,
                            methods: vec!["GET".to_string()],
                            source: "link_header".to_string(),
                        });
                    }
                }
            }
        }
    }

    if ex.res_body.is_empty() {
        return MinedResponse {
            endpoints,
            emitted_ids,
        };
    }

    let decompressed = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
    let slice = if decompressed.len() > MAX_MINE_BODY_BYTES {
        &decompressed[..MAX_MINE_BODY_BYTES]
    } else {
        &decompressed[..]
    };

    let ct = ex
        .content_type
        .as_deref()
        .or_else(|| ex.res_header("content-type"))
        .unwrap_or("")
        .to_ascii_lowercase();

    let trimmed_start = slice
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    let looks_json = ct.contains("json") || trimmed_start == b'{' || trimmed_start == b'[';

    if looks_json {
        if let Ok(val) = serde_json::from_slice::<Value>(slice) {
            // Check for OpenAPI / Swagger spec
            if let Some(obj) = val.as_object() {
                if (obj.contains_key("openapi") || obj.contains_key("swagger"))
                    && obj.get("paths").and_then(Value::as_object).is_some()
                {
                    if let Some(paths_map) = obj.get("paths").and_then(Value::as_object) {
                        for (raw_path, item) in paths_map {
                            let mut methods = Vec::new();
                            if let Some(item_obj) = item.as_object() {
                                for k in item_obj.keys() {
                                    let up = k.to_ascii_uppercase();
                                    if matches!(
                                        up.as_str(),
                                        "GET"
                                            | "POST"
                                            | "PUT"
                                            | "PATCH"
                                            | "DELETE"
                                            | "HEAD"
                                            | "OPTIONS"
                                    ) {
                                        methods.push(up);
                                    }
                                }
                            }
                            if raw_path.starts_with('/') {
                                endpoints.push(DiscoveredEndpoint {
                                    host: base_host.to_ascii_lowercase(),
                                    scheme: base_scheme.to_string(),
                                    port: base_port,
                                    path: raw_path.clone(),
                                    methods,
                                    source: "openapi".to_string(),
                                });
                            }
                        }
                    }
                }
            }

            let mut visited_nodes = 0usize;
            walk_json_for_discovery(
                &val,
                None,
                0,
                &mut visited_nodes,
                base_scheme,
                base_host,
                base_port,
                &ex.path,
                &mut endpoints,
                &mut emitted_ids,
            );
        }
    }

    if ct.contains("javascript")
        || ct.contains("ecmascript")
        || ct.contains("html")
        || ct.contains("text/plain")
        || ct.is_empty()
    {
        if let Ok(text) = std::str::from_utf8(slice) {
            let source_label = if ct.contains("html") {
                "html_js"
            } else {
                "js_bundle"
            };
            for candidate in extract_js_endpoints(text) {
                if let Some((scheme, host, port, path)) =
                    resolve_candidate_url(&candidate, base_scheme, base_host, base_port, &ex.path)
                {
                    endpoints.push(DiscoveredEndpoint {
                        host,
                        scheme,
                        port,
                        path,
                        methods: Vec::new(),
                        source: source_label.to_string(),
                    });
                }
            }
            if ct.contains("html") {
                for cap in html_link_re().captures_iter(text) {
                    if let Some(m) = cap.get(1) {
                        let cand = m.as_str().trim();
                        if cand.starts_with('/')
                            || cand.starts_with("http://")
                            || cand.starts_with("https://")
                        {
                            if let Some((scheme, host, port, path)) = resolve_candidate_url(
                                cand,
                                base_scheme,
                                base_host,
                                base_port,
                                &ex.path,
                            ) {
                                endpoints.push(DiscoveredEndpoint {
                                    host,
                                    scheme,
                                    port,
                                    path,
                                    methods: vec!["GET".to_string()],
                                    source: "html_link".to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    MinedResponse {
        endpoints,
        emitted_ids,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_json_for_discovery(
    val: &Value,
    parent_key: Option<&str>,
    depth: usize,
    visited_nodes: &mut usize,
    base_scheme: &str,
    base_host: &str,
    base_port: u16,
    base_path: &str,
    endpoints: &mut Vec<DiscoveredEndpoint>,
    emitted_ids: &mut Vec<String>,
) {
    if depth > MAX_JSON_WALK_DEPTH || *visited_nodes >= MAX_JSON_WALK_NODES {
        return;
    }
    *visited_nodes += 1;

    match val {
        Value::Object(map) => {
            for (k, v) in map {
                walk_json_for_discovery(
                    v,
                    Some(k.as_str()),
                    depth + 1,
                    visited_nodes,
                    base_scheme,
                    base_host,
                    base_port,
                    base_path,
                    endpoints,
                    emitted_ids,
                );
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(100) {
                walk_json_for_discovery(
                    item,
                    parent_key,
                    depth + 1,
                    visited_nodes,
                    base_scheme,
                    base_host,
                    base_port,
                    base_path,
                    endpoints,
                    emitted_ids,
                );
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(k) = parent_key {
                let kl = k.to_ascii_lowercase();
                let is_id_key = ID_JSON_KEYS.contains(&kl.as_str())
                    || kl.ends_with("_id")
                    || kl.ends_with("_uuid");
                if is_id_key
                    && !trimmed.is_empty()
                    && trimmed.len() <= 64
                    && (uuid_re().is_match(trimmed)
                        || trimmed.chars().all(|c| c.is_ascii_digit())
                        || hex_re().is_match(trimmed))
                    && emitted_ids.len() < MAX_OBSERVED_IDS
                    && !emitted_ids.iter().any(|x| x == trimmed)
                {
                    emitted_ids.push(trimmed.to_string());
                }
                let is_link_key = LINK_JSON_KEYS.contains(&kl.as_str())
                    || kl.ends_with("_url")
                    || kl.ends_with("_href")
                    || kl.ends_with("_link");
                if is_link_key
                    && (trimmed.starts_with('/')
                        || trimmed.starts_with("http://")
                        || trimmed.starts_with("https://"))
                {
                    if let Some((scheme, host, port, path)) =
                        resolve_candidate_url(trimmed, base_scheme, base_host, base_port, base_path)
                    {
                        endpoints.push(DiscoveredEndpoint {
                            host,
                            scheme,
                            port,
                            path,
                            methods: vec!["GET".to_string()],
                            source: "json_href".to_string(),
                        });
                    }
                    return;
                }
            }

            // Even outside link keys, catch explicit http(s):// URLs or /api/... /v1/... paths
            if trimmed.starts_with("http://")
                || trimmed.starts_with("https://")
                || trimmed.starts_with("/api/")
                || trimmed.starts_with("/v1/")
                || trimmed.starts_with("/v2/")
                || trimmed.starts_with("/v3/")
                || trimmed.starts_with("/graphql")
            {
                if let Some((scheme, host, port, path)) =
                    resolve_candidate_url(trimmed, base_scheme, base_host, base_port, base_path)
                {
                    endpoints.push(DiscoveredEndpoint {
                        host,
                        scheme,
                        port,
                        path,
                        methods: Vec::new(),
                        source: "json_path".to_string(),
                    });
                }
            }
        }
        Value::Number(n) => {
            if let Some(k) = parent_key {
                let kl = k.to_ascii_lowercase();
                if (ID_JSON_KEYS.contains(&kl.as_str()) || kl.ends_with("_id"))
                    && (n.is_i64() || n.is_u64())
                {
                    let s = n.to_string();
                    if emitted_ids.len() < MAX_OBSERVED_IDS && !emitted_ids.contains(&s) {
                        emitted_ids.push(s);
                    }
                }
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct TrieNode<'a> {
    endpoint: Option<&'a ApiEndpointNode>,
    children: BTreeMap<String, TrieNode<'a>>,
}

fn build_host_branches(nodes: &[&ApiEndpointNode]) -> Vec<TreeBranch> {
    let mut root = TrieNode::default();
    for &node in nodes {
        let segs: Vec<&str> = node
            .canonical_path
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if segs.is_empty() {
            root.children.entry("/".to_string()).or_default().endpoint = Some(node);
            continue;
        }
        let mut cur = &mut root;
        for seg in segs {
            cur = cur.children.entry(seg.to_string()).or_default();
        }
        cur.endpoint = Some(node);
    }

    fn convert(prefix: &str, children: BTreeMap<String, TrieNode<'_>>) -> Vec<TreeBranch> {
        let mut out = Vec::new();
        for (seg, tn) in children {
            let full_path = if seg == "/" {
                "/".to_string()
            } else if prefix.is_empty() {
                format!("/{seg}")
            } else {
                format!("{prefix}/{seg}")
            };
            let child_branches = convert(&full_path, tn.children);
            let (visited, methods, statuses, flags, score) = match tn.endpoint {
                Some(ep) => (
                    Some(ep.visited),
                    ep.methods.iter().cloned().collect(),
                    ep.statuses.iter().copied().collect(),
                    ep.flags.clone(),
                    Some(ep.score),
                ),
                None => (None, Vec::new(), Vec::new(), Vec::new(), None),
            };
            out.push(TreeBranch {
                segment: seg,
                full_path,
                visited,
                methods,
                statuses,
                flags,
                score,
                children: child_branches,
            });
        }
        out
    }

    convert("", root.children)
}

fn render_tree_text(hosts: &BTreeMap<String, Vec<TreeBranch>>, max_lines: usize) -> String {
    let mut lines = Vec::new();
    for (host, branches) in hosts {
        if lines.len() >= max_lines {
            break;
        }
        lines.push(host.clone());
        render_branches(branches, "", &mut lines, max_lines);
    }
    if lines.len() >= max_lines {
        lines.push(
            "... (truncated; pass host or inspect top_targets/unvisited_frontier)".to_string(),
        );
    }
    lines.join("\n")
}

fn render_branches(
    branches: &[TreeBranch],
    indent: &str,
    lines: &mut Vec<String>,
    max_lines: usize,
) {
    let total = branches.len();
    for (idx, b) in branches.iter().enumerate() {
        if lines.len() >= max_lines {
            return;
        }
        let is_last = idx + 1 == total;
        let connector = if is_last { "└─ " } else { "├─ " };
        let label = if b.segment == "/" {
            "/".to_string()
        } else {
            format!("/{}", b.segment)
        };
        let mut meta = Vec::new();
        if let Some(visited) = b.visited {
            if !visited {
                meta.push("UNVISITED".to_string());
            }
            if !b.methods.is_empty() {
                meta.push(b.methods.join(","));
            }
            if !b.statuses.is_empty() {
                let sts: Vec<String> = b.statuses.iter().map(u16::to_string).collect();
                meta.push(sts.join(","));
            }
            if let Some(sc) = b.score {
                if sc > 0 {
                    meta.push(format!("score={sc}"));
                }
            }
            if !b.flags.is_empty() {
                meta.push(format!("[{}]", b.flags.join(",")));
            }
        }
        if meta.is_empty() {
            lines.push(format!("{indent}{connector}{label}"));
        } else {
            lines.push(format!("{indent}{connector}{label}  {}", meta.join(" ")));
        }
        let next_indent = format!("{indent}{}", if is_last { "   " } else { "│  " });
        render_branches(&b.children, &next_indent, lines, max_lines);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use looper_core::HeaderPair;

    fn make_ex(id: i64, method: &str, path: &str, status: u16) -> HttpExchange {
        HttpExchange {
            id,
            timestamp_ms: 1_700_000_000_000 + id,
            scheme: "https".to_string(),
            host: "hpanel.hostinger.com".to_string(),
            port: 443,
            method: method.to_string(),
            path: path.to_string(),
            query: None,
            http_version: "HTTP/1.1".to_string(),
            req_headers: Vec::new(),
            req_body: Vec::new(),
            status: Some(status),
            res_headers: vec![HeaderPair::new("content-type", "application/json")],
            res_body: Vec::new(),
            duration_ms: 12,
            content_type: Some("application/json".to_string()),
            tags: Vec::new(),
            note: None,
            source: "proxy".to_string(),
        }
    }

    #[test]
    fn canonicalizes_uuid_numeric_and_hex_ids_without_touching_versions() {
        let (c1, p1) = canonicalize_path_with_params(
            "/api/v2/stores/550e8400-e29b-41d4-a716-446655440000/orders/42",
        );
        assert_eq!(c1, "/api/v2/stores/{uuid}/orders/{id}");
        assert_eq!(p1.len(), 2);
        assert_eq!(p1[0].kind, "uuid");
        assert_eq!(p1[1].kind, "id");
        assert_eq!(p1[1].value, "42");

        let (c2, p2) = canonicalize_path_with_params("/api/v1/blobs/507f1f77bcf86cd799439011");
        assert_eq!(c2, "/api/v1/blobs/{hex}");
        assert_eq!(p2[0].kind, "hex");
    }

    #[test]
    fn live_tree_mines_json_headers_js_openapi_and_ranks_auth_boundaries() {
        let mut tree = LiveApiTree::new();
        let scope = vec![
            ScopeRule {
                include: true,
                host_pattern: "hpanel.hostinger.com".to_string(),
                path_prefix: None,
            },
            ScopeRule {
                include: false,
                host_pattern: "*.sentry.io".to_string(),
                path_prefix: None,
            },
        ];
        let sessions = vec![
            SessionProfile {
                name: "admin".to_string(),
                description: None,
                set_headers: BTreeMap::from([(
                    "Authorization".to_string(),
                    "Bearer admin-secret-tok".to_string(),
                )]),
                remove_headers: Vec::new(),
                cookies: Vec::new(),
            },
            SessionProfile {
                name: "member".to_string(),
                description: None,
                set_headers: BTreeMap::from([(
                    "Authorization".to_string(),
                    "Bearer member-secret-tok".to_string(),
                )]),
                remove_headers: Vec::new(),
                cookies: Vec::new(),
            },
        ];

        // 1. Admin GET /api/v1/stores/101 returns JSON with nested href + out-of-scope URL + IDs
        let mut ex1 = make_ex(1, "GET", "/api/v1/stores/101", 200);
        ex1.req_headers
            .push(HeaderPair::new("Authorization", "Bearer admin-secret-tok"));
        ex1.res_headers.push(HeaderPair::new(
            "Link",
            "<https://hpanel.hostinger.com/api/v1/stores/101/invoices>; rel=\"invoices\"",
        ));
        ex1.res_body = serde_json::to_vec(&json!({
            "store_id": 101,
            "href": "/api/v1/stores/101/billing",
            "sentry": "https://o1.ingest.sentry.io/api/1/envelope/"
        }))
        .unwrap();
        tree.ingest_exchange(&ex1, None, &sessions, &scope);

        // 2. Member also gets 200 on /api/v1/stores/102 -> triggers cross_profile_200 + id_bearing!
        let mut ex2 = make_ex(2, "GET", "/api/v1/stores/102", 200);
        ex2.req_headers
            .push(HeaderPair::new("Authorization", "Bearer member-secret-tok"));
        tree.ingest_exchange(&ex2, None, &sessions, &scope);

        // 3. Unauth gets 403 on /api/v1/stores/101 -> triggers auth_boundary!
        let ex3 = make_ex(3, "GET", "/api/v1/stores/101", 403);
        tree.ingest_exchange(&ex3, None, &sessions, &scope);

        // 4. JS bundle reveals an unvisited admin endpoint + static image (ignored)
        let mut ex4 = make_ex(4, "GET", "/app.js", 200);
        ex4.content_type = Some("application/javascript".to_string());
        ex4.res_body = br#"fetch("/api/v1/admin/export"); img="/logo.png";"#.to_vec();
        tree.ingest_exchange(&ex4, None, &sessions, &scope);

        let snap = tree.snapshot(None, 25, Some("admin"));
        assert_eq!(snap.stats.exchanges_ingested, 4);
        assert!(snap.stats.unvisited_frontier_count >= 3);
        assert!(snap.stats.cross_profile_200_count >= 1);
        assert!(snap.stats.auth_boundary_count >= 1);

        // Out-of-scope sentry.io MUST NOT appear in tree!
        assert!(!snap.hosts.contains_key("o1.ingest.sentry.io"));
        // Static asset MUST NOT appear in frontier!
        assert!(!snap
            .unvisited_frontier
            .iter()
            .any(|f| f.canonical_path.ends_with(".png")));

        // Raw secret tokens MUST NEVER appear anywhere in serialized tree snapshot!
        let snap_json = serde_json::to_string(&snap).unwrap();
        assert!(!snap_json.contains("admin-secret-tok"));
        assert!(!snap_json.contains("member-secret-tok"));

        // Top target should be the cross-profile + auth-boundary + id-bearing /api/v1/stores/{id}
        let top = &snap.top_targets[0];
        assert_eq!(top.canonical_path, "/api/v1/stores/{id}");
        assert!(top.flags.contains(&"cross_profile_200".to_string()));
        assert!(top.flags.contains(&"auth_boundary".to_string()));
        assert!(top.flags.contains(&"id_bearing".to_string()));
        assert!(top.observed_ids.contains(&"101".to_string()));
        assert!(top.observed_ids.contains(&"102".to_string()));

        // Frontier should include passively discovered endpoints with ready-to-paste ml_replay calls
        assert!(snap
            .unvisited_frontier
            .iter()
            .any(|f| f.canonical_path == "/api/v1/admin/export" && f.suggested_replay.is_some()));
        assert!(snap
            .unvisited_frontier
            .iter()
            .any(|f| f.canonical_path == "/api/v1/stores/{id}/billing"));
        assert!(snap
            .unvisited_frontier
            .iter()
            .any(|f| f.canonical_path == "/api/v1/stores/{id}/invoices"));
    }
}
