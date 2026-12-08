use crate::features::{
    apply_output_control, extract_var_from_exchange, render_template, render_value_templates,
    HostRateLimiter, OutputControl,
};
use base64::Engine;
use chrono::Utc;
use looper_analyze::{
    analyze_exchange, build_sitemap, canonicalize_path_with_params, decompress_body,
    extract_js_endpoints, find_jwts_in_exchange, infer_openapi, parse_graphql_request,
    parse_sse_events, trace_provenance, LiveApiTree,
};
use looper_core::{
    is_in_scope, CookieEntry, Finding, HeaderPair, HistoryFilter, HttpExchange, LooperError,
    MatchReplaceRule, Result, SavedFlow, ScopeRule, SessionProfile, Severity,
};
use looper_proxy::{
    BreakpointRule, CapturedEvent, CertificateAuthority, InterceptDecision, ProxyConfig,
    ProxyHandle, ProxyServer,
};
use looper_replay::{
    apply_session_profile, apply_set_cookies_to_headers, apply_set_cookies_to_profile_with_origin,
    diff_exchanges, encode_form_urlencoded, encode_multipart_form,
    extract_auth_profile_from_exchange, extract_set_cookies, format_cookie_header, gzip_bytes,
    import_profile_payload, inspect_profile_session, parse_cookie_header, run_auth_matrix,
    ExchangeDiff, MultipartPart, ParsedSetCookie, ReplayClient, ReplayOverrides, ReplayRequest,
};
use looper_store::{export_burp_xml, export_curl, export_markdown, export_raw_http, LooperStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{error, warn};
use url::Url;

const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
pub struct RpcRequest {
    #[serde(default)]
    pub id: Value,
    pub op: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct RpcResponse {
    pub id: Value,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl RpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, error: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(error.into()),
        }
    }
}

struct RunningProxy {
    handle: ProxyHandle,
    addr: SocketAddr,
    ca_cert_path: Option<PathBuf>,
    scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    match_rules: Arc<RwLock<Vec<MatchReplaceRule>>>,
    recorder_task: JoinHandle<()>,
}

pub struct DaemonState {
    store: Arc<LooperStore>,
    default_ca_dir: PathBuf,
    bodies_dir: PathBuf,
    proxy: Option<RunningProxy>,
    breakpoint_rules: Vec<BreakpointRule>,
    live_tree: Arc<RwLock<LiveApiTree>>,
    host_limits: Arc<HostRateLimiter>,
}

impl DaemonState {
    pub fn new(store: Arc<LooperStore>, default_ca_dir: PathBuf) -> Self {
        let live_tree = Arc::new(RwLock::new(LiveApiTree::new()));
        let _ = sync_live_tree_from_store(&store, &live_tree);
        let bodies_dir = default_ca_dir
            .parent()
            .unwrap_or(default_ca_dir.as_path())
            .join("bodies");
        Self {
            store,
            default_ca_dir,
            bodies_dir,
            proxy: None,
            breakpoint_rules: Vec::new(),
            live_tree,
            host_limits: Arc::new(HostRateLimiter::new()),
        }
    }

    pub async fn shutdown(&mut self) {
        if let Some(running) = self.proxy.take() {
            running.handle.shutdown().await;
            let _ = running.recorder_task.await;
        }
    }

    pub async fn handle_request(&mut self, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        let res = match req.op.as_str() {
            "proxy_start" => self.op_proxy_start(req.params).await,
            "proxy_stop" => self.op_proxy_stop().await,
            "proxy_status" => self.op_proxy_status(),
            "proxy_set_scope" => self.op_proxy_set_scope(req.params),
            "proxy_set_rules" => self.op_proxy_set_rules(req.params),
            "proxy_set_rate_limit" => self.op_proxy_set_rate_limit(req.params),
            "proxy_breakpoints" => self.op_proxy_breakpoints(req.params),
            "proxy_resolve_breakpoint" => self.op_proxy_resolve_breakpoint(req.params),
            "history" => self.op_history(req.params),
            "inspect" => self.op_inspect(req.params),
            "replay" => self.op_replay(req.params).await,
            "diff" => self.op_diff(req.params).await,
            "analyze" => self.op_analyze(req.params).await,
            "project" => self.op_project(req.params),
            other => Err(LooperError::InvalidInput(format!("unknown op: {other}"))),
        };

        match res {
            Ok(val) => RpcResponse::ok(id, val),
            Err(e) => RpcResponse::err(id, e.to_string()),
        }
    }

    async fn op_proxy_start(&mut self, params: Value) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct Params {
            listen: Option<String>,
            ca_dir: Option<String>,
            #[serde(default)]
            accept_invalid_upstream_certs: bool,
        }

        let p: Params = parse_params(params)?;
        if let Some(ref running) = self.proxy {
            return Err(LooperError::Proxy(format!(
                "proxy already running on {}",
                running.addr
            )));
        }

        let listen_str = p.listen.unwrap_or_else(|| "127.0.0.1:8080".to_string());
        let bind_addr: SocketAddr = listen_str.parse().map_err(|e| {
            LooperError::InvalidInput(format!("invalid listen address '{listen_str}': {e}"))
        })?;

        let ca_dir = p
            .ca_dir
            .map(PathBuf::from)
            .unwrap_or_else(|| self.default_ca_dir.clone());
        let ca = Arc::new(CertificateAuthority::load_or_generate(&ca_dir)?);
        let ca_cert_path = ca.ca_cert_path().map(Path::to_path_buf);

        let scope_rules = Arc::new(RwLock::new(self.store.load_scope_rules()?));
        let match_rules = Arc::new(RwLock::new(self.store.load_match_rules()?));

        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let recorder_task = spawn_recorder_with_tree(
            Arc::clone(&self.store),
            event_rx,
            Some(Arc::clone(&self.live_tree)),
        );

        let server = ProxyServer::new(
            ProxyConfig {
                bind_addr,
                accept_invalid_upstream_certs: p.accept_invalid_upstream_certs,
            },
            ca,
            event_tx,
            Arc::clone(&scope_rules),
            Arc::clone(&match_rules),
        );

        let handle = match server.start().await {
            Ok(h) => h,
            Err(e) => {
                recorder_task.abort();
                return Err(e);
            }
        };
        let addr = handle.addr();
        if !self.breakpoint_rules.is_empty() {
            if let Ok(mut guard) = handle.breakpoints.write() {
                *guard = self.breakpoint_rules.clone();
            }
        }

        self.proxy = Some(RunningProxy {
            handle,
            addr,
            ca_cert_path: ca_cert_path.clone(),
            scope_rules,
            match_rules,
            recorder_task,
        });

        let proxy_url = format!("http://{addr}");
        Ok(json!({
            "running": true,
            "listen": addr.to_string(),
            "proxy_url": proxy_url,
            "ca_cert_path": ca_cert_path.map(|p| p.display().to_string()),
            "browser_bridge_hint": format!("browser_session(action='open', proxy='{proxy_url}') or proxy='looper'"),
        }))
    }

    async fn op_proxy_stop(&mut self) -> Result<Value> {
        if let Some(running) = self.proxy.take() {
            let addr = running.addr;
            running.handle.shutdown().await;
            let _ = running.recorder_task.await;
            Ok(json!({
                "running": false,
                "stopped_listen": addr.to_string(),
            }))
        } else {
            Ok(json!({
                "running": false,
            }))
        }
    }

    fn op_proxy_status(&self) -> Result<Value> {
        let scope_rules = self.store.load_scope_rules()?;
        let match_rules = self.store.load_match_rules()?;
        let rate_limits = self.host_limits.list_policies();
        match &self.proxy {
            Some(running) => Ok(json!({
                "running": true,
                "listen": running.addr.to_string(),
                "proxy_url": format!("http://{}", running.addr),
                "ca_cert_path": running.ca_cert_path.as_ref().map(|p| p.display().to_string()),
                "scope_rule_count": scope_rules.len(),
                "match_rule_count": match_rules.len(),
                "rate_limits": rate_limits,
            })),
            None => Ok(json!({
                "running": false,
                "listen": Value::Null,
                "proxy_url": Value::Null,
                "ca_cert_path": Value::Null,
                "scope_rule_count": scope_rules.len(),
                "match_rule_count": match_rules.len(),
                "rate_limits": rate_limits,
            })),
        }
    }

    fn op_proxy_set_rate_limit(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Deserialize)]
        struct Params {
            #[serde(default = "default_star")]
            host: String,
            #[serde(default)]
            min_interval_ms: u64,
            #[serde(default)]
            max_concurrency: usize,
        }
        fn default_star() -> String {
            "*".to_string()
        }
        let p: Params = parse_params(params)?;
        self.host_limits
            .set_policy(&p.host, p.min_interval_ms, p.max_concurrency);
        Ok(json!({
            "ok": true,
            "host": p.host,
            "min_interval_ms": p.min_interval_ms,
            "max_concurrency": p.max_concurrency,
            "rate_limits": self.host_limits.list_policies(),
        }))
    }

    fn op_proxy_set_scope(&mut self, params: Value) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct Params {
            include: Option<Value>,
            allow: Option<Value>,
            exclude: Option<Value>,
            deny: Option<Value>,
            rules: Option<Vec<Value>>,
        }
        let p: Params = parse_params(params)?;
        if p.include.is_none()
            && p.allow.is_none()
            && p.exclude.is_none()
            && p.deny.is_none()
            && p.rules.is_none()
        {
            return Err(LooperError::InvalidInput(
                "set_scope requires 'include'/'allow', 'exclude'/'deny', or 'rules'. Example: {\"action\":\"set_scope\",\"include\":[\"api.example.com\"],\"exclude\":[\"*.sentry.io\"]}".to_string(),
            ));
        }

        let mut rules: Vec<ScopeRule> = Vec::new();
        for inc in [p.include, p.allow].into_iter().flatten() {
            for pat in parse_string_or_list(inc, "include")? {
                rules.push(build_scope_rule(true, &pat, None)?);
            }
        }
        if let Some(raw_rules) = p.rules {
            for item in raw_rules {
                rules.push(parse_scope_rule_value(item)?);
            }
        }
        for exc in [p.exclude, p.deny].into_iter().flatten() {
            for pat in parse_string_or_list(exc, "exclude")? {
                rules.push(build_scope_rule(false, &pat, None)?);
            }
        }

        self.store.save_scope_rules(&rules)?;
        if let Some(ref running) = self.proxy {
            if let Ok(mut guard) = running.scope_rules.write() {
                *guard = rules.clone();
            }
        }
        Ok(json!({
            "saved": true,
            "count": rules.len(),
            "rules": rules,
        }))
    }

    fn op_proxy_set_rules(&mut self, params: Value) -> Result<Value> {
        #[derive(Debug, Deserialize)]
        struct Params {
            rules: Vec<MatchReplaceRule>,
        }
        let p: Params = parse_params(params)?;
        self.store.save_match_rules(&p.rules)?;
        if let Some(ref running) = self.proxy {
            if let Ok(mut guard) = running.match_rules.write() {
                *guard = p.rules.clone();
            }
        }
        Ok(json!({
            "saved": true,
            "count": p.rules.len(),
        }))
    }

    fn op_proxy_breakpoints(&mut self, params: Value) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct BpInput {
            name: Option<String>,
            enabled: Option<bool>,
            host_pattern: Option<String>,
            host: Option<String>,
            pattern: Option<String>,
            path_prefix: Option<String>,
            method: Option<String>,
        }
        #[derive(Debug, Default, Deserialize)]
        struct Params {
            rules: Option<Vec<BpInput>>,
            breakpoints: Option<Vec<BpInput>>,
        }
        let p: Params = parse_params(params)?;
        if let Some(raw_rules) = p.rules.or(p.breakpoints) {
            let rules: Vec<BreakpointRule> = raw_rules
                .into_iter()
                .enumerate()
                .map(|(idx, r)| BreakpointRule {
                    name: r.name.unwrap_or_else(|| format!("bp-{}", idx + 1)),
                    enabled: r.enabled.unwrap_or(true),
                    host_pattern: r
                        .host_pattern
                        .or(r.host)
                        .or(r.pattern)
                        .unwrap_or_else(|| "*".to_string()),
                    path_prefix: r.path_prefix,
                    method: r.method,
                })
                .collect();
            self.breakpoint_rules = rules.clone();
            if let Some(ref running) = self.proxy {
                if let Ok(mut guard) = running.handle.breakpoints.write() {
                    *guard = rules;
                }
            }
        }
        let pending = match &self.proxy {
            Some(running) => running.handle.list_pending(),
            None => Vec::new(),
        };
        Ok(json!({
            "running": self.proxy.is_some(),
            "rules": self.breakpoint_rules,
            "pending": pending,
        }))
    }

    fn op_proxy_resolve_breakpoint(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct OverrideParams {
            #[serde(default)]
            set_headers: Vec<HeaderPair>,
            headers: Option<Value>,
            body: Option<String>,
            body_base64: Option<String>,
        }
        #[derive(Debug, Deserialize)]
        struct Params {
            id: u64,
            decision: String,
            #[serde(rename = "override")]
            override_data: Option<OverrideParams>,
        }
        let p: Params = parse_params(params)?;
        let Some(ref running) = self.proxy else {
            return Err(LooperError::Proxy("proxy is not running".to_string()));
        };

        let parse_override = |ov: OverrideParams| -> Result<(Vec<HeaderPair>, Option<Vec<u8>>)> {
            let mut set_headers = ov.set_headers;
            if let Some(hdrs) = ov.headers {
                set_headers.extend(parse_headers_value(hdrs)?);
            }
            let body = if let Some(b64) = ov.body_base64 {
                Some(
                    base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| {
                            LooperError::InvalidInput(format!("invalid body_base64: {e}"))
                        })?,
                )
            } else {
                ov.body.map(String::into_bytes)
            };
            Ok((set_headers, body))
        };

        let decision = match p.decision.to_ascii_lowercase().as_str() {
            "forward" | "continue" => {
                if let Some(ov) = p.override_data {
                    let (set_headers, body) = parse_override(ov)?;
                    if !set_headers.is_empty() || body.is_some() {
                        InterceptDecision::Modify { set_headers, body }
                    } else {
                        InterceptDecision::Forward
                    }
                } else {
                    InterceptDecision::Forward
                }
            }
            "drop" => InterceptDecision::Drop,
            "modify" => {
                let (set_headers, body) = parse_override(p.override_data.unwrap_or_default())?;
                InterceptDecision::Modify { set_headers, body }
            }
            other => {
                return Err(LooperError::InvalidInput(format!(
                    "invalid breakpoint decision '{other}' (expected forward|continue|drop|modify)"
                )))
            }
        };

        let resolved = running.handle.resolve_pending(p.id, decision);
        Ok(json!({
            "resolved": resolved,
            "id": p.id,
            "decision": p.decision,
        }))
    }

    fn op_history(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct Params {
            #[serde(flatten)]
            filter: HistoryFilter,
            #[serde(default)]
            in_scope_only: bool,
        }
        let mut p: Params = parse_params(params)?;
        let rows = if p.in_scope_only {
            let scope_rules = self.store.load_scope_rules()?;
            let limit = p.filter.limit.take();
            let offset = p.filter.offset.take().unwrap_or(0);
            let all = self.store.query_history(&p.filter)?;
            let mut filtered: Vec<_> = all
                .into_iter()
                .filter(|r| is_in_scope(&scope_rules, &r.host, &r.path))
                .skip(offset)
                .collect();
            if let Some(lim) = limit {
                filtered.truncate(lim);
            }
            filtered
        } else {
            self.store.query_history(&p.filter)?
        };
        Ok(json!({
            "count": rows.len(),
            "exchanges": rows,
        }))
    }

    fn op_inspect(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Deserialize)]
        struct Params {
            id: i64,
            #[serde(default = "default_true")]
            decode: bool,
            #[serde(default = "default_true")]
            include_ws: bool,
            decode_jwt: Option<bool>,
            decode_graphql: Option<bool>,
            #[serde(default = "default_max_body_bytes")]
            max_body_bytes: usize,
            #[serde(flatten)]
            output: OutputControl,
        }
        let p: Params = parse_params(params)?;
        let ex = self
            .store
            .get_exchange(p.id)?
            .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.id)))?;
        let ws_messages = if p.include_ws {
            self.store.list_ws_messages(p.id)?
        } else {
            Vec::new()
        };

        let mut out = build_inspect_json_opts(
            &ex,
            &ws_messages,
            p.decode,
            p.decode_jwt.unwrap_or(p.decode),
            p.decode_graphql.unwrap_or(p.decode),
            p.max_body_bytes,
        );
        apply_output_control(&mut out, &ex, &p.output, &self.bodies_dir);
        Ok(out)
    }

    async fn op_replay(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct Params {
            id: Option<i64>,
            url: Option<String>,
            path: Option<String>,
            method: Option<String>,
            headers: Option<Value>,
            body: Option<Value>,
            data: Option<Value>,
            payload: Option<Value>,
            json: Option<Value>,
            form: Option<Value>,
            multipart: Option<Vec<Value>>,
            #[serde(default)]
            gzip_body: bool,
            body_base64: Option<String>,
            raw: Option<Value>,
            raw_http1: Option<Value>,
            raw_request: Option<Value>,
            request: Option<Value>,
            host: Option<String>,
            port: Option<u16>,
            use_tls: Option<bool>,
            sni: Option<String>,
            connect_host: Option<String>,
            #[serde(default)]
            http2: bool,
            timeout_ms: Option<u64>,
            retries: Option<usize>,
            retry_backoff_ms: Option<u64>,
            overrides: Option<ReplayOverrides>,
            profile: Option<String>,
            profiles: Option<Vec<String>>,
            #[serde(alias = "mutations", alias = "values")]
            mutate_ids: Option<Vec<String>>,
            mutate_target: Option<String>,
            rate_limit_ms: Option<u64>,
            max_requests: Option<usize>,
            steps: Option<Vec<Value>>,
            flow: Option<String>,
            vars: Option<BTreeMap<String, String>>,
            extract: Option<BTreeMap<String, String>>,
            stop_on_error: Option<bool>,
            tags: Option<Vec<String>>,
            #[serde(default)]
            follow_redirects: bool,
            #[serde(default = "default_true")]
            persist_session: bool,
            #[serde(default)]
            save: bool,
            #[serde(default)]
            record: bool,
            #[serde(default)]
            accept_invalid_certs: bool,
            #[serde(flatten)]
            output: OutputControl,
        }

        let p: Params = parse_params(params)?;
        let should_save = p.save || p.record;
        let timeout_ms = p.timeout_ms.unwrap_or(30_000).clamp(500, 300_000);
        let retries = p.retries.unwrap_or(0).min(5);
        let retry_backoff_ms = p.retry_backoff_ms.unwrap_or(500).clamp(50, 30_000);

        let client = ReplayClient::new(p.accept_invalid_certs)
            .with_timeout(std::time::Duration::from_millis(timeout_ms))
            .with_sni(p.sni.clone())
            .with_connect_host(p.connect_host.clone())
            .with_http2(p.http2);

        // Named flow or multi-step chain mode (#7, #8, #9)
        if p.flow.is_some() || p.steps.as_ref().map(|s| !s.is_empty()).unwrap_or(false) {
            let steps_list = if let Some(ref flow_name) = p.flow {
                let saved = self.store.get_flow(flow_name)?.ok_or_else(|| {
                    LooperError::Store(format!("saved flow '{flow_name}' not found"))
                })?;
                serde_json::from_str::<Vec<Value>>(&saved.steps_json)?
            } else {
                p.steps.unwrap_or_default()
            };
            return self
                .op_replay_chain(
                    &client,
                    steps_list,
                    p.flow.as_deref(),
                    p.profile.as_deref(),
                    p.persist_session,
                    p.follow_redirects,
                    should_save,
                    retries,
                    retry_backoff_ms,
                    p.vars.unwrap_or_default(),
                    p.stop_on_error.unwrap_or(true),
                    p.tags.unwrap_or_default(),
                    &p.output,
                )
                .await;
        }

        let vars = p.vars.unwrap_or_default();
        let url_str_rendered = p.url.as_deref().map(|u| render_template(u, &vars));
        let path_rendered = p.path.as_deref().map(|s| render_template(s, &vars));

        let mut extra_headers = match p.headers {
            Some(v) => parse_headers_value(render_value_templates(&v, &vars))?,
            None => Vec::new(),
        };

        let body_override = encode_replay_body(
            p.body_base64.as_deref(),
            p.json.as_ref().map(|v| render_value_templates(v, &vars)),
            p.form.as_ref().map(|v| render_value_templates(v, &vars)),
            p.multipart.as_ref().map(|arr| {
                arr.iter()
                    .map(|v| render_value_templates(v, &vars))
                    .collect()
            }),
            p.body
                .or(p.data)
                .or(p.payload)
                .map(|v| render_value_templates(&v, &vars)),
            p.gzip_body,
            &mut extra_headers,
        )?;

        // Mutation-matrix mode: sweep path IDs x profiles cleanly with scope & rate guardrails
        if let Some(mutate_ids) = p.mutate_ids.filter(|v| !v.is_empty()) {
            return self
                .op_replay_mutation_matrix(
                    &client,
                    p.id,
                    url_str_rendered.as_deref(),
                    path_rendered.as_deref(),
                    p.method,
                    extra_headers,
                    body_override,
                    p.host,
                    p.port,
                    p.use_tls,
                    p.overrides,
                    p.profile,
                    p.profiles,
                    mutate_ids,
                    p.mutate_target.as_deref(),
                    p.rate_limit_ms.unwrap_or(50).max(25),
                    p.max_requests.unwrap_or(25).clamp(1, 50),
                    p.follow_redirects,
                    should_save,
                )
                .await;
        }

        let (mut loaded_profile, profile_auto_created) = match p.profile {
            Some(ref profile_name) => match self.store.get_session(profile_name)? {
                Some(prof) => (Some(prof), false),
                None if p.persist_session => (
                    Some(SessionProfile {
                        name: profile_name.clone(),
                        description: Some("Auto-created by ml_replay".to_string()),
                        set_headers: BTreeMap::new(),
                        remove_headers: Vec::new(),
                        cookies: Vec::new(),
                    }),
                    true,
                ),
                None => {
                    return Err(LooperError::Store(format!(
                        "session profile '{profile_name}' not found"
                    )))
                }
            },
            None => (None, false),
        };

        let raw_val = pick_raw_input([p.raw, p.raw_http1, p.raw_request, p.request])
            .map(|v| render_value_templates(&v, &vars));

        let req = if let Some(raw_val) = raw_val {
            build_raw_replay_request(
                &self.store,
                raw_val,
                p.id,
                url_str_rendered.as_deref(),
                p.host.as_deref(),
                p.port,
                p.use_tls,
                &extra_headers,
                loaded_profile.as_ref(),
            )?
        } else if let Some(id) = p.id {
            let mut ex = self
                .store
                .get_exchange(id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {id} not found")))?;
            if let Some(ref url_str) = url_str_rendered {
                let parsed = parse_http_url(url_str)?;
                ex.scheme = parsed.scheme;
                ex.host = parsed.host;
                ex.port = parsed.port;
                ex.path = parsed.path;
                ex.query = parsed.query;
                ex.req_headers
                    .retain(|h| !h.name.eq_ignore_ascii_case("host"));
            }
            if let Some(ref prof) = loaded_profile {
                ex = apply_session_profile(&ex, prof);
            }
            let mut overrides =
                merge_replay_overrides(p.overrides, p.method, extra_headers, body_override);
            if let Some(path_ov) = path_rendered {
                let ov = overrides.get_or_insert_with(ReplayOverrides::default);
                ov.path = Some(path_ov);
            }
            match overrides {
                Some(ov) => ReplayRequest::from_exchange_with_overrides(ex, ov),
                None => ReplayRequest::from_exchange(ex),
            }
        } else if let Some(ref url_str) = url_str_rendered {
            let parsed = parse_http_url(url_str)?;
            let mut ex = HttpExchange {
                id: 0,
                timestamp_ms: Utc::now().timestamp_millis(),
                scheme: parsed.scheme,
                host: p.host.unwrap_or(parsed.host),
                port: p.port.unwrap_or(parsed.port),
                method: p.method.unwrap_or_else(|| "GET".to_string()),
                path: path_rendered.unwrap_or(parsed.path),
                query: parsed.query,
                http_version: "HTTP/1.1".to_string(),
                req_headers: extra_headers,
                req_body: body_override.unwrap_or_default(),
                status: None,
                res_headers: Vec::new(),
                res_body: Vec::new(),
                duration_ms: 0,
                content_type: None,
                tags: Vec::new(),
                note: None,
                source: "replay".to_string(),
            };
            if let Some(tls) = p.use_tls {
                ex.scheme = if tls { "https" } else { "http" }.to_string();
            }
            if let Some(ref prof) = loaded_profile {
                ex = apply_session_profile(&ex, prof);
            }
            match p.overrides {
                Some(ov) => ReplayRequest::from_exchange_with_overrides(ex, ov),
                None => ReplayRequest::from_exchange(ex),
            }
        } else {
            return Err(LooperError::InvalidInput(
                "replay requires one of 'url', 'id', 'raw'/'raw_http1', 'steps', or 'flow'. Simplest call: {\"url\":\"https://api.example.com/v1/me\",\"method\":\"GET\",\"record\":true}".to_string(),
            ));
        };

        let target_host = match &req {
            ReplayRequest::Structured { exchange, .. } => exchange.host.clone(),
            ReplayRequest::RawHttp1 { host, .. } => host.clone(),
        };
        let _permit = self.host_limits.acquire(&target_host).await;
        let first = execute_with_retry(&client, &req, retries, retry_backoff_ms).await?;
        let (mut replayed, collected_set_cookies) = if p.follow_redirects {
            follow_redirects(&client, first, 10, &self.host_limits).await?
        } else {
            let sc: Vec<(String, ParsedSetCookie)> = extract_set_cookies(&first.res_headers)
                .into_iter()
                .map(|c| (first.host.clone(), c))
                .collect();
            (first, sc)
        };

        if let Some(tags) = p.tags {
            for t in tags {
                let t = t.trim();
                if !t.is_empty() && !replayed.tags.iter().any(|x| x == t) {
                    replayed.tags.push(t.to_string());
                }
            }
        }

        let mut session_report: Option<Value> = None;
        if let Some(ref mut prof) = loaded_profile {
            if p.persist_session {
                let update =
                    apply_set_cookies_to_profile_with_origin(prof, &collected_set_cookies);
                if !update.is_empty() {
                    self.store.upsert_session(prof)?;
                    let insp = inspect_profile_session(prof);
                    session_report = Some(json!({
                        "profile": prof.name,
                        "persisted": true,
                        "created": profile_auto_created,
                        "cookies_set": update.cookies_set,
                        "cookies_removed": update.cookies_removed,
                        "cookie_count": insp["cookie_count"],
                        "stale": insp["stale"],
                        "expiring_soon": insp["expiring_soon"],
                    }));
                } else if profile_auto_created {
                    session_report = Some(json!({
                        "profile": prof.name,
                        "persisted": false,
                        "created": true,
                        "cookies_set": [],
                        "cookies_removed": [],
                        "note": "Profile did not exist prior to replay and response set no cookies (not saved). Check profile name or seed it with ml_project(action='profile_set'|'profile_from_exchange'|'profile_import').",
                    }));
                } else {
                    let insp = inspect_profile_session(prof);
                    if insp["stale"].as_bool() == Some(true)
                        || insp["expiring_soon"].as_bool() == Some(true)
                    {
                        session_report = Some(json!({
                            "profile": prof.name,
                            "persisted": false,
                            "stale": insp["stale"],
                            "expiring_soon": insp["expiring_soon"],
                            "expired_cookies": insp["expired_cookies"],
                            "expiring_soon_cookies": insp["expiring_soon_cookies"],
                            "jwt_expiry": insp["jwt_expiry"],
                        }));
                    }
                }
            }
        }

        let mut extracted_vars = BTreeMap::new();
        if let Some(ext_map) = p.extract {
            for (k, spec) in ext_map {
                let val = extract_var_from_exchange(&replayed, &spec)?;
                extracted_vars.insert(k, val);
            }
        }

        if should_save {
            let saved_id = self.store.insert_exchange(&replayed)?;
            replayed.id = saved_id;
        }
        ingest_into_live_tree(
            &self.store,
            &self.live_tree,
            &replayed,
            p.profile.as_deref(),
        );

        let mut ex_json = build_inspect_json(&replayed, &[], true, DEFAULT_MAX_BODY_BYTES);
        apply_output_control(&mut ex_json, &replayed, &p.output, &self.bodies_dir);

        let mut out = json!({
            "saved": should_save,
            "exchange": ex_json,
        });
        if let Some(sr) = session_report {
            out["session"] = sr;
        }
        if !extracted_vars.is_empty() {
            out["extracted"] = json!(extracted_vars);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_replay_chain(
        &self,
        base_client: &ReplayClient,
        steps_raw: Vec<Value>,
        flow_name: Option<&str>,
        profile_name: Option<&str>,
        persist_session: bool,
        default_follow_redirects: bool,
        default_record: bool,
        default_retries: usize,
        default_backoff_ms: u64,
        mut vars: BTreeMap<String, String>,
        stop_on_error: bool,
        default_tags: Vec<String>,
        default_output: &OutputControl,
    ) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct StepSpec {
            name: Option<String>,
            id: Option<i64>,
            url: Option<String>,
            path: Option<String>,
            method: Option<String>,
            headers: Option<Value>,
            body: Option<Value>,
            data: Option<Value>,
            payload: Option<Value>,
            json: Option<Value>,
            form: Option<Value>,
            multipart: Option<Vec<Value>>,
            #[serde(default)]
            gzip_body: bool,
            body_base64: Option<String>,
            raw: Option<Value>,
            host: Option<String>,
            port: Option<u16>,
            use_tls: Option<bool>,
            sni: Option<String>,
            connect_host: Option<String>,
            http2: Option<bool>,
            timeout_ms: Option<u64>,
            follow_redirects: Option<bool>,
            record: Option<bool>,
            save: Option<bool>,
            extract: Option<BTreeMap<String, String>>,
            tags: Option<Vec<String>>,
            #[serde(flatten)]
            output: OutputControl,
        }

        if steps_raw.is_empty() {
            return Err(LooperError::InvalidInput(
                "steps/flow cannot be empty".to_string(),
            ));
        }
        if steps_raw.len() > 30 {
            return Err(LooperError::InvalidInput(
                "chain exceeds hard cap of 30 steps".to_string(),
            ));
        }

        let (mut jar_profile, profile_was_named, profile_auto_created) = match profile_name {
            Some(pname) => match self.store.get_session(pname)? {
                Some(prof) => (prof, true, false),
                None => (
                    SessionProfile {
                        name: pname.to_string(),
                        description: Some("Auto-created by ml_replay chain".to_string()),
                        set_headers: BTreeMap::new(),
                        remove_headers: Vec::new(),
                        cookies: Vec::new(),
                    },
                    true,
                    true,
                ),
            },
            None => (
                SessionProfile {
                    name: "_ephemeral_chain".to_string(),
                    description: None,
                    set_headers: BTreeMap::new(),
                    remove_headers: Vec::new(),
                    cookies: Vec::new(),
                },
                false,
                false,
            ),
        };

        let mut step_reports = Vec::with_capacity(steps_raw.len());
        let mut any_cookie_change = false;
        let mut all_cookies_set = Vec::new();
        let mut all_cookies_removed = Vec::new();

        for (idx, raw_step) in steps_raw.into_iter().enumerate() {
            let step: StepSpec = parse_params(raw_step)?;
            let step_label = step
                .name
                .clone()
                .unwrap_or_else(|| format!("step-{}", idx + 1));
            let step_follow = step.follow_redirects.unwrap_or(default_follow_redirects);
            let step_record = step.save.or(step.record).unwrap_or(default_record);

            let mut step_client = base_client.clone();
            if let Some(tms) = step.timeout_ms {
                step_client =
                    step_client.with_timeout(std::time::Duration::from_millis(tms.clamp(500, 300_000)));
            }
            if step.sni.is_some() {
                step_client = step_client.with_sni(step.sni.clone());
            }
            if step.connect_host.is_some() {
                step_client = step_client.with_connect_host(step.connect_host.clone());
            }
            if let Some(h2) = step.http2 {
                step_client = step_client.with_http2(h2);
            }

            let url_r = step.url.as_deref().map(|u| render_template(u, &vars));
            let path_r = step.path.as_deref().map(|s| render_template(s, &vars));
            let mut extra_headers = match step.headers {
                Some(v) => parse_headers_value(render_value_templates(&v, &vars))?,
                None => Vec::new(),
            };
            let body_override = encode_replay_body(
                step.body_base64.as_deref(),
                step.json.as_ref().map(|v| render_value_templates(v, &vars)),
                step.form.as_ref().map(|v| render_value_templates(v, &vars)),
                step.multipart.as_ref().map(|arr| {
                    arr.iter()
                        .map(|v| render_value_templates(v, &vars))
                        .collect()
                }),
                step.body
                    .or(step.data)
                    .or(step.payload)
                    .map(|v| render_value_templates(&v, &vars)),
                step.gzip_body,
                &mut extra_headers,
            )?;

            let req_res: Result<ReplayRequest> = if let Some(raw_v) =
                step.raw.map(|v| render_value_templates(&v, &vars))
            {
                build_raw_replay_request(
                    &self.store,
                    raw_v,
                    step.id,
                    url_r.as_deref(),
                    step.host.as_deref(),
                    step.port,
                    step.use_tls,
                    &extra_headers,
                    Some(&jar_profile),
                )
            } else if let Some(ex_id) = step.id {
                let mut ex = self
                    .store
                    .get_exchange(ex_id)?
                    .ok_or_else(|| LooperError::Store(format!("exchange {ex_id} not found")))?;
                if let Some(ref url_s) = url_r {
                    let parsed = parse_http_url(url_s)?;
                    ex.scheme = parsed.scheme;
                    ex.host = parsed.host;
                    ex.port = parsed.port;
                    ex.path = parsed.path;
                    ex.query = parsed.query;
                    ex.req_headers
                        .retain(|h| !h.name.eq_ignore_ascii_case("host"));
                }
                ex = apply_session_profile(&ex, &jar_profile);
                let mut ov =
                    merge_replay_overrides(None, step.method.clone(), extra_headers, body_override);
                if let Some(po) = path_r {
                    ov.get_or_insert_with(ReplayOverrides::default).path = Some(po);
                }
                Ok(match ov {
                    Some(o) => ReplayRequest::from_exchange_with_overrides(ex, o),
                    None => ReplayRequest::from_exchange(ex),
                })
            } else if let Some(ref url_s) = url_r {
                let parsed = parse_http_url(url_s)?;
                let mut ex = HttpExchange {
                    id: 0,
                    timestamp_ms: Utc::now().timestamp_millis(),
                    scheme: parsed.scheme,
                    host: step.host.clone().unwrap_or(parsed.host),
                    port: step.port.unwrap_or(parsed.port),
                    method: step.method.clone().unwrap_or_else(|| "GET".to_string()),
                    path: path_r.unwrap_or(parsed.path),
                    query: parsed.query,
                    http_version: "HTTP/1.1".to_string(),
                    req_headers: extra_headers,
                    req_body: body_override.unwrap_or_default(),
                    status: None,
                    res_headers: Vec::new(),
                    res_body: Vec::new(),
                    duration_ms: 0,
                    content_type: None,
                    tags: Vec::new(),
                    note: None,
                    source: "replay".to_string(),
                };
                if let Some(tls) = step.use_tls {
                    ex.scheme = if tls { "https" } else { "http" }.to_string();
                }
                ex = apply_session_profile(&ex, &jar_profile);
                Ok(ReplayRequest::from_exchange(ex))
            } else {
                Err(LooperError::InvalidInput(format!(
                    "step '{step_label}' requires 'url', 'id', or 'raw'"
                )))
            };

            let req = match req_res {
                Ok(r) => r,
                Err(e) => {
                    step_reports.push(json!({"step": step_label, "error": e.to_string()}));
                    if stop_on_error {
                        break;
                    }
                    continue;
                }
            };

            let host_key = match &req {
                ReplayRequest::Structured { exchange, .. } => exchange.host.clone(),
                ReplayRequest::RawHttp1 { host, .. } => host.clone(),
            };
            let _permit = self.host_limits.acquire(&host_key).await;

            let exec_res =
                execute_with_retry(&step_client, &req, default_retries, default_backoff_ms).await;
            let first = match exec_res {
                Ok(ex) => ex,
                Err(e) => {
                    step_reports.push(json!({"step": step_label, "error": e.to_string()}));
                    if stop_on_error {
                        break;
                    }
                    continue;
                }
            };

            let (mut ex, step_sc) = if step_follow {
                follow_redirects(&step_client, first, 10, &self.host_limits).await?
            } else {
                let sc: Vec<(String, ParsedSetCookie)> = extract_set_cookies(&first.res_headers)
                    .into_iter()
                    .map(|c| (first.host.clone(), c))
                    .collect();
                (first, sc)
            };

            // Update shared jar IMMEDIATELY so step N+1 uses cookies from step N!
            let upd = apply_set_cookies_to_profile_with_origin(&mut jar_profile, &step_sc);
            if !upd.is_empty() {
                any_cookie_change = true;
                for c in &upd.cookies_set {
                    if !all_cookies_set.contains(c) {
                        all_cookies_set.push(c.clone());
                    }
                }
                for c in &upd.cookies_removed {
                    if !all_cookies_removed.contains(c) {
                        all_cookies_removed.push(c.clone());
                    }
                }
            }

            // Variable extraction for step N+1
            let mut step_extracted = BTreeMap::new();
            let mut extract_err: Option<String> = None;
            if let Some(ext_map) = step.extract {
                for (k, spec) in ext_map {
                    match extract_var_from_exchange(&ex, &spec) {
                        Ok(val) => {
                            vars.insert(k.clone(), val.clone());
                            step_extracted.insert(k, val);
                        }
                        Err(e) => {
                            extract_err = Some(format!("extract '{k}' failed: {e}"));
                            break;
                        }
                    }
                }
            }

            // Apply tags + optional record
            let mut combined_tags = default_tags.clone();
            if let Some(stags) = step.tags {
                combined_tags.extend(stags);
            }
            for t in combined_tags {
                let t = t.trim();
                if !t.is_empty() && !ex.tags.iter().any(|x| x == t) {
                    ex.tags.push(t.to_string());
                }
            }
            if step_record {
                let saved_id = self.store.insert_exchange(&ex)?;
                ex.id = saved_id;
            }
            ingest_into_live_tree(
                &self.store,
                &self.live_tree,
                &ex,
                if profile_was_named {
                    profile_name
                } else {
                    None
                },
            );

            // Merge step-specific OutputControl with chain-level default
            let eff_out = OutputControl {
                select_json: step
                    .output
                    .select_json
                    .clone()
                    .or_else(|| default_output.select_json.clone()),
                select_headers: step
                    .output
                    .select_headers
                    .clone()
                    .or_else(|| default_output.select_headers.clone()),
                preview_mode: step
                    .output
                    .preview_mode
                    .clone()
                    .or_else(|| default_output.preview_mode.clone()),
                preview_bytes: step.output.preview_bytes.or(default_output.preview_bytes),
                body_to_file: step.output.body_to_file || default_output.body_to_file,
                body_to_file_bytes: step
                    .output
                    .body_to_file_bytes
                    .or(default_output.body_to_file_bytes),
            };
            let mut ex_json = build_inspect_json(&ex, &[], true, DEFAULT_MAX_BODY_BYTES);
            apply_output_control(&mut ex_json, &ex, &eff_out, &self.bodies_dir);

            let mut entry = json!({
                "step": step_label,
                "url": ex.full_url(),
                "method": ex.method,
                "status": ex.status,
                "duration_ms": ex.duration_ms,
                "saved_id": if step_record { Value::from(ex.id) } else { Value::Null },
                "cookies_set": upd.cookies_set,
                "cookies_removed": upd.cookies_removed,
                "extracted": step_extracted,
                "exchange": ex_json,
            });
            if let Some(ref e) = extract_err {
                entry["error"] = Value::String(e.clone());
            }
            step_reports.push(entry);

            if extract_err.is_some() && stop_on_error {
                break;
            }
        }

        if profile_was_named && persist_session && any_cookie_change {
            self.store.upsert_session(&jar_profile)?;
        }

        Ok(json!({
            "mode": "chain",
            "flow": flow_name,
            "profile": profile_name,
            "steps_executed": step_reports.len(),
            "vars": vars,
            "session": {
                "profile": if profile_was_named { Value::from(jar_profile.name.clone()) } else { Value::Null },
                "persisted": profile_was_named && persist_session && any_cookie_change,
                "created": profile_auto_created,
                "cookies_set": all_cookies_set,
                "cookies_removed": all_cookies_removed,
            },
            "steps": step_reports,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_replay_mutation_matrix(
        &self,
        client: &ReplayClient,
        id: Option<i64>,
        url: Option<&str>,
        path_override: Option<&str>,
        method: Option<String>,
        extra_headers: Vec<HeaderPair>,
        body_override: Option<Vec<u8>>,
        explicit_host: Option<String>,
        explicit_port: Option<u16>,
        explicit_tls: Option<bool>,
        overrides: Option<ReplayOverrides>,
        single_profile: Option<String>,
        multi_profiles: Option<Vec<String>>,
        mutate_ids: Vec<String>,
        mutate_target: Option<&str>,
        rate_limit_ms: u64,
        max_requests: usize,
        follow_redir: bool,
        should_save: bool,
    ) -> Result<Value> {
        let mut base_ex = if let Some(ex_id) = id {
            let mut ex = self
                .store
                .get_exchange(ex_id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {ex_id} not found")))?;
            if let Some(url_str) = url {
                let parsed = parse_http_url(url_str)?;
                ex.scheme = parsed.scheme;
                ex.host = parsed.host;
                ex.port = parsed.port;
                ex.path = parsed.path;
                ex.query = parsed.query;
                ex.req_headers
                    .retain(|h| !h.name.eq_ignore_ascii_case("host"));
            }
            if let Some(p) = path_override {
                ex.path = p.to_string();
            }
            ex
        } else if let Some(url_str) = url {
            let parsed = parse_http_url(url_str)?;
            let mut ex = HttpExchange {
                id: 0,
                timestamp_ms: Utc::now().timestamp_millis(),
                scheme: parsed.scheme,
                host: explicit_host.unwrap_or(parsed.host),
                port: explicit_port.unwrap_or(parsed.port),
                method: method.clone().unwrap_or_else(|| "GET".to_string()),
                path: path_override.map(str::to_string).unwrap_or(parsed.path),
                query: parsed.query,
                http_version: "HTTP/1.1".to_string(),
                req_headers: Vec::new(),
                req_body: Vec::new(),
                status: None,
                res_headers: Vec::new(),
                res_body: Vec::new(),
                duration_ms: 0,
                content_type: None,
                tags: Vec::new(),
                note: None,
                source: "replay".to_string(),
            };
            if let Some(tls) = explicit_tls {
                ex.scheme = if tls { "https" } else { "http" }.to_string();
            }
            ex
        } else {
            return Err(LooperError::InvalidInput(
                "mutation-matrix replay requires either 'id' or 'url' alongside 'mutate_ids'"
                    .to_string(),
            ));
        };

        if let Some(ov) = merge_replay_overrides(overrides, method, extra_headers, body_override) {
            base_ex = looper_replay::apply_overrides(&base_ex, &ov);
        }

        let scope_rules = self.store.load_scope_rules()?;
        let profile_slots: Vec<Option<SessionProfile>> =
            if let Some(names) = multi_profiles.filter(|v| !v.is_empty()) {
                let mut list = Vec::with_capacity(names.len());
                for name in names {
                    let prof = self.store.get_session(&name)?.ok_or_else(|| {
                        LooperError::Store(format!("session profile '{name}' not found"))
                    })?;
                    list.push(Some(prof));
                }
                list
            } else if let Some(name) = single_profile {
                let prof = self.store.get_session(&name)?.ok_or_else(|| {
                    LooperError::Store(format!("session profile '{name}' not found"))
                })?;
                vec![Some(prof)]
            } else {
                vec![None]
            };

        let mut results = Vec::new();
        let mut baseline_resp: Option<HttpExchange> = None;
        let mut count = 0usize;

        'outer: for val in &mutate_ids {
            let mutated_path = mutate_path_value(&base_ex.path, mutate_target, val)?;
            if !scope_rules.is_empty() && !is_in_scope(&scope_rules, &base_ex.host, &mutated_path) {
                return Err(LooperError::InvalidInput(format!(
                    "mutated target '{}{}' is out of configured scope",
                    base_ex.host, mutated_path
                )));
            }
            for prof_opt in &profile_slots {
                if count >= max_requests {
                    break 'outer;
                }
                if count > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(rate_limit_ms)).await;
                }
                let mut ex_case = base_ex.clone();
                ex_case.path = mutated_path.clone();
                let prof_name = prof_opt.as_ref().map(|p| p.name.clone());
                if let Some(prof) = prof_opt {
                    ex_case = apply_session_profile(&ex_case, prof);
                }
                let _permit = self.host_limits.acquire(&ex_case.host).await;
                let first = client
                    .execute(&ReplayRequest::from_exchange(ex_case))
                    .await?;
                let mut resp = if follow_redir {
                    follow_redirects(client, first, 10, &self.host_limits).await?.0
                } else {
                    first
                };
                if should_save {
                    let saved_id = self.store.insert_exchange(&resp)?;
                    resp.id = saved_id;
                }
                ingest_into_live_tree(&self.store, &self.live_tree, &resp, prof_name.as_deref());

                let similarity = if let Some(ref base) = baseline_resp {
                    diff_exchanges(base, &resp).similarity
                } else {
                    baseline_resp = Some(resp.clone());
                    1.0
                };
                results.push(json!({
                    "value": val,
                    "profile": prof_name,
                    "url": resp.full_url(),
                    "path": resp.path,
                    "status": resp.status,
                    "body_len": resp.res_body.len(),
                    "duration_ms": resp.duration_ms,
                    "similarity_to_baseline": similarity,
                    "exchange_id": if should_save { Some(resp.id) } else { None },
                }));
                count += 1;
            }
        }

        Ok(json!({
            "mode": "mutation_matrix",
            "saved": should_save,
            "count": results.len(),
            "max_requests_cap": 50,
            "rate_limit_ms": rate_limit_ms,
            "results": results,
        }))
    }

    async fn op_diff(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Deserialize)]
        struct Params {
            #[serde(alias = "id_a", alias = "id")]
            baseline_id: i64,
            #[serde(alias = "id_b")]
            candidate_id: Option<i64>,
            profiles: Option<Vec<String>>,
            #[serde(default)]
            ignore_headers: Vec<String>,
            #[serde(default)]
            accept_invalid_certs: bool,
        }
        let p: Params = parse_params(params)?;
        let baseline = self
            .store
            .get_exchange(p.baseline_id)?
            .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.baseline_id)))?;

        if let Some(candidate_id) = p.candidate_id {
            let candidate = self
                .store
                .get_exchange(candidate_id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {candidate_id} not found")))?;
            let mut diff = diff_exchanges(&baseline, &candidate);
            filter_ignored_headers(&mut diff, &p.ignore_headers);
            return Ok(json!({
                "mode": "pair",
                "baseline_id": p.baseline_id,
                "candidate_id": candidate_id,
                "diff": diff,
            }));
        }

        if let Some(profile_names) = p.profiles {
            let mut profiles = Vec::with_capacity(profile_names.len());
            for name in &profile_names {
                let prof = self.store.get_session(name)?.ok_or_else(|| {
                    LooperError::Store(format!("session profile '{name}' not found"))
                })?;
                profiles.push(prof);
            }
            let client = ReplayClient::new(p.accept_invalid_certs);
            let mut report = run_auth_matrix(&client, &baseline, &profiles).await?;
            for entry in &mut report.entries {
                filter_ignored_headers(&mut entry.diff, &p.ignore_headers);
            }
            return Ok(json!({
                "mode": "auth_matrix",
                "baseline_id": p.baseline_id,
                "report": report,
            }));
        }

        Err(LooperError::InvalidInput(
            "diff requires either 'candidate_id' or 'profiles'".to_string(),
        ))
    }

    async fn op_analyze(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Deserialize)]
        struct Params {
            #[serde(alias = "action")]
            kind: String,
            id: Option<i64>,
            host: Option<String>,
            limit: Option<usize>,
            value: Option<String>,
            #[serde(default)]
            active: bool,
            profile: Option<String>,
            method: Option<String>,
            max_requests: Option<usize>,
            rate_limit_ms: Option<u64>,
            timeout_ms: Option<u64>,
            record: Option<bool>,
            #[serde(default)]
            accept_invalid_certs: bool,
        }
        let p: Params = parse_params(params)?;
        if matches!(p.kind.as_str(), "tree" | "explore") {
            if p.active {
                return self
                    .op_analyze_expand(
                        p.host.as_deref(),
                        p.profile.as_deref(),
                        p.method.as_deref(),
                        p.max_requests,
                        p.rate_limit_ms,
                        p.timeout_ms,
                        p.record.unwrap_or(true),
                        p.accept_invalid_certs,
                        p.limit.unwrap_or(25),
                    )
                    .await;
            }
            sync_live_tree_from_store(&self.store, &self.live_tree)?;
            let default_profile = p.profile.or_else(|| {
                self.store
                    .list_sessions()
                    .ok()
                    .and_then(|s| s.into_iter().next().map(|x| x.name))
            });
            let snap = self
                .live_tree
                .read()
                .map_err(|e| LooperError::Analyze(format!("live tree lock poisoned: {e}")))?
                .snapshot(
                    p.host.as_deref(),
                    p.limit.unwrap_or(25),
                    default_profile.as_deref(),
                );
            return Ok(json!({
                "kind": "tree",
                "active": false,
                "stats": snap.stats,
                "tree_text": snap.tree_text,
                "hosts": snap.hosts,
                "top_targets": snap.top_targets,
                "unvisited_frontier": snap.unvisited_frontier,
            }));
        }
        if p.kind == "expand" {
            return self
                .op_analyze_expand(
                    p.host.as_deref(),
                    p.profile.as_deref(),
                    p.method.as_deref(),
                    p.max_requests,
                    p.rate_limit_ms,
                    p.timeout_ms,
                    p.record.unwrap_or(true),
                    p.accept_invalid_certs,
                    p.limit.unwrap_or(25),
                )
                .await;
        }
        if p.kind == "trace" {
            let target_id = p.id.ok_or_else(|| {
                LooperError::InvalidInput("analyze trace requires 'id'".to_string())
            })?;
            let all = load_exchanges_for_analysis(&self.store, None, None, None)?;
            if !all.iter().any(|e| e.id == target_id) {
                return Err(LooperError::Store(format!(
                    "exchange {target_id} not found"
                )));
            }
            let report = trace_provenance(&all, target_id, p.value.as_deref());
            return Ok(json!({
                "kind": "trace",
                "exchanges_analyzed": all.len(),
                "report": report,
            }));
        }
        let exchanges = load_exchanges_for_analysis(&self.store, p.id, p.host.clone(), p.limit)?;

        match p.kind.as_str() {
            "passive" => {
                let mut findings = Vec::new();
                for ex in &exchanges {
                    findings.extend(analyze_exchange(ex));
                }
                Ok(json!({
                    "kind": "passive",
                    "exchanges_analyzed": exchanges.len(),
                    "findings": findings,
                }))
            }
            "sitemap" => {
                let sitemap = build_sitemap(&exchanges);
                Ok(json!({
                    "kind": "sitemap",
                    "exchanges_analyzed": exchanges.len(),
                    "sitemap": sitemap,
                }))
            }
            "js_endpoints" | "js-endpoints" => {
                let mut endpoints = BTreeSet::new();
                for ex in &exchanges {
                    let body = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
                    let text = String::from_utf8_lossy(&body);
                    for ep in extract_js_endpoints(&text) {
                        endpoints.insert(ep);
                    }
                }
                let list: Vec<String> = endpoints.into_iter().collect();
                Ok(json!({
                    "kind": "js_endpoints",
                    "exchanges_analyzed": exchanges.len(),
                    "endpoints": list,
                }))
            }
            "openapi" => {
                let host = p
                    .host
                    .or_else(|| exchanges.first().map(|e| e.host.clone()))
                    .unwrap_or_else(|| "unknown".to_string());
                let spec = infer_openapi(&exchanges, &host);
                Ok(json!({
                    "kind": "openapi",
                    "host": host,
                    "exchanges_analyzed": exchanges.len(),
                    "spec": spec,
                }))
            }
            other => Err(LooperError::InvalidInput(format!(
                "unknown analyze kind: '{other}' (expected tree|expand|passive|sitemap|js_endpoints|openapi|trace)"
            ))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn op_analyze_expand(
        &self,
        host_filter: Option<&str>,
        profile_name: Option<&str>,
        method_opt: Option<&str>,
        max_requests_opt: Option<usize>,
        rate_limit_ms_opt: Option<u64>,
        timeout_ms_opt: Option<u64>,
        record: bool,
        accept_invalid_certs: bool,
        snapshot_limit: usize,
    ) -> Result<Value> {
        // 1. FAIL-CLOSED scope gate: refuse active probing unless at least one explicit include rule exists
        let scope_rules = self.store.load_scope_rules()?;
        if scope_rules.is_empty() || !scope_rules.iter().any(|r| r.include) {
            return Err(LooperError::InvalidInput(
                "expand is fail-closed and requires at least one explicit include scope rule. Set scope first: ml_proxy({\"action\":\"set_scope\",\"include\":[\"target.example.com\"]})".to_string(),
            ));
        }

        // 2. Safe read-only HTTP methods ONLY
        let method = method_opt.unwrap_or("GET").trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            return Err(LooperError::InvalidInput(format!(
                "expand only allows safe read-only methods GET, HEAD, or OPTIONS (got '{method}')"
            )));
        }

        // 3. Hard caps on request count, rate pacing, and per-request timeout
        let max_requests = max_requests_opt.unwrap_or(10).clamp(1, 50);
        let rate_limit_ms = rate_limit_ms_opt.unwrap_or(100).max(50);
        let timeout_ms = timeout_ms_opt.unwrap_or(10_000).clamp(500, 30_000);

        let loaded_profile = match profile_name {
            Some(name) => Some(self.store.get_session(name)?.ok_or_else(|| {
                LooperError::Store(format!("session profile '{name}' not found"))
            })?),
            None => None,
        };

        sync_live_tree_from_store(&self.store, &self.live_tree)?;
        let (before_frontier_count, candidates) = {
            let guard = self
                .live_tree
                .read()
                .map_err(|e| LooperError::Analyze(format!("live tree lock poisoned: {e}")))?;
            let before = guard
                .snapshot(host_filter, snapshot_limit, profile_name)
                .stats
                .unvisited_frontier_count;
            let cands = guard.frontier_candidates(host_filter, &scope_rules, max_requests);
            (before, cands)
        };

        let client = ReplayClient::new(accept_invalid_certs)
            .with_timeout(std::time::Duration::from_millis(timeout_ms));
        let mut probed = Vec::new();

        for (idx, cand) in candidates.into_iter().enumerate() {
            // Re-verify scope right before opening any network connection
            if !is_in_scope(&scope_rules, &cand.host, &cand.concrete_path) {
                continue;
            }
            if idx > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(rate_limit_ms)).await;
            }
            let mut ex = HttpExchange {
                id: 0,
                timestamp_ms: Utc::now().timestamp_millis(),
                scheme: cand.scheme.clone(),
                host: cand.host.clone(),
                port: cand.port,
                method: method.clone(),
                path: cand.concrete_path.clone(),
                query: None,
                http_version: "HTTP/1.1".to_string(),
                req_headers: vec![HeaderPair::new("Accept", "application/json, */*;q=0.8")],
                req_body: Vec::new(),
                status: None,
                res_headers: Vec::new(),
                res_body: Vec::new(),
                duration_ms: 0,
                content_type: None,
                tags: vec!["expand".to_string()],
                note: None,
                source: "replay".to_string(),
            };
            if let Some(ref prof) = loaded_profile {
                ex = apply_session_profile(&ex, prof);
            }

            // Never auto-follow redirects during expand (in-scope Location headers are passively mined!)
            match client.execute(&ReplayRequest::from_exchange(ex)).await {
                Ok(mut resp) => {
                    if record {
                        let saved_id = self.store.insert_exchange(&resp)?;
                        resp.id = saved_id;
                    }
                    ingest_into_live_tree(&self.store, &self.live_tree, &resp, profile_name);
                    probed.push(json!({
                        "url": cand.url,
                        "method": method,
                        "status": resp.status,
                        "body_len": resp.res_body.len(),
                        "duration_ms": resp.duration_ms,
                        "exchange_id": if record { Some(resp.id) } else { None },
                    }));
                }
                Err(e) => {
                    probed.push(json!({
                        "url": cand.url,
                        "method": method,
                        "error": e.to_string(),
                    }));
                }
            }
        }

        let updated = self
            .live_tree
            .read()
            .map_err(|e| LooperError::Analyze(format!("live tree lock poisoned: {e}")))?
            .snapshot(host_filter, snapshot_limit, profile_name);

        Ok(json!({
            "kind": "expand",
            "active": true,
            "method": method,
            "max_requests_cap": 50,
            "rate_limit_ms": rate_limit_ms,
            "probed_count": probed.len(),
            "probed": probed,
            "frontier_before": before_frontier_count,
            "frontier_after": updated.stats.unvisited_frontier_count,
            "tree": updated,
        }))
    }

    fn op_project(&self, params: Value) -> Result<Value> {
        let action = params
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| LooperError::InvalidInput("project requires 'action'".to_string()))?
            .to_string();

        match action.as_str() {
            "stats" => {
                let stats = self.store.stats()?;
                Ok(serde_json::to_value(stats)?)
            }
            "add_tag" | "tag" => {
                #[derive(Deserialize)]
                struct P {
                    id: i64,
                    #[serde(alias = "value")]
                    tag: String,
                }
                let p: P = parse_params(params)?;
                self.store.add_tag(p.id, &p.tag)?;
                Ok(json!({ "ok": true, "id": p.id, "tag": p.tag }))
            }
            "set_note" | "note" => {
                #[derive(Deserialize)]
                struct P {
                    id: i64,
                    #[serde(alias = "value")]
                    note: Option<String>,
                }
                let p: P = parse_params(params)?;
                self.store.set_note(p.id, p.note.as_deref())?;
                Ok(json!({ "ok": true, "id": p.id, "note": p.note }))
            }
            "upsert_session" | "profile_set" => {
                #[derive(Deserialize)]
                struct ProfileInput {
                    name: String,
                    #[serde(default)]
                    description: Option<String>,
                    #[serde(default, alias = "headers")]
                    set_headers: BTreeMap<String, String>,
                    #[serde(default)]
                    cookies: BTreeMap<String, String>,
                    #[serde(default, alias = "strip_headers")]
                    remove_headers: Vec<String>,
                    #[serde(default)]
                    merge: bool,
                }
                let input: ProfileInput = if let Some(nested) = params.get("profile") {
                    parse_params(nested.clone())?
                } else {
                    parse_params(params)?
                };
                let existing = if input.merge {
                    self.store.get_session(&input.name)?
                } else {
                    None
                };
                let profile = build_merged_profile(
                    existing,
                    input.name,
                    input.description,
                    input.set_headers,
                    input.cookies,
                    input.remove_headers,
                    Vec::new(),
                );
                self.store.upsert_session(&profile)?;
                Ok(json!({ "ok": true, "name": profile.name, "merged": input.merge }))
            }
            "profile_from_exchange" => {
                #[derive(Deserialize)]
                struct P {
                    id: i64,
                    name: String,
                    #[serde(default)]
                    merge: bool,
                }
                let p: P = parse_params(params)?;
                let ex = self
                    .store
                    .get_exchange(p.id)?
                    .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.id)))?;
                let extracted = extract_auth_profile_from_exchange(&ex, p.name.clone());
                let profile = if p.merge {
                    let existing = self.store.get_session(&p.name)?;
                    build_merged_profile(
                        existing,
                        extracted.name,
                        extracted.description,
                        extracted.set_headers,
                        BTreeMap::new(),
                        extracted.remove_headers,
                        extracted.cookies,
                    )
                } else {
                    extracted
                };
                self.store.upsert_session(&profile)?;
                let mut cookie_names: Vec<String> =
                    profile.cookies.iter().map(|c| c.name.clone()).collect();
                if let Some((_, raw_c)) = profile
                    .set_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                {
                    for k in parse_cookie_header(raw_c).into_keys() {
                        if !cookie_names.contains(&k) {
                            cookie_names.push(k);
                        }
                    }
                }
                let header_names: Vec<String> = profile.set_headers.keys().cloned().collect();
                Ok(json!({
                    "ok": true,
                    "name": profile.name,
                    "exchange_id": p.id,
                    "merged": p.merge,
                    "headers": header_names,
                    "cookie_names": cookie_names,
                }))
            }
            "cookies_list" | "profile_inspect" => {
                #[derive(Deserialize)]
                struct P {
                    name: String,
                }
                let p: P = parse_params(params)?;
                let prof = self.store.get_session(&p.name)?.ok_or_else(|| {
                    LooperError::Store(format!("session profile '{}' not found", p.name))
                })?;
                Ok(inspect_profile_session(&prof))
            }
            "profile_import" => {
                #[derive(Deserialize)]
                struct P {
                    name: String,
                    path: Option<String>,
                    value: Option<Value>,
                    cookies: Option<Value>,
                    json: Option<Value>,
                    #[serde(default)]
                    merge: bool,
                }
                let p: P = parse_params(params)?;
                let raw_val = if let Some(ref fpath) = p.path {
                    Value::String(std::fs::read_to_string(fpath)?)
                } else if let Some(v) = p.json.or(p.cookies).or(p.value) {
                    v
                } else {
                    return Err(LooperError::InvalidInput(
                        "profile_import requires 'path', 'cookies', 'json', or 'value'".to_string(),
                    ));
                };
                let imported = import_profile_payload(p.name.clone(), &raw_val)
                    .map_err(LooperError::InvalidInput)?;
                let profile = if p.merge {
                    let existing = self.store.get_session(&p.name)?;
                    build_merged_profile(
                        existing,
                        imported.name,
                        imported.description,
                        imported.set_headers,
                        BTreeMap::new(),
                        imported.remove_headers,
                        imported.cookies,
                    )
                } else {
                    imported
                };
                self.store.upsert_session(&profile)?;
                let mut out = inspect_profile_session(&profile);
                if let Some(map) = out.as_object_mut() {
                    map.insert("ok".to_string(), Value::Bool(true));
                    map.insert("merged".to_string(), Value::Bool(p.merge));
                }
                Ok(out)
            }
            "profile_export" => {
                #[derive(Deserialize)]
                struct P {
                    name: String,
                    path: Option<String>,
                }
                let p: P = parse_params(params)?;
                let prof = self.store.get_session(&p.name)?.ok_or_else(|| {
                    LooperError::Store(format!("session profile '{}' not found", p.name))
                })?;
                let payload = json!({
                    "name": prof.name,
                    "description": prof.description,
                    "set_headers": prof.set_headers,
                    "remove_headers": prof.remove_headers,
                    "cookies": prof.cookies,
                    "inspection": inspect_profile_session(&prof),
                });
                if let Some(ref fpath) = p.path {
                    let pretty = serde_json::to_string_pretty(&payload)?;
                    std::fs::write(fpath, &pretty)?;
                    Ok(json!({
                        "ok": true,
                        "exported": true,
                        "name": prof.name,
                        "path": fpath,
                        "bytes": pretty.len(),
                    }))
                } else {
                    Ok(payload)
                }
            }
            "flow_save" => {
                #[derive(Deserialize)]
                struct P {
                    name: String,
                    description: Option<String>,
                    steps: Option<Vec<Value>>,
                    exchange_ids: Option<Vec<i64>>,
                }
                let p: P = parse_params(params)?;
                let steps: Vec<Value> = if let Some(s) = p.steps {
                    s
                } else if let Some(ids) = p.exchange_ids {
                    let mut built = Vec::new();
                    for (i, eid) in ids.into_iter().enumerate() {
                        let ex = self.store.get_exchange(eid)?.ok_or_else(|| {
                            LooperError::Store(format!("exchange {eid} not found"))
                        })?;
                        built.push(json!({
                            "name": format!("ex-{eid}-{}", i + 1),
                            "id": eid,
                            "method": ex.method,
                            "url": ex.full_url(),
                        }));
                    }
                    built
                } else {
                    return Err(LooperError::InvalidInput(
                        "flow_save requires 'steps' or 'exchange_ids'".to_string(),
                    ));
                };
                if steps.is_empty() {
                    return Err(LooperError::InvalidInput(
                        "flow_save steps cannot be empty".to_string(),
                    ));
                }
                let step_count = steps.len();
                let flow = SavedFlow {
                    name: p.name.clone(),
                    description: p.description,
                    steps_json: serde_json::to_string(&steps)?,
                    created_at_ms: Utc::now().timestamp_millis(),
                };
                self.store.upsert_flow(&flow)?;
                Ok(json!({
                    "ok": true,
                    "name": flow.name,
                    "step_count": step_count,
                }))
            }
            "flow_list" => {
                let flows = self.store.list_flows()?;
                let summaries: Vec<Value> = flows
                    .into_iter()
                    .map(|f| {
                        let parsed = serde_json::from_str::<Vec<Value>>(&f.steps_json)
                            .unwrap_or_default();
                        let step_names: Vec<String> = parsed
                            .iter()
                            .enumerate()
                            .map(|(i, s)| {
                                s.get("name")
                                    .and_then(Value::as_str)
                                    .map(str::to_string)
                                    .unwrap_or_else(|| format!("step-{}", i + 1))
                            })
                            .collect();
                        json!({
                            "name": f.name,
                            "description": f.description,
                            "step_count": parsed.len(),
                            "step_names": step_names,
                            "created_at_ms": f.created_at_ms,
                        })
                    })
                    .collect();
                Ok(json!({ "flows": summaries }))
            }
            "flow_inspect" | "flow_get" => {
                #[derive(Deserialize)]
                struct P {
                    name: String,
                }
                let p: P = parse_params(params)?;
                let flow = self.store.get_flow(&p.name)?.ok_or_else(|| {
                    LooperError::Store(format!("saved flow '{}' not found", p.name))
                })?;
                let steps: Value = serde_json::from_str(&flow.steps_json).unwrap_or(Value::Array(vec![]));
                Ok(json!({
                    "name": flow.name,
                    "description": flow.description,
                    "created_at_ms": flow.created_at_ms,
                    "steps": steps,
                }))
            }
            "flow_delete" => {
                #[derive(Deserialize)]
                struct P {
                    name: String,
                }
                let p: P = parse_params(params)?;
                let deleted = self.store.delete_flow(&p.name)?;
                Ok(json!({ "deleted": deleted, "name": p.name }))
            }
            "list_sessions" | "profile_list" => {
                let sessions = self.store.list_sessions()?;
                let enriched: Vec<Value> = sessions
                    .iter()
                    .map(|s| {
                        let insp = inspect_profile_session(s);
                        json!({
                            "name": s.name,
                            "description": s.description,
                            "set_headers": s.set_headers,
                            "remove_headers": s.remove_headers,
                            "cookies": s.cookies,
                            "cookie_count": insp["cookie_count"],
                            "stale": insp["stale"],
                            "expiring_soon": insp["expiring_soon"],
                        })
                    })
                    .collect();
                Ok(json!({ "sessions": enriched }))
            }
            "delete_session" | "profile_delete" => {
                #[derive(Deserialize)]
                struct P {
                    name: String,
                }
                let p: P = parse_params(params)?;
                let deleted = self.store.delete_session(&p.name)?;
                Ok(json!({ "deleted": deleted, "name": p.name }))
            }
            "finding_add" | "add_finding" => {
                #[derive(Deserialize)]
                struct P {
                    #[serde(alias = "id")]
                    exchange_id: Option<i64>,
                    #[serde(alias = "name")]
                    title: String,
                    #[serde(default)]
                    category: Option<String>,
                    #[serde(default)]
                    severity: Option<String>,
                    #[serde(default, alias = "value", alias = "description")]
                    detail: Option<String>,
                    host: Option<String>,
                    path: Option<String>,
                }
                let p: P = parse_params(params)?;
                let severity = match p
                    .severity
                    .as_deref()
                    .unwrap_or("info")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "info" => Severity::Info,
                    "low" => Severity::Low,
                    "medium" => Severity::Medium,
                    "high" => Severity::High,
                    "critical" => Severity::Critical,
                    other => {
                        return Err(LooperError::InvalidInput(format!(
                            "invalid severity '{other}' (expected info|low|medium|high|critical)"
                        )))
                    }
                };
                let (auto_host, auto_path) = if let Some(ex_id) = p.exchange_id {
                    if let Some(ex) = self.store.get_exchange(ex_id)? {
                        (Some(ex.host), Some(ex.path))
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
                let mut finding = Finding {
                    id: 0,
                    timestamp_ms: Utc::now().timestamp_millis(),
                    exchange_id: p.exchange_id,
                    title: p.title,
                    category: p.category.unwrap_or_else(|| "manual".to_string()),
                    severity,
                    detail: p.detail.unwrap_or_default(),
                    host: p.host.or(auto_host),
                    path: p.path.or(auto_path),
                };
                let id = self.store.insert_finding(&finding)?;
                finding.id = id;
                Ok(json!({ "ok": true, "id": id, "finding": finding }))
            }
            "list_findings" | "finding_list" => {
                let findings = self.store.list_findings()?;
                Ok(json!({ "findings": findings }))
            }
            "import_har" => {
                #[derive(Deserialize)]
                struct P {
                    path: Option<String>,
                    json: Option<String>,
                }
                let p: P = parse_params(params)?;
                let content = match (p.path, p.json) {
                    (Some(path), _) => std::fs::read_to_string(&path)?,
                    (None, Some(raw)) => raw,
                    (None, None) => {
                        return Err(LooperError::InvalidInput(
                            "import_har requires 'path' or 'json'".to_string(),
                        ))
                    }
                };
                let imported = self.store.import_har(&content)?;
                Ok(json!({ "imported": imported }))
            }
            "export_har" => {
                #[derive(Default, Deserialize)]
                struct P {
                    path: Option<String>,
                    host: Option<String>,
                    #[serde(default)]
                    filter: HistoryFilter,
                }
                let mut p: P = parse_params(params)?;
                if p.filter.host.is_none() {
                    p.filter.host = p.host;
                }
                let har = self.store.export_har(&p.filter)?;
                if let Some(path) = p.path {
                    std::fs::write(&path, &har)?;
                    Ok(json!({ "exported": true, "path": path, "bytes": har.len() }))
                } else {
                    Ok(json!({ "exported": true, "har": har }))
                }
            }
            "import_burp_xml" | "import_burp" => {
                #[derive(Deserialize)]
                struct P {
                    path: Option<String>,
                    xml: Option<String>,
                }
                let p: P = parse_params(params)?;
                let content = match (p.path, p.xml) {
                    (Some(path), _) => std::fs::read_to_string(&path)?,
                    (None, Some(raw)) => raw,
                    (None, None) => {
                        return Err(LooperError::InvalidInput(
                            "import_burp_xml requires 'path' or 'xml'".to_string(),
                        ))
                    }
                };
                let imported = self.store.import_burp_xml(&content)?;
                Ok(json!({ "imported": imported }))
            }
            "export_curl" => {
                #[derive(Deserialize)]
                struct P {
                    id: i64,
                    profile: Option<String>,
                }
                let p: P = parse_params(params)?;
                let mut ex = self
                    .store
                    .get_exchange(p.id)?
                    .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.id)))?;
                if let Some(ref pname) = p.profile {
                    let prof = self.store.get_session(pname)?.ok_or_else(|| {
                        LooperError::Store(format!("session profile '{pname}' not found"))
                    })?;
                    ex = apply_session_profile(&ex, &prof);
                }
                Ok(json!({
                    "id": p.id,
                    "profile": p.profile,
                    "curl": export_curl(&ex),
                }))
            }
            "export_raw_http" => {
                #[derive(Deserialize)]
                struct P {
                    id: i64,
                }
                let p: P = parse_params(params)?;
                let ex = self
                    .store
                    .get_exchange(p.id)?
                    .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.id)))?;
                let (request, response) = export_raw_http(&ex);
                Ok(json!({
                    "id": p.id,
                    "request": request,
                    "response": response,
                }))
            }
            "export_markdown" => {
                #[derive(Deserialize)]
                struct P {
                    id: i64,
                }
                let p: P = parse_params(params)?;
                let ex = self
                    .store
                    .get_exchange(p.id)?
                    .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.id)))?;
                Ok(json!({
                    "id": p.id,
                    "markdown": export_markdown(&ex),
                }))
            }
            "export_burp_xml" => {
                #[derive(Default, Deserialize)]
                struct P {
                    path: Option<String>,
                    host: Option<String>,
                    #[serde(default)]
                    filter: HistoryFilter,
                }
                let mut p: P = parse_params(params)?;
                if p.filter.host.is_none() {
                    p.filter.host = p.host;
                }
                let summaries = self.store.query_history(&p.filter)?;
                let mut exchanges = Vec::with_capacity(summaries.len());
                for s in summaries {
                    if let Some(ex) = self.store.get_exchange(s.id)? {
                        exchanges.push(ex);
                    }
                }
                let xml = export_burp_xml(&exchanges);
                if let Some(path) = p.path {
                    std::fs::write(&path, &xml)?;
                    Ok(json!({
                        "exported": true,
                        "path": path,
                        "count": exchanges.len(),
                        "bytes": xml.len(),
                    }))
                } else {
                    Ok(json!({
                        "exported": true,
                        "count": exchanges.len(),
                        "xml": xml,
                    }))
                }
            }
            other => Err(LooperError::InvalidInput(format!(
                "unknown project action: '{other}'"
            ))),
        }
    }
}

pub async fn run_serve(store: Arc<LooperStore>, default_ca_dir: PathBuf) -> Result<()> {
    let mut state = DaemonState::new(store, default_ca_dir);
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(req) => state.handle_request(req).await,
            Err(e) => RpcResponse::err(Value::Null, format!("invalid JSON request: {e}")),
        };
        let mut out = serde_json::to_string(&resp)?;
        out.push('\n');
        stdout.write_all(out.as_bytes()).await?;
        stdout.flush().await?;
    }

    state.shutdown().await;
    Ok(())
}

pub fn spawn_recorder(
    store: Arc<LooperStore>,
    rx: mpsc::UnboundedReceiver<CapturedEvent>,
) -> JoinHandle<()> {
    spawn_recorder_with_tree(store, rx, None)
}

pub fn spawn_recorder_with_tree(
    store: Arc<LooperStore>,
    mut rx: mpsc::UnboundedReceiver<CapturedEvent>,
    live_tree: Option<Arc<RwLock<LiveApiTree>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let store_clone = Arc::clone(&store);
            let tree_clone = live_tree.as_ref().map(Arc::clone);
            let res = tokio::task::spawn_blocking(move || match event {
                CapturedEvent::Http(mut ex) => {
                    let id = store_clone.insert_exchange(&ex)?;
                    ex.id = id;
                    if let Some(tree) = tree_clone {
                        ingest_into_live_tree(&store_clone, &tree, &ex, None);
                    }
                    Ok(())
                }
                CapturedEvent::Ws(msg) => store_clone.insert_ws_message(&msg).map(|_| ()),
            })
            .await;

            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!("failed to persist captured event: {e}"),
                Err(e) => error!("recorder task join error: {e}"),
            }
        }
    })
}

fn ingest_into_live_tree(
    store: &LooperStore,
    live_tree: &Arc<RwLock<LiveApiTree>>,
    ex: &HttpExchange,
    explicit_profile: Option<&str>,
) {
    let sessions = store.list_sessions().unwrap_or_default();
    let scope_rules = store.load_scope_rules().unwrap_or_default();
    if let Ok(mut guard) = live_tree.write() {
        guard.ingest_exchange(ex, explicit_profile, &sessions, &scope_rules);
    }
}

fn sync_live_tree_from_store(
    store: &LooperStore,
    live_tree: &Arc<RwLock<LiveApiTree>>,
) -> Result<()> {
    let last_id = live_tree
        .read()
        .map_err(|e| LooperError::Analyze(format!("live tree lock poisoned: {e}")))?
        .last_ingested_exchange_id;
    let summaries = store.query_history(&HistoryFilter::default())?;
    let pending: Vec<i64> = summaries
        .into_iter()
        .filter(|s| s.id > last_id)
        .map(|s| s.id)
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let sessions = store.list_sessions().unwrap_or_default();
    let scope_rules = store.load_scope_rules().unwrap_or_default();
    let mut guard = live_tree
        .write()
        .map_err(|e| LooperError::Analyze(format!("live tree lock poisoned: {e}")))?;
    for id in pending {
        if id <= guard.last_ingested_exchange_id {
            continue;
        }
        if let Some(ex) = store.get_exchange(id)? {
            guard.ingest_exchange(&ex, None, &sessions, &scope_rules);
        }
    }
    Ok(())
}

fn mutate_path_value(path: &str, explicit_target: Option<&str>, value: &str) -> Result<String> {
    if let Some(target) = explicit_target {
        if !target.is_empty() && path.contains(target) {
            return Ok(path.replacen(target, value, 1));
        }
        return Err(LooperError::InvalidInput(format!(
            "mutate_target '{target}' not found in path '{path}'"
        )));
    }
    for placeholder in [
        "{id}",
        "{uuid}",
        "{hex}",
        "{param}",
        "%7Bid%7D",
        "%7bid%7d",
        "%7Buuid%7D",
        "%7buuid%7d",
        "%7Bhex%7D",
        "%7bhex%7d",
        "%7Bparam%7D",
        "%7bparam%7d",
    ] {
        if path.contains(placeholder) {
            return Ok(path.replacen(placeholder, value, 1));
        }
    }
    let (_, params) = canonicalize_path_with_params(path);
    if let Some(last_param) = params.last() {
        let mut segs: Vec<String> = path.split('/').map(str::to_string).collect();
        if last_param.segment_index < segs.len() {
            segs[last_param.segment_index] = value.to_string();
            return Ok(segs.join("/"));
        }
    }
    Err(LooperError::InvalidInput(format!(
        "no placeholder ({{id}}/{{uuid}}/{{hex}}) or numeric/UUID/hex ID segment found in path '{path}'; pass 'mutate_target' to specify which substring to swap"
    )))
}

pub fn load_exchanges_for_analysis(
    store: &LooperStore,
    id: Option<i64>,
    host: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<HttpExchange>> {
    if let Some(id) = id {
        let ex = store
            .get_exchange(id)?
            .ok_or_else(|| LooperError::Store(format!("exchange {id} not found")))?;
        return Ok(vec![ex]);
    }
    let filter = HistoryFilter {
        host,
        limit,
        ..Default::default()
    };
    let summaries = store.query_history(&filter)?;
    let mut out = Vec::with_capacity(summaries.len());
    for s in summaries {
        if let Some(ex) = store.get_exchange(s.id)? {
            out.push(ex);
        }
    }
    Ok(out)
}

pub fn build_inspect_json(
    ex: &HttpExchange,
    ws_messages: &[looper_core::WsMessage],
    decode: bool,
    max_body_bytes: usize,
) -> Value {
    build_inspect_json_opts(ex, ws_messages, decode, decode, decode, max_body_bytes)
}

pub fn build_inspect_json_opts(
    ex: &HttpExchange,
    ws_messages: &[looper_core::WsMessage],
    decode: bool,
    decode_jwt: bool,
    decode_graphql: bool,
    max_body_bytes: usize,
) -> Value {
    let req_bytes = if decode {
        decompress_body(&ex.req_body, ex.req_header("content-encoding"))
    } else {
        ex.req_body.clone()
    };
    let res_bytes = if decode {
        decompress_body(&ex.res_body, ex.res_header("content-encoding"))
    } else {
        ex.res_body.clone()
    };

    let (req_preview, req_truncated) = preview_body(&req_bytes, max_body_bytes);
    let (res_preview, res_truncated) = preview_body(&res_bytes, max_body_bytes);

    let mut obj = json!({
        "id": ex.id,
        "timestamp_ms": ex.timestamp_ms,
        "url": ex.full_url(),
        "scheme": ex.scheme,
        "host": ex.host,
        "port": ex.port,
        "method": ex.method,
        "path": ex.path,
        "query": ex.query,
        "http_version": ex.http_version,
        "status": ex.status,
        "duration_ms": ex.duration_ms,
        "content_type": ex.content_type,
        "tags": ex.tags,
        "note": ex.note,
        "source": ex.source,
        "req_headers": ex.req_headers,
        "req_body_len": req_bytes.len(),
        "req_body_truncated": req_truncated,
        "req_body": req_preview,
        "res_headers": ex.res_headers,
        "res_body_len": res_bytes.len(),
        "res_body_truncated": res_truncated,
        "res_body": res_preview,
        "ws_messages": ws_messages,
    });

    if let Some(map) = obj.as_object_mut() {
        if decode_jwt {
            let jwts = find_jwts_in_exchange(ex);
            map.insert(
                "jwts".to_string(),
                serde_json::to_value(jwts).unwrap_or(Value::Null),
            );
        }
        if decode_graphql {
            let graphql = parse_graphql_request(ex);
            map.insert(
                "graphql".to_string(),
                serde_json::to_value(graphql).unwrap_or(Value::Null),
            );
        }
        if decode {
            let is_sse = ex
                .content_type
                .as_deref()
                .or_else(|| ex.res_header("content-type"))
                .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
                .unwrap_or(false);
            if is_sse {
                let events = parse_sse_events(&res_bytes);
                map.insert(
                    "sse_events".to_string(),
                    serde_json::to_value(events).unwrap_or(Value::Null),
                );
            }
        }
    }

    obj
}

fn preview_body(bytes: &[u8], max_bytes: usize) -> (Value, bool) {
    let truncated = bytes.len() > max_bytes;
    let slice = if truncated {
        &bytes[..max_bytes]
    } else {
        bytes
    };
    match std::str::from_utf8(slice) {
        Ok(text) => (json!({ "encoding": "utf8", "data": text }), truncated),
        Err(_) => (
            json!({
                "encoding": "base64",
                "data": base64::engine::general_purpose::STANDARD.encode(slice),
            }),
            truncated,
        ),
    }
}

fn parse_string_or_list(val: Value, field: &str) -> Result<Vec<String>> {
    match val {
        Value::String(s) => Ok(vec![s]),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::String(s) => out.push(s),
                    other => {
                        return Err(LooperError::InvalidInput(format!(
                            "'{field}' entries must be strings, got {other}"
                        )))
                    }
                }
            }
            Ok(out)
        }
        other => Err(LooperError::InvalidInput(format!(
            "'{field}' must be a string or array of strings, got {other}"
        ))),
    }
}

fn build_scope_rule(
    include: bool,
    raw_pattern: &str,
    explicit_path_prefix: Option<String>,
) -> Result<ScopeRule> {
    let trimmed = raw_pattern.trim();
    if trimmed.is_empty() {
        return Err(LooperError::InvalidInput(
            "scope rule pattern must not be empty".to_string(),
        ));
    }
    let (host_pattern, derived_path) = if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).map_err(|e| {
            LooperError::InvalidInput(format!("invalid scope URL pattern '{trimmed}': {e}"))
        })?;
        let host = parsed.host_str().ok_or_else(|| {
            LooperError::InvalidInput(format!("scope URL pattern '{trimmed}' missing host"))
        })?;
        let path = parsed.path();
        let path_prefix = if !path.is_empty() && path != "/" {
            Some(path.to_string())
        } else {
            None
        };
        (host.to_string(), path_prefix)
    } else if let Some((host, rest)) = trimmed.split_once('/') {
        let host = host.trim();
        if host.is_empty() {
            return Err(LooperError::InvalidInput(format!(
                "scope pattern '{trimmed}' missing host"
            )));
        }
        let path_prefix = if rest.is_empty() {
            None
        } else {
            Some(format!("/{rest}"))
        };
        (host.to_string(), path_prefix)
    } else {
        (trimmed.to_string(), None)
    };

    Ok(ScopeRule {
        include,
        host_pattern,
        path_prefix: explicit_path_prefix.or(derived_path),
    })
}

fn parse_scope_rule_value(val: Value) -> Result<ScopeRule> {
    if let Value::String(s) = val {
        return build_scope_rule(true, &s, None);
    }

    #[derive(Debug, Deserialize)]
    struct ScopeRuleInput {
        include: Option<bool>,
        action: Option<String>,
        host_pattern: Option<String>,
        pattern: Option<String>,
        host: Option<String>,
        path_prefix: Option<String>,
    }

    let r: ScopeRuleInput = serde_json::from_value(val)?;
    let include = match (r.include, r.action.as_deref()) {
        (Some(inc), _) => inc,
        (None, Some(act)) => match act.to_ascii_lowercase().as_str() {
            "include" | "allow" => true,
            "exclude" | "deny" => false,
            other => {
                return Err(LooperError::InvalidInput(format!(
                    "invalid scope rule action '{other}' (expected include|exclude)"
                )))
            }
        },
        (None, None) => {
            return Err(LooperError::InvalidInput(
                "scope rule requires 'include' (bool) or 'action' ('include'|'exclude')"
                    .to_string(),
            ))
        }
    };

    let raw_pattern = r.host_pattern.or(r.pattern).or(r.host).ok_or_else(|| {
        LooperError::InvalidInput(
            "scope rule requires 'host_pattern', 'pattern', or 'host'".to_string(),
        )
    })?;

    build_scope_rule(include, &raw_pattern, r.path_prefix)
}

fn parse_headers_value(val: Value) -> Result<Vec<HeaderPair>> {
    match val {
        Value::Object(map) => {
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                let val_str = match v {
                    Value::String(s) => s,
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                out.push(HeaderPair::new(k, val_str));
            }
            Ok(out)
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::String(s) => {
                        let (k, v) = s.split_once(':').ok_or_else(|| {
                            LooperError::InvalidInput(format!(
                                "header string '{s}' must be in 'Name: Value' format"
                            ))
                        })?;
                        out.push(HeaderPair::new(k.trim(), v.trim()));
                    }
                    other => {
                        let hp: HeaderPair = serde_json::from_value(other)?;
                        out.push(hp);
                    }
                }
            }
            Ok(out)
        }
        other => Err(LooperError::InvalidInput(format!(
            "headers must be an object, array of 'Name: Value' strings, or array of {{name, value}}, got {other}"
        ))),
    }
}

struct ParsedHttpUrl {
    scheme: String,
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
}

fn parse_http_url(url_str: &str) -> Result<ParsedHttpUrl> {
    let parsed = Url::parse(url_str)
        .map_err(|e| LooperError::InvalidInput(format!("invalid url '{url_str}': {e}")))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(LooperError::InvalidInput(format!(
            "unsupported URL scheme '{scheme}' (expected http or https)"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| LooperError::InvalidInput(format!("url '{url_str}' missing host")))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    let query = parsed.query().map(str::to_string);
    Ok(ParsedHttpUrl {
        scheme,
        host,
        port,
        path,
        query,
    })
}

fn pick_raw_input<const N: usize>(candidates: [Option<Value>; N]) -> Option<Value> {
    let is_non_empty = |v: &Value| match v {
        Value::Null => false,
        Value::String(s) => !s.trim().is_empty(),
        _ => true,
    };
    let mut fallback = None;
    for cand in candidates.into_iter().flatten() {
        if is_non_empty(&cand) {
            return Some(cand);
        }
        if fallback.is_none() {
            fallback = Some(cand);
        }
    }
    fallback
}

fn has_bare_lf(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            return true;
        }
    }
    false
}

fn normalize_raw_http1_crlf(raw: &str) -> String {
    let crlf_sep = raw.find("\r\n\r\n");
    let lf_sep = raw.find("\n\n");

    let (head, body, sep_was_crlf) = match (crlf_sep, lf_sep) {
        (Some(c), Some(l)) if c <= l => (&raw[..c], &raw[c + 4..], true),
        (Some(_), Some(l)) => (&raw[..l], &raw[l + 2..], false),
        (Some(c), None) => (&raw[..c], &raw[c + 4..], true),
        (None, Some(l)) => (&raw[..l], &raw[l + 2..], false),
        (None, None) => (raw.trim_end_matches(&['\r', '\n'][..]), "", false),
    };

    if sep_was_crlf && !has_bare_lf(head) {
        return raw.to_string();
    }

    let norm_head = head.replace("\r\n", "\n").replace('\n', "\r\n");
    format!("{norm_head}\r\n\r\n{body}")
}

fn upsert_raw_header(header_lines: &mut Vec<String>, name: &str, value: &str) {
    let mut replaced = false;
    let mut i = 0;
    while i < header_lines.len() {
        let matches = header_lines[i]
            .split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name));
        if matches {
            if !replaced {
                header_lines[i] = format!("{name}: {value}");
                replaced = true;
                i += 1;
            } else {
                header_lines.remove(i);
            }
        } else {
            i += 1;
        }
    }
    if !replaced {
        header_lines.push(format!("{name}: {value}"));
    }
}

fn apply_headers_and_profile_to_raw(
    raw: &mut String,
    extra_headers: &[HeaderPair],
    profile: Option<&SessionProfile>,
) {
    if extra_headers.is_empty() && profile.is_none() {
        return;
    }
    let Some(sep_idx) = raw.find("\r\n\r\n") else {
        return;
    };
    let head = &raw[..sep_idx];
    let body = raw[sep_idx + 4..].to_string();
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next().map(str::to_string) else {
        return;
    };
    let mut header_lines: Vec<String> = lines
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();

    for h in extra_headers {
        upsert_raw_header(&mut header_lines, &h.name, &h.value);
    }
    if let Some(prof) = profile {
        if !prof.remove_headers.is_empty() {
            header_lines.retain(|line| {
                !line.split_once(':').is_some_and(|(k, _)| {
                    prof.remove_headers
                        .iter()
                        .any(|rem| k.trim().eq_ignore_ascii_case(rem))
                })
            });
        }
        for (name, value) in &prof.set_headers {
            upsert_raw_header(&mut header_lines, name, value);
        }
    }

    let mut rebuilt = req_line;
    for hl in header_lines {
        rebuilt.push_str("\r\n");
        rebuilt.push_str(&hl);
    }
    rebuilt.push_str("\r\n\r\n");
    rebuilt.push_str(&body);
    *raw = rebuilt;
}

fn parse_host_header_value(raw_val: &str) -> (Option<String>, Option<u16>) {
    let v = raw_val.trim();
    if v.is_empty() {
        return (None, None);
    }
    if let Some(rest) = v.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.trim().parse::<u16>().ok());
            return (Some(host.to_string()), port);
        }
    }
    if let Some((h, p)) = v.rsplit_once(':') {
        if let Ok(port) = p.trim().parse::<u16>() {
            let host = h.trim();
            if !host.is_empty() {
                return (Some(host.to_string()), Some(port));
            }
        }
    }
    (Some(v.to_string()), None)
}

fn extract_host_port_from_raw(raw: &str) -> (Option<String>, Option<u16>) {
    let head = match raw.find("\r\n\r\n") {
        Some(idx) => &raw[..idx],
        None => raw,
    };
    for line in head.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                return parse_host_header_value(val);
            }
        }
    }
    (None, None)
}

fn extract_request_line_url(raw: &str) -> Option<ParsedHttpUrl> {
    let first_line = raw.split("\r\n").next()?;
    let target = first_line.split_whitespace().nth(1)?;
    if target.starts_with("http://") || target.starts_with("https://") {
        parse_http_url(target).ok()
    } else {
        None
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "127.0.0.1" || h == "localhost" || h == "::1"
}

#[allow(clippy::too_many_arguments)]
fn build_raw_replay_request(
    store: &LooperStore,
    raw_val: Value,
    id: Option<i64>,
    url: Option<&str>,
    explicit_host: Option<&str>,
    explicit_port: Option<u16>,
    explicit_tls: Option<bool>,
    extra_headers: &[HeaderPair],
    profile: Option<&SessionProfile>,
) -> Result<ReplayRequest> {
    #[derive(Debug, Deserialize)]
    struct RawObjInput {
        host: Option<String>,
        port: Option<u16>,
        use_tls: Option<bool>,
        raw: String,
    }

    let (obj_host, obj_port, obj_tls, raw_str) = match raw_val {
        Value::String(s) => {
            if s.trim_start().starts_with('{') {
                if let Ok(obj) = serde_json::from_str::<RawObjInput>(&s) {
                    (obj.host, obj.port, obj.use_tls, obj.raw)
                } else {
                    (None, None, None, s)
                }
            } else {
                (None, None, None, s)
            }
        }
        Value::Object(_) => {
            let obj: RawObjInput = serde_json::from_value(raw_val)?;
            (obj.host, obj.port, obj.use_tls, obj.raw)
        }
        other => {
            return Err(LooperError::InvalidInput(format!(
                "raw/raw_http1 must be a string or {{host,port,use_tls,raw}} object, got {other}"
            )))
        }
    };

    if raw_str.trim().is_empty() {
        return Err(LooperError::InvalidInput(
            "raw HTTP/1.1 request must not be empty".to_string(),
        ));
    }

    let mut normalized = normalize_raw_http1_crlf(&raw_str);
    apply_headers_and_profile_to_raw(&mut normalized, extra_headers, profile);

    let url_parsed = match url {
        Some(u) => Some(parse_http_url(u)?),
        None => None,
    };
    let need_ex_lookup =
        id.is_some() && (obj_host.is_none() || obj_port.is_none() || obj_tls.is_none());
    let ex_target = if need_ex_lookup {
        if let Some(ex_id) = id {
            let ex = store
                .get_exchange(ex_id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {ex_id} not found")))?;
            Some((ex.host, ex.port, ex.scheme.eq_ignore_ascii_case("https")))
        } else {
            None
        }
    } else {
        None
    };
    let reqline_url = extract_request_line_url(&normalized);
    let (hdr_host, hdr_port) = extract_host_port_from_raw(&normalized);
    let (extra_hdr_host, extra_hdr_port) = extra_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .map(|h| parse_host_header_value(&h.value))
        .unwrap_or((None, None));

    let host = obj_host
        .or_else(|| explicit_host.map(str::to_string))
        .or_else(|| url_parsed.as_ref().map(|u| u.host.clone()))
        .or_else(|| ex_target.as_ref().map(|(h, _, _)| h.clone()))
        .or_else(|| reqline_url.as_ref().map(|u| u.host.clone()))
        .or(hdr_host.clone())
        .or(extra_hdr_host)
        .ok_or_else(|| {
            LooperError::InvalidInput(
                "could not determine target host. Pass 'url', 'host', 'id', or a 'Host:' header. Simplest call: {\"url\":\"https://api.example.com/v1/me\",\"record\":true}".to_string(),
            )
        })?;

    let port_opt = obj_port
        .or(explicit_port)
        .or_else(|| url_parsed.as_ref().map(|u| u.port))
        .or_else(|| ex_target.as_ref().map(|(_, p, _)| *p))
        .or_else(|| reqline_url.as_ref().map(|u| u.port))
        .or(hdr_port)
        .or(extra_hdr_port);

    let tls_opt = obj_tls
        .or(explicit_tls)
        .or_else(|| url_parsed.as_ref().map(|u| u.scheme == "https"))
        .or_else(|| ex_target.as_ref().map(|(_, _, tls)| *tls))
        .or_else(|| reqline_url.as_ref().map(|u| u.scheme == "https"));

    let (port, use_tls) = match (port_opt, tls_opt) {
        (Some(p), Some(tls)) => (p, tls),
        (None, Some(tls)) => (if tls { 443 } else { 80 }, tls),
        (Some(80), None) => (80, false),
        (Some(443), None) => (443, true),
        (Some(p), None) => (p, !is_loopback_host(&host)),
        (None, None) => (443, true),
    };

    ensure_raw_host_and_content_length(&mut normalized, &host, port, use_tls, hdr_host.is_some());

    Ok(ReplayRequest::raw_http1(
        host,
        port,
        use_tls,
        normalized.into_bytes(),
    ))
}

fn ensure_raw_host_and_content_length(
    raw: &mut String,
    host: &str,
    port: u16,
    use_tls: bool,
    has_host_header: bool,
) {
    let Some(sep_idx) = raw.find("\r\n\r\n") else {
        return;
    };
    let head = &raw[..sep_idx];
    let body_len = raw.len() - (sep_idx + 4);
    let has_framing = head.split("\r\n").skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, _)| {
            let k = k.trim();
            k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding")
        })
    });
    let need_host = !has_host_header;
    let need_cl = body_len > 0 && !has_framing;
    if !need_host && !need_cl {
        return;
    }

    let mut insert = String::new();
    if need_host {
        let default_port = (!use_tls && port == 80) || (use_tls && port == 443);
        let host_val = if default_port {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        insert.push_str(&format!("\r\nHost: {host_val}"));
    }
    if need_cl {
        insert.push_str(&format!("\r\nContent-Length: {body_len}"));
    }
    raw.insert_str(sep_idx, &insert);
}

fn merge_replay_overrides(
    overrides: Option<ReplayOverrides>,
    method: Option<String>,
    extra_headers: Vec<HeaderPair>,
    body_override: Option<Vec<u8>>,
) -> Option<ReplayOverrides> {
    if overrides.is_none()
        && method.is_none()
        && extra_headers.is_empty()
        && body_override.is_none()
    {
        return None;
    }
    let mut ov = overrides.unwrap_or_default();
    if let Some(m) = method {
        ov.method = Some(m);
    }
    for h in extra_headers {
        ov.set_headers.insert(h.name, h.value);
    }
    if let Some(b) = body_override {
        ov.body = Some(b);
    }
    Some(ov)
}

fn encode_replay_body(
    body_base64: Option<&str>,
    json_val: Option<Value>,
    form_val: Option<Value>,
    multipart_val: Option<Vec<Value>>,
    raw_body_val: Option<Value>,
    gzip_body: bool,
    extra_headers: &mut Vec<HeaderPair>,
) -> Result<Option<Vec<u8>>> {
    let mut inferred_ct: Option<String> = None;
    let body_opt = if let Some(b64) = body_base64 {
        Some(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| LooperError::InvalidInput(format!("invalid body_base64: {e}")))?,
        )
    } else if let Some(parts_raw) = multipart_val {
        let mut parts = Vec::with_capacity(parts_raw.len());
        for item in parts_raw {
            let obj = item.as_object().ok_or_else(|| {
                LooperError::InvalidInput("multipart entries must be JSON objects".to_string())
            })?;
            let name = obj
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| LooperError::InvalidInput("multipart part requires 'name'".to_string()))?
                .to_string();
            let filename = obj
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_string);
            let content_type = obj
                .get("content_type")
                .and_then(Value::as_str)
                .map(str::to_string);
            let data = if let Some(b64) = obj
                .get("value_base64")
                .or_else(|| obj.get("data_base64"))
                .and_then(Value::as_str)
            {
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| {
                        LooperError::InvalidInput(format!("invalid multipart value_base64: {e}"))
                    })?
            } else if let Some(s) = obj.get("value").and_then(Value::as_str) {
                s.as_bytes().to_vec()
            } else if let Some(v) = obj.get("value") {
                v.to_string().into_bytes()
            } else {
                Vec::new()
            };
            parts.push(MultipartPart {
                name,
                filename,
                content_type,
                data,
            });
        }
        let (ct, body) = encode_multipart_form(&parts, None);
        inferred_ct = Some(ct);
        Some(body)
    } else if let Some(fv) = form_val {
        let mut pairs = Vec::new();
        if let Some(map) = fv.as_object() {
            for (k, v) in map {
                let sv = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                pairs.push((k.clone(), sv));
            }
        } else if let Some(arr) = fv.as_array() {
            for item in arr {
                if let Some(pair) = item.as_array() {
                    if pair.len() >= 2 {
                        let k = pair[0].as_str().unwrap_or_default().to_string();
                        let v = match &pair[1] {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        pairs.push((k, v));
                    }
                }
            }
        } else {
            return Err(LooperError::InvalidInput(
                "form must be an object {k: v} or array of [k, v] pairs".to_string(),
            ));
        }
        inferred_ct = Some("application/x-www-form-urlencoded".to_string());
        Some(encode_form_urlencoded(&pairs))
    } else if let Some(jv) = json_val {
        inferred_ct = Some("application/json".to_string());
        Some(serde_json::to_vec(&jv)?)
    } else if let Some(bv) = raw_body_val {
        match bv {
            Value::String(s) => Some(s.into_bytes()),
            Value::Null => None,
            other => {
                inferred_ct = Some("application/json".to_string());
                Some(serde_json::to_vec(&other)?)
            }
        }
    } else {
        None
    };

    if let Some(ct) = inferred_ct {
        if !extra_headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("content-type"))
        {
            extra_headers.push(HeaderPair::new("Content-Type", ct));
        }
    }

    if gzip_body {
        if let Some(raw) = body_opt {
            let compressed = gzip_bytes(&raw)?;
            if !extra_headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("content-encoding"))
            {
                extra_headers.push(HeaderPair::new("Content-Encoding", "gzip"));
            }
            return Ok(Some(compressed));
        }
    }

    Ok(body_opt)
}

async fn execute_with_retry(
    client: &ReplayClient,
    req: &ReplayRequest,
    retries: usize,
    backoff_ms: u64,
) -> Result<HttpExchange> {
    let mut attempt = 0usize;
    loop {
        match client.execute(req).await {
            Ok(ex) => {
                let retryable_status = matches!(ex.status, Some(429 | 502 | 503 | 504));
                if retryable_status && attempt < retries {
                    let delay = backoff_ms.saturating_mul(1u64 << attempt.min(6));
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    attempt += 1;
                    continue;
                }
                return Ok(ex);
            }
            Err(e) => {
                if attempt < retries {
                    let delay = backoff_ms.saturating_mul(1u64 << attempt.min(6));
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    attempt += 1;
                    continue;
                }
                return Err(e);
            }
        }
    }
}

fn build_merged_profile(
    existing: Option<SessionProfile>,
    name: String,
    description: Option<String>,
    incoming_headers: BTreeMap<String, String>,
    incoming_cookies: BTreeMap<String, String>,
    incoming_remove: Vec<String>,
    incoming_cookie_entries: Vec<CookieEntry>,
) -> SessionProfile {
    let mut set_headers = existing
        .as_ref()
        .map(|p| p.set_headers.clone())
        .unwrap_or_default();
    let mut remove_headers = existing
        .as_ref()
        .map(|p| p.remove_headers.clone())
        .unwrap_or_default();
    let mut cookies = existing
        .as_ref()
        .map(|p| p.cookies.clone())
        .unwrap_or_default();
    let desc = description.or_else(|| existing.and_then(|p| p.description));

    // Seed cookie jar from any existing Cookie header
    let mut cookie_jar = set_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .map(|(_, v)| parse_cookie_header(v))
        .unwrap_or_default();

    // Apply incoming headers case-insensitively (merging Cookie into jar)
    for (k, v) in incoming_headers {
        if k.eq_ignore_ascii_case("cookie") {
            for (ck, cv) in parse_cookie_header(&v) {
                cookie_jar.insert(ck, cv);
            }
            remove_headers.retain(|r| !r.eq_ignore_ascii_case("cookie"));
            continue;
        }
        let stale: Vec<String> = set_headers
            .keys()
            .filter(|ek| ek.eq_ignore_ascii_case(&k))
            .cloned()
            .collect();
        for sk in stale {
            set_headers.remove(&sk);
        }
        remove_headers.retain(|r| !r.eq_ignore_ascii_case(&k));
        set_headers.insert(k, v);
    }

    // Merge incoming explicit cookies map into both structured jar & cookie_jar
    if !incoming_cookies.is_empty() {
        for (ck, cv) in incoming_cookies {
            cookie_jar.insert(ck.clone(), cv.clone());
            cookies.retain(|c| c.name != ck);
            cookies.push(CookieEntry {
                name: ck,
                value: cv,
                domain: None,
                path: Some("/".to_string()),
                expires_ms: None,
                http_only: false,
                secure: false,
                same_site: None,
                origin_host: None,
            });
        }
        remove_headers.retain(|r| !r.eq_ignore_ascii_case("cookie"));
    }

    // Merge structured cookie entries (from import / exchange extraction)
    for ce in incoming_cookie_entries {
        cookies.retain(|c| {
            !(c.name == ce.name
                && c.domain.as_deref().map(str::to_ascii_lowercase)
                    == ce.domain.as_deref().map(str::to_ascii_lowercase)
                && c.path.as_deref().unwrap_or("/") == ce.path.as_deref().unwrap_or("/"))
        });
        cookies.push(ce);
        remove_headers.retain(|r| !r.eq_ignore_ascii_case("cookie"));
    }

    // Write back deduplicated Cookie header if legacy Cookie header was in use
    let stale_cookie_keys: Vec<String> = set_headers
        .keys()
        .filter(|ek| ek.eq_ignore_ascii_case("cookie"))
        .cloned()
        .collect();
    for sk in stale_cookie_keys {
        set_headers.remove(&sk);
    }
    if !cookie_jar.is_empty() {
        set_headers.insert("Cookie".to_string(), format_cookie_header(&cookie_jar));
    }

    // Apply incoming remove_headers (and remove them from set_headers/cookies)
    for rem in incoming_remove {
        let stale: Vec<String> = set_headers
            .keys()
            .filter(|ek| ek.eq_ignore_ascii_case(&rem))
            .cloned()
            .collect();
        for sk in stale {
            set_headers.remove(&sk);
        }
        if rem.eq_ignore_ascii_case("cookie") {
            cookies.clear();
        }
        if !remove_headers
            .iter()
            .any(|existing_r| existing_r.eq_ignore_ascii_case(&rem))
        {
            remove_headers.push(rem);
        }
    }

    SessionProfile {
        name,
        description: desc,
        set_headers,
        remove_headers,
        cookies,
    }
}

async fn follow_redirects(
    client: &ReplayClient,
    first: HttpExchange,
    max_hops: usize,
    host_limits: &HostRateLimiter,
) -> Result<(HttpExchange, Vec<(String, ParsedSetCookie)>)> {
    let mut current = first;
    let mut hop_cookies: Vec<(String, ParsedSetCookie)> = Vec::new();
    let mut all_set_cookies: Vec<(String, ParsedSetCookie)> = Vec::new();

    for _ in 0..max_hops {
        let hop_sc = extract_set_cookies(&current.res_headers);
        for sc in &hop_sc {
            hop_cookies.push((current.host.clone(), sc.clone()));
            all_set_cookies.push((current.host.clone(), sc.clone()));
        }

        let Some(status) = current.status else {
            return Ok((current, all_set_cookies));
        };
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Ok((current, all_set_cookies));
        }
        let Some(location) = current.res_header("location").map(str::to_string) else {
            return Ok((current, all_set_cookies));
        };
        let base_url = Url::parse(&current.full_url())
            .map_err(|e| LooperError::Replay(format!("invalid redirect base url: {e}")))?;
        let target_url = base_url.join(&location).map_err(|e| {
            LooperError::Replay(format!("invalid redirect Location '{location}': {e}"))
        })?;
        let parsed = parse_http_url(target_url.as_str())?;
        let same_origin = parsed.scheme.eq_ignore_ascii_case(&current.scheme)
            && parsed.host.eq_ignore_ascii_case(&current.host)
            && parsed.port == current.port;
        let target_is_https = parsed.scheme.eq_ignore_ascii_case("https");

        let switch_to_get = status == 303
            || (matches!(status, 301 | 302) && current.method.eq_ignore_ascii_case("POST"));

        let mut next_headers = current.req_headers.clone();
        next_headers.retain(|h| !h.name.eq_ignore_ascii_case("host"));
        if !same_origin {
            next_headers.retain(|h| {
                !h.name.eq_ignore_ascii_case("authorization")
                    && !h.name.eq_ignore_ascii_case("cookie")
            });
        }
        // Carry Set-Cookie updates from previous hop(s) onto the next hop (domain/path/secure checked)
        if !hop_cookies.is_empty() {
            apply_set_cookies_to_headers(
                &mut next_headers,
                &hop_cookies,
                &parsed.host,
                &parsed.path,
                target_is_https,
            );
        }

        let (next_method, next_body) = if switch_to_get {
            next_headers.retain(|h| {
                !h.name.eq_ignore_ascii_case("content-length")
                    && !h.name.eq_ignore_ascii_case("content-type")
            });
            ("GET".to_string(), Vec::new())
        } else {
            (current.method.clone(), current.req_body.clone())
        };

        let next_host = parsed.host.clone();
        let next_ex = HttpExchange {
            id: 0,
            timestamp_ms: Utc::now().timestamp_millis(),
            scheme: parsed.scheme,
            host: parsed.host,
            port: parsed.port,
            method: next_method,
            path: parsed.path,
            query: parsed.query,
            http_version: "HTTP/1.1".to_string(),
            req_headers: next_headers,
            req_body: next_body,
            status: None,
            res_headers: Vec::new(),
            res_body: Vec::new(),
            duration_ms: 0,
            content_type: None,
            tags: Vec::new(),
            note: None,
            source: "replay".to_string(),
        };
        let _permit = host_limits.acquire(&next_host).await;
        current = client
            .execute(&ReplayRequest::from_exchange(next_ex))
            .await?;
    }
    for sc in extract_set_cookies(&current.res_headers) {
        all_set_cookies.push((current.host.clone(), sc));
    }
    Ok((current, all_set_cookies))
}

fn filter_ignored_headers(diff: &mut ExchangeDiff, ignore_headers: &[String]) {
    if ignore_headers.is_empty() {
        return;
    }
    let is_ignored = |name: &str| {
        ignore_headers
            .iter()
            .any(|ig| name.eq_ignore_ascii_case(ig))
    };
    diff.headers.added.retain(|h| !is_ignored(&h.name));
    diff.headers.removed.retain(|h| !is_ignored(&h.name));
    diff.headers.changed.retain(|h| !is_ignored(&h.name));
    diff.req_headers.added.retain(|h| !is_ignored(&h.name));
    diff.req_headers.removed.retain(|h| !is_ignored(&h.name));
    diff.req_headers.changed.retain(|h| !is_ignored(&h.name));
}

fn parse_params<T: serde::de::DeserializeOwned>(params: Value) -> Result<T> {
    let val = if params.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        params
    };
    serde_json::from_value(val).map_err(LooperError::Serde)
}

fn default_true() -> bool {
    true
}

fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

#[allow(dead_code)]
fn _keep_types_in_scope(_: BTreeMap<String, String>, _: Vec<HeaderPair>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_exchange() -> HttpExchange {
        HttpExchange {
            id: 0,
            timestamp_ms: 1_700_000_000_000,
            scheme: "https".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            method: "GET".to_string(),
            path: "/api/v1/users/42".to_string(),
            query: Some("expand=roles".to_string()),
            http_version: "HTTP/1.1".to_string(),
            req_headers: vec![HeaderPair::new("Host", "api.example.com")],
            req_body: Vec::new(),
            status: Some(200),
            res_headers: vec![
                HeaderPair::new("content-type", "application/json"),
                HeaderPair::new("server", "nginx/1.25.0"),
            ],
            res_body: br#"{"id":42,"role":"admin","active":true}"#.to_vec(),
            duration_ms: 15,
            content_type: Some("application/json".to_string()),
            tags: Vec::new(),
            note: None,
            source: "proxy".to_string(),
        }
    }

    #[tokio::test]
    async fn daemon_handles_core_rpc_ops() {
        let store = Arc::new(LooperStore::open_in_memory().unwrap());
        let id1 = store.insert_exchange(&sample_exchange()).unwrap();
        let mut ex2 = sample_exchange();
        ex2.res_body = br#"{"id":42,"role":"user","active":false}"#.to_vec();
        let id2 = store.insert_exchange(&ex2).unwrap();

        let ca_dir = std::env::temp_dir().join(format!(
            "mashbox-looper-serve-test-ca-{}",
            std::process::id()
        ));
        let mut daemon = DaemonState::new(Arc::clone(&store), ca_dir.clone());

        // 1. project stats
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(1),
                op: "project".to_string(),
                params: json!({"action": "stats"}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["exchange_count"], 2);

        // 2. history
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(2),
                op: "history".to_string(),
                params: json!({"host": "api.example.com", "limit": 10}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["count"], 2);

        // 3. inspect
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(3),
                op: "inspect".to_string(),
                params: json!({"id": id1}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["id"], id1);

        // 4. diff pair
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(4),
                op: "diff".to_string(),
                params: json!({"baseline_id": id1, "candidate_id": id2}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["mode"], "pair");

        // 5. analyze passive + sitemap + openapi
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(5),
                op: "analyze".to_string(),
                params: json!({"kind": "passive"}),
            })
            .await;
        assert!(resp.ok);
        assert!(resp.result.unwrap()["findings"].as_array().unwrap().len() >= 2);

        // 6. proxy start / status / set_scope / set_rules / stop
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(6),
                op: "proxy_start".to_string(),
                params: json!({"listen": "127.0.0.1:0"}),
            })
            .await;
        assert!(resp.ok, "proxy_start failed: {:?}", resp.error);
        assert_eq!(resp.result.unwrap()["running"], true);

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(7),
                op: "proxy_set_scope".to_string(),
                params: json!({"rules": [{"include": true, "host_pattern": "*.example.com", "path_prefix": null}]}),
            })
            .await;
        assert!(resp.ok);

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(8),
                op: "proxy_stop".to_string(),
                params: json!({}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["running"], false);

        let _ = std::fs::remove_dir_all(&ca_dir);
    }

    #[tokio::test]
    async fn daemon_handles_wave2_ops() {
        let store = Arc::new(LooperStore::open_in_memory().unwrap());

        let mut login = sample_exchange();
        login.timestamp_ms = 1_700_000_001_000;
        login.method = "POST".to_string();
        login.path = "/api/v1/login".to_string();
        login.res_body = br#"{"token":"tok_wave2_secret_999"}"#.to_vec();
        let id1 = store.insert_exchange(&login).unwrap();

        let mut profile = sample_exchange();
        profile.timestamp_ms = 1_700_000_002_000;
        profile.req_headers.push(HeaderPair::new(
            "Authorization",
            "Bearer tok_wave2_secret_999",
        ));
        let id2 = store.insert_exchange(&profile).unwrap();

        let mut sse = sample_exchange();
        sse.timestamp_ms = 1_700_000_003_000;
        sse.content_type = Some("text/event-stream".to_string());
        sse.res_headers = vec![HeaderPair::new("content-type", "text/event-stream")];
        sse.res_body = b"event: chunk\nid: 1\ndata: hello\n\n".to_vec();
        let id_sse = store.insert_exchange(&sse).unwrap();

        let ca_dir = std::env::temp_dir().join(format!(
            "mashbox-looper-serve-wave2-ca-{}",
            std::process::id()
        ));
        let mut daemon = DaemonState::new(Arc::clone(&store), ca_dir.clone());

        // 1. analyze with `action: "trace"` alias
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(1),
                op: "analyze".to_string(),
                params: json!({"action": "trace", "id": id2, "value": "tok_wave2_secret_999"}),
            })
            .await;
        assert!(resp.ok, "trace failed: {:?}", resp.error);
        let trace_res = resp.result.unwrap();
        assert_eq!(trace_res["kind"], "trace");
        assert_eq!(
            trace_res["report"]["hits"][0]["source_exchange_id"],
            json!(id1)
        );

        // 2. inspect SSE exchange includes sse_events
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(2),
                op: "inspect".to_string(),
                params: json!({"id": id_sse}),
            })
            .await;
        assert!(resp.ok);
        let sse_res = resp.result.unwrap();
        assert_eq!(sse_res["sse_events"].as_array().unwrap().len(), 1);
        assert_eq!(sse_res["sse_events"][0]["data"], "hello");

        // 3. project export_curl / export_raw_http / export_markdown / export_burp_xml
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(3),
                op: "project".to_string(),
                params: json!({"action": "export_curl", "id": id1}),
            })
            .await;
        assert!(resp.ok);
        assert!(resp.result.unwrap()["curl"]
            .as_str()
            .unwrap()
            .contains("curl -X POST"));

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(4),
                op: "project".to_string(),
                params: json!({"action": "export_raw_http", "id": id1}),
            })
            .await;
        assert!(resp.ok);
        let raw_res = resp.result.unwrap();
        assert!(raw_res["request"]
            .as_str()
            .unwrap()
            .starts_with("POST /api/v1/login"));

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(5),
                op: "project".to_string(),
                params: json!({"action": "export_markdown", "id": id1}),
            })
            .await;
        assert!(resp.ok);
        assert!(resp.result.unwrap()["markdown"]
            .as_str()
            .unwrap()
            .contains("#### cURL"));

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(6),
                op: "project".to_string(),
                params: json!({"action": "export_burp_xml"}),
            })
            .await;
        assert!(resp.ok);
        let xml_res = resp.result.unwrap();
        assert_eq!(xml_res["count"], 3);
        assert!(xml_res["xml"].as_str().unwrap().contains("<items "));

        // 4. proxy_breakpoints
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(7),
                op: "proxy_breakpoints".to_string(),
                params: json!({
                    "rules": [{
                        "name": "pause-api",
                        "enabled": true,
                        "host_pattern": "api.example.com",
                        "path_prefix": "/api/",
                        "method": "POST"
                    }]
                }),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["rules"].as_array().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&ca_dir);
    }

    #[tokio::test]
    async fn daemon_handles_friction_aliases() {
        let store = Arc::new(LooperStore::open_in_memory().unwrap());
        let id1 = store.insert_exchange(&sample_exchange()).unwrap();
        let mut ex2 = sample_exchange();
        ex2.res_body = br#"{"id":42,"role":"user","active":false}"#.to_vec();
        let id2 = store.insert_exchange(&ex2).unwrap();

        let ca_dir = std::env::temp_dir().join(format!(
            "mashbox-looper-serve-aliases-ca-{}",
            std::process::id()
        ));
        let mut daemon = DaemonState::new(Arc::clone(&store), ca_dir.clone());

        // diff with id_a / id_b aliases
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(1),
                op: "diff".to_string(),
                params: json!({"id_a": id1, "id_b": id2}),
            })
            .await;
        assert!(resp.ok, "diff id_a/id_b failed: {:?}", resp.error);
        assert_eq!(resp.result.unwrap()["mode"], "pair");

        // project profile_set top-level with headers / strip_headers
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(2),
                op: "project".to_string(),
                params: json!({
                    "action": "profile_set",
                    "name": "unauth",
                    "headers": {"X-Role": "anon"},
                    "strip_headers": ["Authorization", "Cookie"]
                }),
            })
            .await;
        assert!(resp.ok, "profile_set top-level failed: {:?}", resp.error);

        // project upsert_session nested profile object
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(3),
                op: "project".to_string(),
                params: json!({
                    "action": "upsert_session",
                    "profile": {
                        "name": "admin",
                        "description": "Admin role",
                        "set_headers": {"Authorization": "Bearer secret"},
                        "remove_headers": []
                    }
                }),
            })
            .await;
        assert!(resp.ok, "upsert_session nested failed: {:?}", resp.error);

        // project profile_list
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(4),
                op: "project".to_string(),
                params: json!({"action": "profile_list"}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(
            resp.result.unwrap()["sessions"].as_array().unwrap().len(),
            2
        );

        // project profile_delete
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(5),
                op: "project".to_string(),
                params: json!({"action": "profile_delete", "name": "admin"}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["deleted"], true);

        // project tag & note aliases
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(6),
                op: "project".to_string(),
                params: json!({"action": "tag", "id": id1, "tag": "idor"}),
            })
            .await;
        assert!(resp.ok);

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(7),
                op: "project".to_string(),
                params: json!({"action": "note", "id": id1, "note": "check auth"}),
            })
            .await;
        assert!(resp.ok);

        let _ = std::fs::remove_dir_all(&ca_dir);
    }

    #[tokio::test]
    async fn proxy_set_scope_accepts_all_ergonomic_shapes() {
        let store = Arc::new(LooperStore::open_in_memory().unwrap());
        let ca_dir = std::env::temp_dir().join(format!(
            "mashbox-looper-serve-scope-ca-{}",
            std::process::id()
        ));
        let mut daemon = DaemonState::new(Arc::clone(&store), ca_dir.clone());

        // Shape 1: Josh's failing call #1: rules with action + pattern
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(1),
                op: "proxy_set_scope".to_string(),
                params: json!({
                    "rules": [
                        {"action": "include", "pattern": "hpanel.hostinger.com"},
                        {"action": "exclude", "pattern": "*.sentry.io"}
                    ]
                }),
            })
            .await;
        assert!(resp.ok, "set_scope action+pattern failed: {:?}", resp.error);
        let rules = store.load_scope_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules[0].include);
        assert_eq!(rules[0].host_pattern, "hpanel.hostinger.com");
        assert!(!rules[1].include);
        assert_eq!(rules[1].host_pattern, "*.sentry.io");
        assert!(is_in_scope(&rules, "hpanel.hostinger.com", "/api"));
        assert!(!is_in_scope(&rules, "o1.ingest.sentry.io", "/api"));

        // Shape 2: include / exclude arrays
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(2),
                op: "proxy_set_scope".to_string(),
                params: json!({
                    "include": ["api.example.com", "*.hostinger.com/api"],
                    "exclude": ["cdn.hostinger.com"]
                }),
            })
            .await;
        assert!(
            resp.ok,
            "set_scope include/exclude failed: {:?}",
            resp.error
        );
        let rules = store.load_scope_rules().unwrap();
        assert_eq!(rules.len(), 3);
        assert!(rules[0].include && rules[0].host_pattern == "api.example.com");
        assert!(
            rules[1].include
                && rules[1].host_pattern == "*.hostinger.com"
                && rules[1].path_prefix.as_deref() == Some("/api")
        );
        assert!(!rules[2].include && rules[2].host_pattern == "cdn.hostinger.com");
        assert!(is_in_scope(&rules, "hpanel.hostinger.com", "/api/v1"));
        assert!(!is_in_scope(&rules, "cdn.hostinger.com", "/api/v1"));

        // Shape 3: rules with include:bool + pattern
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(3),
                op: "proxy_set_scope".to_string(),
                params: json!({
                    "rules": [
                        {"include": true, "pattern": "hpanel.hostinger.com"},
                        {"include": false, "pattern": "*.sentry.io"}
                    ]
                }),
            })
            .await;
        assert!(
            resp.ok,
            "set_scope include:bool+pattern failed: {:?}",
            resp.error
        );
        assert_eq!(store.load_scope_rules().unwrap().len(), 2);

        // Shape 4: single string include / exclude
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(4),
                op: "proxy_set_scope".to_string(),
                params: json!({
                    "include": "hpanel.hostinger.com",
                    "exclude": "*.sentry.io"
                }),
            })
            .await;
        assert!(resp.ok, "set_scope single strings failed: {:?}", resp.error);
        assert_eq!(store.load_scope_rules().unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&ca_dir);
    }

    #[test]
    fn raw_http1_target_resolution_and_crlf_normalization() {
        let store = LooperStore::open_in_memory().unwrap();

        // Default Host: hpanel.hostinger.com -> port 443, use_tls = true
        let req = build_raw_replay_request(
            &store,
            json!(
                "GET /api/v1 HTTP/1.1\r\nHost: hpanel.hostinger.com\r\nConnection: close\r\n\r\n"
            ),
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
        match req {
            ReplayRequest::RawHttp1 {
                host,
                port,
                use_tls,
                raw_bytes,
            } => {
                assert_eq!(host, "hpanel.hostinger.com");
                assert_eq!(port, 443);
                assert!(use_tls);
                assert_eq!(
                    raw_bytes,
                    b"GET /api/v1 HTTP/1.1\r\nHost: hpanel.hostinger.com\r\nConnection: close\r\n\r\n"
                );
            }
            _ => panic!("expected RawHttp1"),
        }

        // Bare LF normalized to CRLF + Host: example.com:80 -> port 80, use_tls = false
        let req = build_raw_replay_request(
            &store,
            json!("GET /test HTTP/1.1\nHost: example.com:80\nConnection: close\n\n"),
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
        match req {
            ReplayRequest::RawHttp1 {
                host,
                port,
                use_tls,
                raw_bytes,
            } => {
                assert_eq!(host, "example.com");
                assert_eq!(port, 80);
                assert!(!use_tls);
                assert_eq!(
                    raw_bytes,
                    b"GET /test HTTP/1.1\r\nHost: example.com:80\r\nConnection: close\r\n\r\n"
                );
            }
            _ => panic!("expected RawHttp1"),
        }

        // JSON-encoded object string (Josh call #5)
        let req = build_raw_replay_request(
            &store,
            json!("{\"host\":\"hpanel.hostinger.com\",\"port\":443,\"use_tls\":true,\"raw\":\"GET /api/wh-api/api/v1/websites HTTP/1.1\\r\\nHost: hpanel.hostinger.com\\r\\nConnection: close\\r\\n\\r\\n\"}"),
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
        )
        .unwrap();
        match req {
            ReplayRequest::RawHttp1 {
                host,
                port,
                use_tls,
                ..
            } => {
                assert_eq!(host, "hpanel.hostinger.com");
                assert_eq!(port, 443);
                assert!(use_tls);
            }
            _ => panic!("expected RawHttp1"),
        }
    }

    #[tokio::test]
    async fn replay_handles_all_nine_shapes_over_loopback() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    let has_crlf = req_str.contains("\r\n\r\n");
                    let auth = req_str
                        .lines()
                        .find_map(|l| {
                            l.split_once(':').and_then(|(k, v)| {
                                k.trim()
                                    .eq_ignore_ascii_case("authorization")
                                    .then(|| v.trim().to_string())
                            })
                        })
                        .unwrap_or_default();

                    if path == "/redirect" {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        return;
                    }

                    let body = serde_json::json!({
                        "method": method,
                        "path": path,
                        "auth": auth,
                        "crlf": has_crlf
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = Arc::new(LooperStore::open_in_memory().unwrap());
        let ca_dir = std::env::temp_dir().join(format!(
            "mashbox-looper-serve-replay-ca-{}",
            std::process::id()
        ));
        let mut daemon = DaemonState::new(Arc::clone(&store), ca_dir.clone());

        // Set up `hpanel` profile (with cookies too!)
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(0),
                op: "project".to_string(),
                params: json!({
                    "action": "profile_set",
                    "name": "hpanel",
                    "headers": {"Authorization": "Bearer hpanel-tok"},
                    "cookies": {"sid": "abc123"}
                }),
            })
            .await;
        assert!(resp.ok, "profile_set failed: {:?}", resp.error);

        let host_port = format!("127.0.0.1:{}", addr.port());

        // Call #2: structured url + method + headers + follow_redirects:false + record:true
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(2),
                op: "replay".to_string(),
                params: json!({
                    "method": "GET",
                    "url": format!("http://{host_port}/api/medusa/platform/v1/stores"),
                    "headers": {"Accept": "application/json", "User-Agent": "Mashbox-Looper tenancy-audit"},
                    "follow_redirects": false,
                    "record": true
                }),
            })
            .await;
        assert!(resp.ok, "call #2 failed: {:?}", resp.error);
        let r2 = resp.result.unwrap();
        assert_eq!(r2["saved"], true);
        assert_eq!(r2["exchange"]["status"], 200);
        let saved_id = r2["exchange"]["id"].as_i64().unwrap();
        assert!(saved_id > 0);

        // Redirect follow check: follow_redirects:false vs true
        let resp_no_redir = daemon
            .handle_request(RpcRequest {
                id: json!(21),
                op: "replay".to_string(),
                params: json!({
                    "url": format!("http://{host_port}/redirect"),
                    "follow_redirects": false
                }),
            })
            .await;
        assert!(resp_no_redir.ok);
        assert_eq!(resp_no_redir.result.unwrap()["exchange"]["status"], 302);

        let resp_redir = daemon
            .handle_request(RpcRequest {
                id: json!(22),
                op: "replay".to_string(),
                params: json!({
                    "url": format!("http://{host_port}/redirect"),
                    "follow_redirects": true
                }),
            })
            .await;
        assert!(
            resp_redir.ok,
            "follow_redirects failed: {:?}",
            resp_redir.error
        );
        assert_eq!(resp_redir.result.unwrap()["exchange"]["path"], "/final");

        // Call #3: raw_http1 string without id
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(3),
                op: "replay".to_string(),
                params: json!({
                    "raw_http1": format!("GET /api/resources/api/v2/resources HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"),
                    "record": true
                }),
            })
            .await;
        assert!(resp.ok, "call #3 failed: {:?}", resp.error);
        assert_eq!(resp.result.unwrap()["exchange"]["status"], 200);

        // Call #4: both raw and raw_http1 together
        let raw4 = format!("GET /api/medusa/platform/v1/stores HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(4),
                op: "replay".to_string(),
                params: json!({
                    "raw": raw4,
                    "raw_http1": raw4,
                    "record": true
                }),
            })
            .await;
        assert!(resp.ok, "call #4 failed: {:?}", resp.error);
        assert_eq!(resp.result.unwrap()["exchange"]["status"], 200);

        // Call #5: raw as JSON-encoded object string + profile + record
        let json_encoded_raw = serde_json::json!({
            "host": "127.0.0.1",
            "port": addr.port(),
            "use_tls": false,
            "raw": format!("GET /api/wh-api/api/v1/websites HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n")
        })
        .to_string();
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(5),
                op: "replay".to_string(),
                params: json!({
                    "profile": "hpanel",
                    "record": true,
                    "raw": json_encoded_raw
                }),
            })
            .await;
        assert!(resp.ok, "call #5 failed: {:?}", resp.error);
        let r5 = resp.result.unwrap();
        assert_eq!(r5["exchange"]["status"], 200);
        let body5: Value =
            serde_json::from_str(r5["exchange"]["res_body"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(body5["auth"], "Bearer hpanel-tok");

        // Call #6: raw with bare LF + headers + profile + record
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(6),
                op: "replay".to_string(),
                params: json!({
                    "profile": "hpanel",
                    "record": true,
                    "raw": format!("GET /api/wh-api/api/v1/websites HTTP/1.1\nHost: {host_port}\nConnection: close\n\n"),
                    "headers": {"Host": host_port}
                }),
            })
            .await;
        assert!(resp.ok, "call #6 failed: {:?}", resp.error);
        let r6 = resp.result.unwrap();
        let body6: Value =
            serde_json::from_str(r6["exchange"]["res_body"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(body6["crlf"], true);
        assert_eq!(body6["auth"], "Bearer hpanel-tok");

        // Call #7: url + raw_http1 string + profile + record
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(7),
                op: "replay".to_string(),
                params: json!({
                    "url": format!("http://{host_port}/"),
                    "raw_http1": format!("GET / HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"),
                    "profile": "hpanel",
                    "record": true
                }),
            })
            .await;
        assert!(resp.ok, "call #7 failed: {:?}", resp.error);
        let r7 = resp.result.unwrap();
        let body7: Value =
            serde_json::from_str(r7["exchange"]["res_body"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(body7["auth"], "Bearer hpanel-tok");

        // Call #8: raw as JSON object + profile + record
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(8),
                op: "replay".to_string(),
                params: json!({
                    "raw": {
                        "host": "127.0.0.1",
                        "port": addr.port(),
                        "use_tls": false,
                        "raw": format!("GET /obj-raw HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n")
                    },
                    "profile": "hpanel",
                    "record": true
                }),
            })
            .await;
        assert!(resp.ok, "call #8 failed: {:?}", resp.error);
        let r8 = resp.result.unwrap();
        let body8: Value =
            serde_json::from_str(r8["exchange"]["res_body"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(body8["path"], "/obj-raw");
        assert_eq!(body8["auth"], "Bearer hpanel-tok");

        // Call #9: raw_http1 as JSON object + profile + record
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(9),
                op: "replay".to_string(),
                params: json!({
                    "raw_http1": {
                        "host": "127.0.0.1",
                        "port": addr.port(),
                        "use_tls": false,
                        "raw": format!("GET /obj-raw-http1 HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n")
                    },
                    "profile": "hpanel",
                    "record": true
                }),
            })
            .await;
        assert!(resp.ok, "call #9 failed: {:?}", resp.error);
        let r9 = resp.result.unwrap();
        let body9: Value =
            serde_json::from_str(r9["exchange"]["res_body"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(body9["path"], "/obj-raw-http1");
        assert_eq!(body9["auth"], "Bearer hpanel-tok");

        // Replay by ID with top-level headers + profile
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(10),
                op: "replay".to_string(),
                params: json!({
                    "id": saved_id,
                    "headers": {"Authorization": "Bearer custom-id-tok"},
                    "record": true
                }),
            })
            .await;
        assert!(
            resp.ok,
            "replay by id with headers failed: {:?}",
            resp.error
        );
        let r10 = resp.result.unwrap();
        let body10: Value =
            serde_json::from_str(r10["exchange"]["res_body"]["data"].as_str().unwrap()).unwrap();
        assert_eq!(body10["auth"], "Bearer custom-id-tok");

        // Verify history query / path_prefix / in_scope_only & project finding_add / tag+value / note+value
        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(11),
                op: "history".to_string(),
                params: json!({"path_prefix": "/api/wh-api"}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(resp.result.unwrap()["count"], 2);

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(12),
                op: "project".to_string(),
                params: json!({
                    "action": "finding_add",
                    "id": saved_id,
                    "name": "Cross-tenant store read",
                    "severity": "critical",
                    "value": "Reproduced via ml_replay"
                }),
            })
            .await;
        assert!(resp.ok, "finding_add failed: {:?}", resp.error);

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(13),
                op: "project".to_string(),
                params: json!({"action": "finding_list"}),
            })
            .await;
        assert!(resp.ok);
        assert_eq!(
            resp.result.unwrap()["findings"].as_array().unwrap().len(),
            1
        );

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(14),
                op: "project".to_string(),
                params: json!({"action": "tag", "id": saved_id, "value": "tenancy"}),
            })
            .await;
        assert!(resp.ok, "tag with value failed: {:?}", resp.error);

        let resp = daemon
            .handle_request(RpcRequest {
                id: json!(15),
                op: "project".to_string(),
                params: json!({"action": "note", "id": saved_id, "value": "verified"}),
            })
            .await;
        assert!(resp.ok, "note with value failed: {:?}", resp.error);

        server.abort();
        let _ = std::fs::remove_dir_all(&ca_dir);
    }

    #[tokio::test]
    async fn live_api_tree_guarded_expand_and_mutation_matrix() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let auth = req_str
                        .lines()
                        .find_map(|l| {
                            l.split_once(':').and_then(|(k, v)| {
                                k.trim()
                                    .eq_ignore_ascii_case("authorization")
                                    .then(|| v.trim().to_string())
                            })
                        })
                        .unwrap_or_default();

                    let (status_line, extra_hdr, body) = match path {
                        "/api/v1/stores/101" => (
                            "HTTP/1.1 200 OK",
                            "Link: </api/v1/stores/101/invoices>; rel=\"invoices\"\r\n",
                            r#"{"store_id":101,"href":"/api/v1/stores/101/billing","ext":"https://evil.out-of-scope.test/secret"}"#,
                        ),
                        "/api/v1/stores/102" => {
                            if auth.is_empty() {
                                ("HTTP/1.1 403 Forbidden", "", r#"{"error":"forbidden"}"#)
                            } else {
                                (
                                    "HTTP/1.1 200 OK",
                                    "",
                                    r#"{"store_id":102,"owner":"tenant-b"}"#,
                                )
                            }
                        }
                        "/api/v1/stores/101/billing" => (
                            "HTTP/1.1 200 OK",
                            "",
                            r#"{"billing":"ok","next":"/api/v1/admin/payouts"}"#,
                        ),
                        "/api/v1/stores/101/invoices" => {
                            ("HTTP/1.1 200 OK", "", r#"{"invoices":[1,2,3]}"#)
                        }
                        _ => ("HTTP/1.1 404 Not Found", "", r#"{"error":"not_found"}"#),
                    };

                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = Arc::new(LooperStore::open_in_memory().unwrap());
        let ca_dir = std::env::temp_dir().join(format!(
            "mashbox-looper-serve-tree-ca-{}",
            std::process::id()
        ));
        let mut daemon = DaemonState::new(Arc::clone(&store), ca_dir.clone());
        let hp = format!("127.0.0.1:{}", addr.port());

        // Set up admin, member, and unauth profiles
        for (name, headers, strip) in [
            (
                "admin",
                json!({"Authorization": "Bearer admin-tok"}),
                json!([]),
            ),
            (
                "member",
                json!({"Authorization": "Bearer member-tok"}),
                json!([]),
            ),
            ("unauth", json!({}), json!(["Authorization", "Cookie"])),
        ] {
            let r = daemon
                .handle_request(RpcRequest {
                    id: json!(1),
                    op: "project".to_string(),
                    params: json!({
                        "action": "profile_set",
                        "name": name,
                        "headers": headers,
                        "strip_headers": strip
                    }),
                })
                .await;
            assert!(r.ok);
        }

        // 1. Seed via ml_replay -> live tree updates automatically and mines frontier!
        let r_seed = daemon
            .handle_request(RpcRequest {
                id: json!(2),
                op: "replay".to_string(),
                params: json!({
                    "url": format!("http://{hp}/api/v1/stores/101"),
                    "profile": "admin",
                    "record": true
                }),
            })
            .await;
        assert!(r_seed.ok, "seed replay failed: {:?}", r_seed.error);
        let seed_id = r_seed.result.unwrap()["exchange"]["id"].as_i64().unwrap();

        let tree1 = daemon
            .handle_request(RpcRequest {
                id: json!(3),
                op: "analyze".to_string(),
                params: json!({"action": "tree"}),
            })
            .await;
        assert!(tree1.ok, "analyze tree failed: {:?}", tree1.error);
        let t1 = tree1.result.unwrap();
        assert_eq!(t1["active"], false);
        assert_eq!(t1["stats"]["visited_endpoints"], 1);
        assert_eq!(t1["stats"]["unvisited_frontier_count"], 2);
        // Out-of-scope host must NOT be mined into tree
        assert!(t1["hosts"].get("evil.out-of-scope.test").is_none());

        // 2. expand MUST FAIL CLOSED when no scope is configured!
        let exp_fail = daemon
            .handle_request(RpcRequest {
                id: json!(4),
                op: "analyze".to_string(),
                params: json!({"action": "expand"}),
            })
            .await;
        assert!(!exp_fail.ok);
        assert!(exp_fail.error.unwrap().contains("fail-closed"));

        // 3. Configure scope -> expand MUST STILL REJECT unsafe POST method!
        let scope_r = daemon
            .handle_request(RpcRequest {
                id: json!(5),
                op: "proxy_set_scope".to_string(),
                params: json!({"include": ["127.0.0.1"]}),
            })
            .await;
        assert!(scope_r.ok);

        let exp_post = daemon
            .handle_request(RpcRequest {
                id: json!(6),
                op: "analyze".to_string(),
                params: json!({"action": "expand", "method": "POST"}),
            })
            .await;
        assert!(!exp_post.ok);
        assert!(exp_post.error.unwrap().contains("GET, HEAD, or OPTIONS"));

        // 4. Guarded expand (GET) probes frontier AND feeds 2nd-hop /api/v1/admin/payouts back into tree!
        let exp_ok = daemon
            .handle_request(RpcRequest {
                id: json!(7),
                op: "analyze".to_string(),
                params: json!({
                    "action": "expand",
                    "profile": "admin",
                    "method": "GET",
                    "max_requests": 5,
                    "rate_limit_ms": 50
                }),
            })
            .await;
        assert!(exp_ok.ok, "expand failed: {:?}", exp_ok.error);
        let er = exp_ok.result.unwrap();
        assert_eq!(er["probed_count"], 2);
        let frontier_paths: Vec<&str> = er["tree"]["unvisited_frontier"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x["canonical_path"].as_str())
            .collect();
        assert!(
            frontier_paths.contains(&"/api/v1/admin/payouts"),
            "expected 2nd-hop /api/v1/admin/payouts in frontier, got {frontier_paths:?}"
        );

        // 5. Mutation-matrix replay on captured exchange #seed_id across IDs x profiles
        let mm = daemon
            .handle_request(RpcRequest {
                id: json!(8),
                op: "replay".to_string(),
                params: json!({
                    "id": seed_id,
                    "mutate_ids": ["101", "102"],
                    "profiles": ["member", "unauth"],
                    "rate_limit_ms": 25,
                    "record": true
                }),
            })
            .await;
        assert!(mm.ok, "mutation_matrix failed: {:?}", mm.error);
        let mm_res = mm.result.unwrap();
        assert_eq!(mm_res["mode"], "mutation_matrix");
        assert_eq!(mm_res["count"], 4);

        // Tree now detects BOTH cross_profile_200 AND auth_boundary on /api/v1/stores/{id}!
        let tree2 = daemon
            .handle_request(RpcRequest {
                id: json!(9),
                op: "analyze".to_string(),
                params: json!({"action": "tree"}),
            })
            .await;
        assert!(tree2.ok);
        let t2 = tree2.result.unwrap();
        assert!(t2["stats"]["cross_profile_200_count"].as_u64().unwrap() >= 1);
        assert!(t2["stats"]["auth_boundary_count"].as_u64().unwrap() >= 1);
        // Zero secret tokens leaked in tree JSON
        let serialized = serde_json::to_string(&t2).unwrap();
        assert!(!serialized.contains("admin-tok"));
        assert!(!serialized.contains("member-tok"));

        server.abort();
        let _ = std::fs::remove_dir_all(&ca_dir);
    }
}
