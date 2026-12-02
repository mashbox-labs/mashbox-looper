use base64::Engine;
use looper_analyze::{
    analyze_exchange, build_sitemap, decompress_body, extract_js_endpoints, find_jwts_in_exchange,
    infer_openapi, parse_graphql_request, parse_sse_events, trace_provenance,
};
use looper_core::{
    HeaderPair, HistoryFilter, HttpExchange, LooperError, MatchReplaceRule, Result, ScopeRule,
    SessionProfile,
};
use looper_proxy::{
    BreakpointRule, CapturedEvent, CertificateAuthority, InterceptDecision, ProxyConfig,
    ProxyHandle, ProxyServer,
};
use looper_replay::{
    apply_session_profile, diff_exchanges, run_auth_matrix, ReplayClient, ReplayOverrides,
    ReplayRequest,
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
    proxy: Option<RunningProxy>,
    breakpoint_rules: Vec<BreakpointRule>,
}

impl DaemonState {
    pub fn new(store: Arc<LooperStore>, default_ca_dir: PathBuf) -> Self {
        Self {
            store,
            default_ca_dir,
            proxy: None,
            breakpoint_rules: Vec::new(),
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
            "proxy_breakpoints" => self.op_proxy_breakpoints(req.params),
            "proxy_resolve_breakpoint" => self.op_proxy_resolve_breakpoint(req.params),
            "history" => self.op_history(req.params),
            "inspect" => self.op_inspect(req.params),
            "replay" => self.op_replay(req.params).await,
            "diff" => self.op_diff(req.params).await,
            "analyze" => self.op_analyze(req.params),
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
        let recorder_task = spawn_recorder(Arc::clone(&self.store), event_rx);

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

        Ok(json!({
            "running": true,
            "listen": addr.to_string(),
            "ca_cert_path": ca_cert_path.map(|p| p.display().to_string()),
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
        match &self.proxy {
            Some(running) => Ok(json!({
                "running": true,
                "listen": running.addr.to_string(),
                "ca_cert_path": running.ca_cert_path.as_ref().map(|p| p.display().to_string()),
                "scope_rule_count": scope_rules.len(),
                "match_rule_count": match_rules.len(),
            })),
            None => Ok(json!({
                "running": false,
                "listen": Value::Null,
                "ca_cert_path": Value::Null,
                "scope_rule_count": scope_rules.len(),
                "match_rule_count": match_rules.len(),
            })),
        }
    }

    fn op_proxy_set_scope(&mut self, params: Value) -> Result<Value> {
        #[derive(Debug, Deserialize)]
        struct Params {
            rules: Vec<ScopeRule>,
        }
        let p: Params = parse_params(params)?;
        self.store.save_scope_rules(&p.rules)?;
        if let Some(ref running) = self.proxy {
            if let Ok(mut guard) = running.scope_rules.write() {
                *guard = p.rules.clone();
            }
        }
        Ok(json!({
            "saved": true,
            "count": p.rules.len(),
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
        struct Params {
            rules: Option<Vec<BreakpointRule>>,
        }
        let p: Params = parse_params(params)?;
        if let Some(rules) = p.rules {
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

        let decision = match p.decision.to_ascii_lowercase().as_str() {
            "forward" => InterceptDecision::Forward,
            "drop" => InterceptDecision::Drop,
            "modify" => {
                let ov = p.override_data.unwrap_or_default();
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
                InterceptDecision::Modify {
                    set_headers: ov.set_headers,
                    body,
                }
            }
            other => {
                return Err(LooperError::InvalidInput(format!(
                    "invalid breakpoint decision '{other}' (expected forward|drop|modify)"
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
        let filter: HistoryFilter = parse_params(params)?;
        let rows = self.store.query_history(&filter)?;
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
            #[serde(default = "default_max_body_bytes")]
            max_body_bytes: usize,
        }
        let p: Params = parse_params(params)?;
        let ex = self
            .store
            .get_exchange(p.id)?
            .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.id)))?;
        let ws_messages = self.store.list_ws_messages(p.id)?;

        Ok(build_inspect_json(
            &ex,
            &ws_messages,
            p.decode,
            p.max_body_bytes,
        ))
    }

    async fn op_replay(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Default, Deserialize)]
        struct Params {
            id: Option<i64>,
            raw_http1: Option<Value>,
            overrides: Option<ReplayOverrides>,
            profile: Option<String>,
            #[serde(default)]
            save: bool,
            #[serde(default)]
            accept_invalid_certs: bool,
        }

        let p: Params = parse_params(params)?;
        let client = ReplayClient::new(p.accept_invalid_certs);

        let mut replayed = if let Some(raw_val) = p.raw_http1 {
            let req = parse_raw_http1_request(&self.store, p.id, raw_val)?;
            client.execute(&req).await?
        } else if let Some(id) = p.id {
            let mut ex = self
                .store
                .get_exchange(id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {id} not found")))?;
            if let Some(profile_name) = p.profile {
                let prof = self.store.get_session(&profile_name)?.ok_or_else(|| {
                    LooperError::Store(format!("session profile '{profile_name}' not found"))
                })?;
                ex = apply_session_profile(&ex, &prof);
            }
            let req = match p.overrides {
                Some(ov) => ReplayRequest::from_exchange_with_overrides(ex, ov),
                None => ReplayRequest::from_exchange(ex),
            };
            client.execute(&req).await?
        } else {
            return Err(LooperError::InvalidInput(
                "replay requires either 'id' or 'raw_http1'".to_string(),
            ));
        };

        if p.save {
            let saved_id = self.store.insert_exchange(&replayed)?;
            replayed.id = saved_id;
        }

        Ok(json!({
            "saved": p.save,
            "exchange": build_inspect_json(&replayed, &[], true, DEFAULT_MAX_BODY_BYTES),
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
            let diff = diff_exchanges(&baseline, &candidate);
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
            let report = run_auth_matrix(&client, &baseline, &profiles).await?;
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

    fn op_analyze(&self, params: Value) -> Result<Value> {
        #[derive(Debug, Deserialize)]
        struct Params {
            #[serde(alias = "action")]
            kind: String,
            id: Option<i64>,
            host: Option<String>,
            limit: Option<usize>,
            value: Option<String>,
        }
        let p: Params = parse_params(params)?;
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
                "unknown analyze kind: '{other}' (expected passive|sitemap|js_endpoints|openapi|trace)"
            ))),
        }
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
                    #[serde(default, alias = "strip_headers")]
                    remove_headers: Vec<String>,
                }
                let input: ProfileInput = if let Some(nested) = params.get("profile") {
                    parse_params(nested.clone())?
                } else {
                    parse_params(params)?
                };
                let profile = SessionProfile {
                    name: input.name,
                    description: input.description,
                    set_headers: input.set_headers,
                    remove_headers: input.remove_headers,
                };
                self.store.upsert_session(&profile)?;
                Ok(json!({ "ok": true, "name": profile.name }))
            }
            "list_sessions" | "profile_list" => {
                let sessions = self.store.list_sessions()?;
                Ok(json!({ "sessions": sessions }))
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
            "list_findings" => {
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
                    #[serde(default)]
                    filter: HistoryFilter,
                }
                let p: P = parse_params(params)?;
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
                }
                let p: P = parse_params(params)?;
                let ex = self
                    .store
                    .get_exchange(p.id)?
                    .ok_or_else(|| LooperError::Store(format!("exchange {} not found", p.id)))?;
                Ok(json!({
                    "id": p.id,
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
                    #[serde(default)]
                    filter: HistoryFilter,
                }
                let p: P = parse_params(params)?;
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
    mut rx: mpsc::UnboundedReceiver<CapturedEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let store_clone = Arc::clone(&store);
            let res = tokio::task::spawn_blocking(move || match event {
                CapturedEvent::Http(ex) => store_clone.insert_exchange(&ex).map(|_| ()),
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

    if decode {
        let jwts = find_jwts_in_exchange(ex);
        let graphql = parse_graphql_request(ex);
        let is_sse = ex
            .content_type
            .as_deref()
            .or_else(|| ex.res_header("content-type"))
            .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
            .unwrap_or(false);
        let sse_events = if is_sse {
            Some(parse_sse_events(&res_bytes))
        } else {
            None
        };
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "jwts".to_string(),
                serde_json::to_value(jwts).unwrap_or(Value::Null),
            );
            map.insert(
                "graphql".to_string(),
                serde_json::to_value(graphql).unwrap_or(Value::Null),
            );
            if let Some(events) = sse_events {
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

fn parse_raw_http1_request(
    store: &LooperStore,
    id: Option<i64>,
    raw_val: Value,
) -> Result<ReplayRequest> {
    if let Some(raw_str) = raw_val.as_str() {
        let (host, port, use_tls) = if let Some(ex_id) = id {
            let ex = store
                .get_exchange(ex_id)?
                .ok_or_else(|| LooperError::Store(format!("exchange {ex_id} not found")))?;
            (ex.host, ex.port, ex.scheme.eq_ignore_ascii_case("https"))
        } else {
            return Err(LooperError::InvalidInput(
                "raw_http1 as string requires 'id' (or pass an object with host/port/use_tls/raw)"
                    .to_string(),
            ));
        };
        return Ok(ReplayRequest::raw_http1(
            host,
            port,
            use_tls,
            raw_str.as_bytes().to_vec(),
        ));
    }

    #[derive(Deserialize)]
    struct RawObj {
        host: String,
        port: u16,
        #[serde(default)]
        use_tls: bool,
        raw: String,
    }
    let obj: RawObj = serde_json::from_value(raw_val)?;
    Ok(ReplayRequest::raw_http1(
        obj.host,
        obj.port,
        obj.use_tls,
        obj.raw.into_bytes(),
    ))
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
}
