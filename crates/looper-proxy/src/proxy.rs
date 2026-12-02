use crate::breakpoint::{
    BreakpointManager, BreakpointRule, InterceptDecision, PendingIntercept,
    DEFAULT_BREAKPOINT_TIMEOUT,
};
use crate::ca::CertificateAuthority;
use crate::rewrite::{apply_body_rules, apply_header_rules};
use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use looper_core::{
    is_in_scope, HeaderPair, HttpExchange, LooperError, MatchReplaceRule, MatchTarget, Result,
    ScopeRule, WsDirection, WsMessage,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message as WsFrame;
use tracing::{debug, error, warn};

/// Events emitted by the proxy to any downstream consumer (e.g., SQLite store, UI, CLI).
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum CapturedEvent {
    Http(HttpExchange),
    Ws(WsMessage),
}

/// Configuration for `ProxyServer`.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Address to bind the proxy listener on. Defaults to `127.0.0.1:8080`.
    pub bind_addr: SocketAddr,
    /// When `true`, skip TLS certificate verification for upstream HTTPS servers.
    /// Useful for local self-signed test servers; defaults to `false`.
    pub accept_invalid_upstream_certs: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            accept_invalid_upstream_certs: false,
        }
    }
}

struct ProxyState {
    ca: Arc<CertificateAuthority>,
    event_tx: mpsc::UnboundedSender<CapturedEvent>,
    scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    match_replace_rules: Arc<RwLock<Vec<MatchReplaceRule>>>,
    breakpoints: Arc<BreakpointManager>,
    upstream_tls: Arc<rustls::ClientConfig>,
}

/// Asynchronous HTTP/HTTPS MITM proxy server.
pub struct ProxyServer {
    config: ProxyConfig,
    ca: Arc<CertificateAuthority>,
    event_tx: mpsc::UnboundedSender<CapturedEvent>,
    scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    match_replace_rules: Arc<RwLock<Vec<MatchReplaceRule>>>,
    breakpoints: Arc<RwLock<Vec<BreakpointRule>>>,
}

/// Handle to a running `ProxyServer` providing its bound address, live breakpoints, and graceful shutdown.
pub struct ProxyHandle {
    addr: SocketAddr,
    pub breakpoints: Arc<RwLock<Vec<BreakpointRule>>>,
    breakpoint_manager: Arc<BreakpointManager>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl ProxyHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn list_pending(&self) -> Vec<PendingIntercept> {
        self.breakpoint_manager.list_pending()
    }

    pub fn resolve_pending(&self, id: u64, decision: InterceptDecision) -> bool {
        self.breakpoint_manager.resolve_pending(id, decision)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

impl ProxyServer {
    pub fn new(
        config: ProxyConfig,
        ca: Arc<CertificateAuthority>,
        event_tx: mpsc::UnboundedSender<CapturedEvent>,
        scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
        match_replace_rules: Arc<RwLock<Vec<MatchReplaceRule>>>,
    ) -> Self {
        Self {
            config,
            ca,
            event_tx,
            scope_rules,
            match_replace_rules,
            breakpoints: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub fn with_breakpoints(mut self, breakpoints: Arc<RwLock<Vec<BreakpointRule>>>) -> Self {
        self.breakpoints = breakpoints;
        self
    }

    pub fn scope_rules(&self) -> Arc<RwLock<Vec<ScopeRule>>> {
        Arc::clone(&self.scope_rules)
    }

    pub fn match_replace_rules(&self) -> Arc<RwLock<Vec<MatchReplaceRule>>> {
        Arc::clone(&self.match_replace_rules)
    }

    pub fn breakpoints(&self) -> Arc<RwLock<Vec<BreakpointRule>>> {
        Arc::clone(&self.breakpoints)
    }

    pub fn ca(&self) -> Arc<CertificateAuthority> {
        Arc::clone(&self.ca)
    }

    pub async fn start(self) -> Result<ProxyHandle> {
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let addr = listener.local_addr()?;
        let upstream_tls = build_upstream_tls_config(self.config.accept_invalid_upstream_certs)?;
        let breakpoint_manager = Arc::new(BreakpointManager::new(
            Arc::clone(&self.breakpoints),
            DEFAULT_BREAKPOINT_TIMEOUT,
        ));

        let state = Arc::new(ProxyState {
            ca: self.ca,
            event_tx: self.event_tx,
            scope_rules: self.scope_rules,
            match_replace_rules: self.match_replace_rules,
            breakpoints: Arc::clone(&breakpoint_manager),
            upstream_tls,
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!(%addr, "proxy server shutting down");
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer_addr)) => {
                                let conn_state = Arc::clone(&state);
                                tokio::spawn(async move {
                                    if let Err(e) = serve_client_connection(stream, conn_state).await {
                                        debug!(%peer_addr, error = %e, "client connection ended");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "failed to accept proxy connection");
                            }
                        }
                    }
                }
            }
        });

        Ok(ProxyHandle {
            addr,
            breakpoints: breakpoint_manager.rules(),
            breakpoint_manager,
            shutdown_tx: Some(shutdown_tx),
            task,
        })
    }
}

async fn serve_client_connection(
    stream: TcpStream,
    state: Arc<ProxyState>,
) -> std::result::Result<(), hyper::Error> {
    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        async move {
            if req.method() == Method::CONNECT {
                Ok::<_, std::convert::Infallible>(handle_connect(req, state))
            } else {
                Ok(handle_http_request(req, state, None).await)
            }
        }
    });

    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(true)
        .serve_connection(io, service)
        .with_upgrades()
        .await
}

fn handle_connect(req: Request<Incoming>, state: Arc<ProxyState>) -> Response<Full<Bytes>> {
    let Some(authority) = req.uri().authority() else {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT missing authority");
    };
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(443);

    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                if let Err(e) = mitm_tls_tunnel(upgraded, host.clone(), port, state).await {
                    debug!(%host, port, error = %e, "MITM TLS tunnel ended");
                }
            }
            Err(e) => {
                warn!(%host, port, error = %e, "CONNECT upgrade failed");
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

async fn mitm_tls_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    host: String,
    port: u16,
    state: Arc<ProxyState>,
) -> Result<()> {
    let server_config = state.ca.server_config_for_host(&host)?;
    let acceptor = TlsAcceptor::from(server_config);
    let tls_stream = acceptor
        .accept(TokioIo::new(upgraded))
        .await
        .map_err(|e| LooperError::Proxy(format!("TLS MITM handshake failed for {host}: {e}")))?;

    let io = TokioIo::new(tls_stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        let host = host.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_http_request(req, state, Some(("https", host, port))).await,
            )
        }
    });

    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(io, service)
        .await
        .map_err(|e| LooperError::Proxy(format!("inner HTTPS serve error: {e}")))
}

async fn handle_http_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    tunnel_target: Option<(&str, String, u16)>,
) -> Response<Full<Bytes>> {
    if is_websocket_upgrade(&req) {
        return match handle_websocket_upgrade(req, state, tunnel_target).await {
            Ok(resp) => resp,
            Err(e) => {
                error!(error = %e, "proxy websocket upgrade failed");
                error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("websocket proxy error: {e}"),
                )
            }
        };
    }

    match handle_http_request_inner(req, state, tunnel_target).await {
        Ok(resp) => resp,
        Err(e) => {
            error!(error = %e, "proxy request failed");
            error_response(StatusCode::BAD_GATEWAY, &format!("proxy error: {e}"))
        }
    }
}

fn is_websocket_upgrade(req: &Request<Incoming>) -> bool {
    let upgrade_ws = req
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let conn_upgrade = req
        .headers()
        .get(http::header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false);
    upgrade_ws && conn_upgrade
}

async fn handle_websocket_upgrade(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    tunnel_target: Option<(&str, String, u16)>,
) -> Result<Response<Full<Bytes>>> {
    let (scheme, host, port, path, query) = {
        let (parts, _) = Request::builder()
            .method(req.method().clone())
            .uri(req.uri().clone())
            .version(req.version())
            .body(())
            .map_err(|e| LooperError::Proxy(format!("failed to inspect WS request: {e}")))?
            .into_parts();
        let mut parts = parts;
        parts.headers = req.headers().clone();
        resolve_target(&parts, tunnel_target)?
    };

    let ws_key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| LooperError::Proxy("WebSocket upgrade missing Sec-WebSocket-Key".into()))?
        .to_string();

    let in_scope = {
        let rules = state
            .scope_rules
            .read()
            .map_err(|_| LooperError::Proxy("scope_rules lock poisoned".into()))?;
        is_in_scope(&rules, &host, &path)
    };

    let req_headers = extract_headers(req.headers());
    let version = req.version();

    let ws_scheme = if scheme == "https" { "wss" } else { "ws" };
    let default_port = (ws_scheme == "ws" && port == 80) || (ws_scheme == "wss" && port == 443);
    let authority = if default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let path_and_query = match &query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.clone(),
    };
    let ws_url = format!("{ws_scheme}://{authority}{path_and_query}");

    let mut upstream_req = ws_url
        .into_client_request()
        .map_err(|e| LooperError::Proxy(format!("invalid upstream WebSocket URI: {e}")))?;

    for h in &req_headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-extensions"
                | "proxy-connection"
                | "proxy-authorization"
        ) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            upstream_req.headers_mut().append(name, val);
        }
    }

    let started = Instant::now();
    let connector = tokio_tungstenite::Connector::Rustls(Arc::clone(&state.upstream_tls));
    let (upstream_ws, upstream_resp) = tokio_tungstenite::connect_async_tls_with_config(
        upstream_req,
        None,
        false,
        Some(connector),
    )
    .await
    .map_err(|e| LooperError::Proxy(format!("upstream WebSocket connect failed: {e}")))?;
    let duration_ms = started.elapsed().as_millis() as u64;

    let res_headers = extract_headers(upstream_resp.headers());
    let subprotocol = upstream_resp
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    if in_scope {
        let exchange = HttpExchange {
            id: 0,
            timestamp_ms: Utc::now().timestamp_millis(),
            scheme: scheme.clone(),
            host: host.clone(),
            port,
            method: req.method().to_string(),
            path: path.clone(),
            query: query.clone(),
            http_version: format_http_version(version),
            req_headers,
            req_body: Vec::new(),
            status: Some(StatusCode::SWITCHING_PROTOCOLS.as_u16()),
            res_headers,
            res_body: Vec::new(),
            duration_ms,
            content_type: None,
            tags: vec!["websocket".to_string()],
            note: None,
            source: "proxy".to_string(),
        };
        let _ = state.event_tx.send(CapturedEvent::Http(exchange));
    }

    let accept_key = derive_accept_key(ws_key.as_bytes());
    let event_tx = state.event_tx.clone();

    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                    TokioIo::new(upgraded),
                    Role::Server,
                    None,
                )
                .await;
                let (mut client_sink, mut client_stream) = client_ws.split();
                let (mut upstream_sink, mut upstream_stream) = upstream_ws.split();

                let tx_c2s = event_tx.clone();
                let c2s = async move {
                    while let Some(msg_res) = client_stream.next().await {
                        match msg_res {
                            Ok(msg) => {
                                if in_scope {
                                    if let Some(ws_msg) =
                                        ws_frame_to_message(&msg, WsDirection::ClientToServer)
                                    {
                                        let _ = tx_c2s.send(CapturedEvent::Ws(ws_msg));
                                    }
                                }
                                let is_close = matches!(msg, WsFrame::Close(_));
                                if upstream_sink.send(msg).await.is_err() || is_close {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                };

                let tx_s2c = event_tx;
                let s2c = async move {
                    while let Some(msg_res) = upstream_stream.next().await {
                        match msg_res {
                            Ok(msg) => {
                                if in_scope {
                                    if let Some(ws_msg) =
                                        ws_frame_to_message(&msg, WsDirection::ServerToClient)
                                    {
                                        let _ = tx_s2c.send(CapturedEvent::Ws(ws_msg));
                                    }
                                }
                                let is_close = matches!(msg, WsFrame::Close(_));
                                if client_sink.send(msg).await.is_err() || is_close {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                };

                tokio::join!(c2s, s2c);
            }
            Err(e) => {
                warn!(error = %e, "WebSocket client upgrade failed");
            }
        }
    });

    let mut resp_builder = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept_key);
    if let Some(proto) = subprotocol {
        resp_builder = resp_builder.header("sec-websocket-protocol", proto);
    }
    resp_builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| LooperError::Proxy(format!("failed to build 101 response: {e}")))
}

fn ws_frame_to_message(frame: &WsFrame, direction: WsDirection) -> Option<WsMessage> {
    let (opcode, payload) = match frame {
        WsFrame::Text(t) => ("text", t.as_bytes().to_vec()),
        WsFrame::Binary(b) => ("binary", b.clone()),
        WsFrame::Ping(p) => ("ping", p.clone()),
        WsFrame::Pong(p) => ("pong", p.clone()),
        WsFrame::Close(c) => {
            let bytes = c
                .as_ref()
                .map(|cf| format!("{}:{}", cf.code, cf.reason).into_bytes())
                .unwrap_or_default();
            ("close", bytes)
        }
        WsFrame::Frame(_) => return None,
    };
    Some(WsMessage {
        id: 0,
        exchange_id: 0,
        timestamp_ms: Utc::now().timestamp_millis(),
        direction,
        opcode: opcode.to_string(),
        payload,
    })
}

async fn handle_http_request_inner(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    tunnel_target: Option<(&str, String, u16)>,
) -> Result<Response<Full<Bytes>>> {
    let (parts, body) = req.into_parts();
    let method = parts.method.clone();
    let version = parts.version;

    let (scheme, host, port, path, query) = resolve_target(&parts, tunnel_target)?;

    let mut req_headers = extract_headers(&parts.headers);
    let collected_req = body
        .collect()
        .await
        .map_err(|e| LooperError::Proxy(format!("failed to read request body: {e}")))?;
    let mut req_body = collected_req.to_bytes().to_vec();

    let in_scope = {
        let rules = state
            .scope_rules
            .read()
            .map_err(|_| LooperError::Proxy("scope_rules lock poisoned".into()))?;
        is_in_scope(&rules, &host, &path)
    };

    let active_mr_rules = if in_scope {
        let rules = state
            .match_replace_rules
            .read()
            .map_err(|_| LooperError::Proxy("match_replace_rules lock poisoned".into()))?;
        rules.clone()
    } else {
        Vec::new()
    };

    if in_scope && !active_mr_rules.is_empty() {
        apply_header_rules(
            &mut req_headers,
            &active_mr_rules,
            MatchTarget::RequestHeader,
        );
        apply_body_rules(&mut req_body, &active_mr_rules, MatchTarget::RequestBody);
    }

    if let Some(rule_name) = state.breakpoints.match_rule(&host, &path, method.as_str()) {
        let pending = PendingIntercept {
            id: 0,
            rule_name,
            scheme: scheme.clone(),
            host: host.clone(),
            port,
            method: method.to_string(),
            path: path.clone(),
            query: query.clone(),
            req_headers: req_headers.clone(),
            req_body: req_body.clone(),
            created_at_ms: Utc::now().timestamp_millis(),
        };
        let (intercept_id, rx) = state.breakpoints.register(pending);
        let decision = match tokio::time::timeout(state.breakpoints.timeout(), rx).await {
            Ok(Ok(decision)) => decision,
            Ok(Err(_)) => {
                state.breakpoints.remove_pending(intercept_id);
                InterceptDecision::Forward
            }
            Err(_) => {
                warn!(
                    intercept_id,
                    %host,
                    %path,
                    "breakpoint timed out; auto-forwarding request"
                );
                state.breakpoints.remove_pending(intercept_id);
                InterceptDecision::Forward
            }
        };

        match decision {
            InterceptDecision::Forward => {}
            InterceptDecision::Drop => {
                return Ok(error_response(
                    StatusCode::FORBIDDEN,
                    "request dropped by breakpoint",
                ));
            }
            InterceptDecision::Modify { set_headers, body } => {
                for hdr in set_headers {
                    if let Some(existing) = req_headers
                        .iter_mut()
                        .find(|h| h.name.eq_ignore_ascii_case(&hdr.name))
                    {
                        existing.value = hdr.value;
                    } else {
                        req_headers.push(hdr);
                    }
                }
                if let Some(new_body) = body {
                    req_body = new_body;
                }
            }
        }
    }

    let upstream_req = build_upstream_request(
        &method,
        version,
        &scheme,
        &host,
        port,
        &path,
        query.as_deref(),
        &req_headers,
        &req_body,
    )?;

    let started = Instant::now();
    let upstream_res =
        send_upstream_request(&scheme, &host, port, upstream_req, &state.upstream_tls).await?;
    let (res_parts, res_incoming) = upstream_res.into_parts();
    let collected_res = res_incoming
        .collect()
        .await
        .map_err(|e| LooperError::Proxy(format!("failed to read upstream response body: {e}")))?;
    let duration_ms = started.elapsed().as_millis() as u64;

    let status = res_parts.status;
    let mut res_headers = extract_headers(&res_parts.headers);
    let mut res_body = collected_res.to_bytes().to_vec();

    if in_scope && !active_mr_rules.is_empty() {
        apply_header_rules(
            &mut res_headers,
            &active_mr_rules,
            MatchTarget::ResponseHeader,
        );
        apply_body_rules(&mut res_body, &active_mr_rules, MatchTarget::ResponseBody);
    }

    if in_scope {
        let content_type = res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone());

        let exchange = HttpExchange {
            id: 0,
            timestamp_ms: Utc::now().timestamp_millis(),
            scheme,
            host,
            port,
            method: method.to_string(),
            path,
            query,
            http_version: format_http_version(version),
            req_headers,
            req_body,
            status: Some(status.as_u16()),
            res_headers: res_headers.clone(),
            res_body: res_body.clone(),
            duration_ms,
            content_type,
            tags: Vec::new(),
            note: None,
            source: "proxy".to_string(),
        };
        let _ = state.event_tx.send(CapturedEvent::Http(exchange));
    }

    build_client_response(status, &res_headers, res_body)
}

fn resolve_target(
    parts: &http::request::Parts,
    tunnel_target: Option<(&str, String, u16)>,
) -> Result<(String, String, u16, String, Option<String>)> {
    let path = parts.uri.path().to_string();
    let path = if path.is_empty() {
        "/".to_string()
    } else {
        path
    };
    let query = parts.uri.query().map(|q| q.to_string());

    if let Some((scheme, host, port)) = tunnel_target {
        return Ok((scheme.to_string(), host, port, path, query));
    }

    let scheme = parts
        .uri
        .scheme_str()
        .unwrap_or("http")
        .to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };

    if let Some(authority) = parts.uri.authority() {
        let host = authority.host().to_string();
        let port = authority.port_u16().unwrap_or(default_port);
        return Ok((scheme, host, port, path, query));
    }

    if let Some(host_val) = parts.headers.get(http::header::HOST) {
        let host_str = host_val
            .to_str()
            .map_err(|e| LooperError::Proxy(format!("invalid Host header: {e}")))?;
        let parsed = url::Url::parse(&format!("{scheme}://{host_str}/"))
            .map_err(|e| LooperError::Proxy(format!("invalid Host header '{host_str}': {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| LooperError::Proxy("Host header missing host".into()))?
            .to_string();
        let port = parsed.port().unwrap_or(default_port);
        return Ok((scheme, host, port, path, query));
    }

    Err(LooperError::Proxy(
        "request missing target authority and Host header".into(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_upstream_request(
    method: &Method,
    version: Version,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
    query: Option<&str>,
    headers: &[HeaderPair],
    body: &[u8],
) -> Result<Request<Full<Bytes>>> {
    let path_and_query = match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    };
    let uri: Uri = path_and_query
        .parse()
        .map_err(|e| LooperError::Proxy(format!("invalid upstream URI '{path_and_query}': {e}")))?;

    let mut builder = Request::builder().method(method.clone()).uri(uri).version(
        if version == Version::HTTP_10 {
            Version::HTTP_10
        } else {
            Version::HTTP_11
        },
    );

    let mut has_host = false;
    for h in headers {
        if is_hop_by_hop(&h.name)
            || h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if h.name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(name, val);
        }
    }

    if !has_host {
        let default_port = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
        let host_header = if default_port {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        builder = builder.header(http::header::HOST, host_header);
    }

    if !body.is_empty() {
        builder = builder.header(http::header::CONTENT_LENGTH, body.len().to_string());
    }

    builder
        .body(Full::new(Bytes::copy_from_slice(body)))
        .map_err(|e| LooperError::Proxy(format!("failed to build upstream request: {e}")))
}

async fn send_upstream_request(
    scheme: &str,
    host: &str,
    port: u16,
    req: Request<Full<Bytes>>,
    tls_config: &Arc<rustls::ClientConfig>,
) -> Result<Response<Incoming>> {
    let connect_host = strip_brackets(host);
    let tcp = TcpStream::connect((connect_host, port))
        .await
        .map_err(|e| {
            LooperError::Proxy(format!("upstream connect to {host}:{port} failed: {e}"))
        })?;

    if scheme == "https" {
        let server_name = ServerName::try_from(connect_host.to_string())
            .map_err(|e| LooperError::Proxy(format!("invalid TLS server name '{host}': {e}")))?;
        let connector = TlsConnector::from(Arc::clone(tls_config));
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| LooperError::Proxy(format!("upstream TLS handshake failed: {e}")))?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| LooperError::Proxy(format!("upstream HTTP/1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!(error = %e, "upstream HTTPS connection closed");
            }
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| LooperError::Proxy(format!("upstream HTTPS request failed: {e}")))
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| LooperError::Proxy(format!("upstream HTTP/1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                debug!(error = %e, "upstream HTTP connection closed");
            }
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| LooperError::Proxy(format!("upstream HTTP request failed: {e}")))
    }
}

fn build_client_response(
    status: StatusCode,
    headers: &[HeaderPair],
    body: Vec<u8>,
) -> Result<Response<Full<Bytes>>> {
    let mut builder = Response::builder().status(status);
    for h in headers {
        if is_hop_by_hop(&h.name)
            || h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder = builder.header(http::header::CONTENT_LENGTH, body.len().to_string());
    builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| LooperError::Proxy(format!("failed to build client response: {e}")))
}

fn extract_headers(headers: &http::HeaderMap) -> Vec<HeaderPair> {
    headers
        .iter()
        .map(|(name, value)| {
            HeaderPair::new(
                name.as_str(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn is_hop_by_hop(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
}

fn format_http_version(v: Version) -> String {
    match v {
        Version::HTTP_09 => "HTTP/0.9".into(),
        Version::HTTP_10 => "HTTP/1.0".into(),
        Version::HTTP_11 => "HTTP/1.1".into(),
        Version::HTTP_2 => "HTTP/2".into(),
        Version::HTTP_3 => "HTTP/3".into(),
        _ => "HTTP/1.1".into(),
    }
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn error_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from(msg.to_string()))))
}

fn build_upstream_tls_config(accept_invalid: bool) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if accept_invalid {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| LooperError::Proxy(format!("rustls client protocol versions error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| LooperError::Proxy(format!("rustls client protocol versions error: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct NoCertVerification;

impl ServerCertVerifier for NoCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
