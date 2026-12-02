use bytes::Bytes;
use chrono::Utc;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use looper_core::{HeaderPair, HttpExchange, LooperError, Result, SessionProfile};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Optional overrides applied to a structured `HttpExchange` before replay.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplayOverrides {
    pub method: Option<String>,
    pub path: Option<String>,
    pub query: Option<Option<String>>,
    pub set_headers: BTreeMap<String, String>,
    pub remove_headers: Vec<String>,
    pub body: Option<Vec<u8>>,
}

/// A replay request: either a structured `HttpExchange` with optional overrides,
/// or an exact raw HTTP/1.1 wire byte buffer.
#[derive(Debug, Clone)]
pub enum ReplayRequest {
    Structured {
        exchange: Box<HttpExchange>,
        overrides: ReplayOverrides,
    },
    RawHttp1 {
        host: String,
        port: u16,
        use_tls: bool,
        raw_bytes: Vec<u8>,
    },
}

impl ReplayRequest {
    pub fn from_exchange(exchange: HttpExchange) -> Self {
        Self::Structured {
            exchange: Box::new(exchange),
            overrides: ReplayOverrides::default(),
        }
    }

    pub fn from_exchange_with_overrides(
        exchange: HttpExchange,
        overrides: ReplayOverrides,
    ) -> Self {
        Self::Structured {
            exchange: Box::new(exchange),
            overrides,
        }
    }

    pub fn raw_http1(
        host: impl Into<String>,
        port: u16,
        use_tls: bool,
        raw_bytes: impl Into<Vec<u8>>,
    ) -> Self {
        Self::RawHttp1 {
            host: host.into(),
            port,
            use_tls,
            raw_bytes: raw_bytes.into(),
        }
    }
}

/// Applies a `SessionProfile` to an `HttpExchange`, returning a cloned exchange
/// with `remove_headers` stripped (case-insensitive) and `set_headers` set/replaced.
pub fn apply_session_profile(exchange: &HttpExchange, profile: &SessionProfile) -> HttpExchange {
    let mut out = exchange.clone();

    if !profile.remove_headers.is_empty() {
        out.req_headers.retain(|h| {
            !profile
                .remove_headers
                .iter()
                .any(|rem| h.name.eq_ignore_ascii_case(rem))
        });
    }

    for (name, value) in &profile.set_headers {
        out.req_headers
            .retain(|h| !h.name.eq_ignore_ascii_case(name));
        out.req_headers.push(HeaderPair::new(name, value));
    }

    out
}

/// Applies `ReplayOverrides` to an `HttpExchange`, returning the modified exchange.
pub fn apply_overrides(exchange: &HttpExchange, overrides: &ReplayOverrides) -> HttpExchange {
    let mut out = exchange.clone();

    if let Some(method) = &overrides.method {
        out.method = method.clone();
    }
    if let Some(path) = &overrides.path {
        out.path = path.clone();
    }
    if let Some(query) = &overrides.query {
        out.query = query.clone();
    }
    if !overrides.remove_headers.is_empty() {
        out.req_headers.retain(|h| {
            !overrides
                .remove_headers
                .iter()
                .any(|rem| h.name.eq_ignore_ascii_case(rem))
        });
    }
    for (name, value) in &overrides.set_headers {
        out.req_headers
            .retain(|h| !h.name.eq_ignore_ascii_case(name));
        out.req_headers.push(HeaderPair::new(name, value));
    }
    if let Some(body) = &overrides.body {
        out.req_body = body.clone();
    }

    out
}

/// Client for replaying structured HTTP exchanges or exact raw HTTP/1.1 wire bytes.
#[derive(Debug, Clone)]
pub struct ReplayClient {
    pub accept_invalid_certs: bool,
    pub timeout: Duration,
}

impl Default for ReplayClient {
    fn default() -> Self {
        Self {
            accept_invalid_certs: false,
            timeout: Duration::from_secs(30),
        }
    }
}

impl ReplayClient {
    pub fn new(accept_invalid_certs: bool) -> Self {
        Self {
            accept_invalid_certs,
            timeout: Duration::from_secs(30),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Replays a `ReplayRequest` (either structured or raw HTTP/1.1).
    pub async fn execute(&self, request: &ReplayRequest) -> Result<HttpExchange> {
        match request {
            ReplayRequest::Structured {
                exchange,
                overrides,
            } => {
                let effective = apply_overrides(exchange, overrides);
                self.replay_exchange(&effective).await
            }
            ReplayRequest::RawHttp1 {
                host,
                port,
                use_tls,
                raw_bytes,
            } => self.send_raw_http1(host, *port, *use_tls, raw_bytes).await,
        }
    }

    /// Replays a structured `HttpExchange` via `hyper` HTTP/1.1 over TCP or `tokio-rustls`.
    pub async fn replay_exchange(&self, exchange: &HttpExchange) -> Result<HttpExchange> {
        let use_tls = exchange.scheme.eq_ignore_ascii_case("https");
        let host = exchange.host.clone();
        let port = exchange.port;

        let uri_str = match &exchange.query {
            Some(q) if !q.is_empty() => format!("{}?{}", exchange.path, q),
            _ => exchange.path.clone(),
        };
        let uri: Uri = uri_str
            .parse()
            .map_err(|e| LooperError::Replay(format!("invalid URI '{uri_str}': {e}")))?;
        let method: Method = exchange.method.parse().map_err(|e| {
            LooperError::Replay(format!("invalid method '{}': {e}", exchange.method))
        })?;

        let mut req_builder = Request::builder().method(method).uri(uri);

        let mut has_host = false;
        let mut has_content_length = false;
        for h in &exchange.req_headers {
            if h.name.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            if h.name.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
                continue;
            }
            let name = HeaderName::from_bytes(h.name.as_bytes()).map_err(|e| {
                LooperError::Replay(format!("invalid header name '{}': {e}", h.name))
            })?;
            let val = HeaderValue::from_str(&h.value).map_err(|e| {
                LooperError::Replay(format!("invalid header value for '{}': {e}", h.name))
            })?;
            req_builder = req_builder.header(name, val);
        }

        if !has_host {
            let default_port = (!use_tls && port == 80) || (use_tls && port == 443);
            let host_val = if default_port {
                host.clone()
            } else {
                format!("{host}:{port}")
            };
            req_builder = req_builder.header(http::header::HOST, host_val);
        }

        if has_content_length || !exchange.req_body.is_empty() {
            req_builder = req_builder.header(
                http::header::CONTENT_LENGTH,
                exchange.req_body.len().to_string(),
            );
        }

        let body = Full::new(Bytes::from(exchange.req_body.clone()));
        let req = req_builder
            .body(body)
            .map_err(|e| LooperError::Replay(format!("failed to build request: {e}")))?;

        let started = Instant::now();
        let timestamp_ms = Utc::now().timestamp_millis();

        let (status, res_headers, res_body) = tokio::time::timeout(self.timeout, async {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| LooperError::Replay(format!("connect {host}:{port} failed: {e}")))?;

            if use_tls {
                let connector = self.tls_connector()?;
                let server_name = ServerName::try_from(host.clone()).map_err(|e| {
                    LooperError::Replay(format!("invalid TLS server name '{host}': {e}"))
                })?;
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| LooperError::Replay(format!("TLS handshake failed: {e}")))?;
                send_hyper_http1(tls_stream, req).await
            } else {
                send_hyper_http1(tcp, req).await
            }
        })
        .await
        .map_err(|_| LooperError::Replay(format!("replay timed out after {:?}", self.timeout)))??;

        let duration_ms = started.elapsed().as_millis() as u64;
        let content_type = res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone());

        Ok(HttpExchange {
            id: 0,
            timestamp_ms,
            scheme: exchange.scheme.clone(),
            host,
            port,
            method: exchange.method.clone(),
            path: exchange.path.clone(),
            query: exchange.query.clone(),
            http_version: "HTTP/1.1".to_string(),
            req_headers: exchange.req_headers.clone(),
            req_body: exchange.req_body.clone(),
            status: Some(status),
            res_headers,
            res_body,
            duration_ms,
            content_type,
            tags: exchange.tags.clone(),
            note: exchange.note.clone(),
            source: "replay".to_string(),
        })
    }

    /// Sends an exact raw HTTP/1.1 wire byte buffer over raw TCP or `tokio-rustls`
    /// without modifying header casing, header order, or wire formatting.
    pub async fn send_raw_http1(
        &self,
        host: &str,
        port: u16,
        use_tls: bool,
        raw_bytes: &[u8],
    ) -> Result<HttpExchange> {
        let started = Instant::now();
        let timestamp_ms = Utc::now().timestamp_millis();

        let (status, res_headers, res_body) = tokio::time::timeout(self.timeout, async {
            let tcp = TcpStream::connect((host, port))
                .await
                .map_err(|e| LooperError::Replay(format!("connect {host}:{port} failed: {e}")))?;

            if use_tls {
                let connector = self.tls_connector()?;
                let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
                    LooperError::Replay(format!("invalid TLS server name '{host}': {e}"))
                })?;
                let mut tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| LooperError::Replay(format!("TLS handshake failed: {e}")))?;
                exchange_raw_http1_over_stream(&mut tls_stream, raw_bytes).await
            } else {
                let mut tcp = tcp;
                exchange_raw_http1_over_stream(&mut tcp, raw_bytes).await
            }
        })
        .await
        .map_err(|_| {
            LooperError::Replay(format!("raw replay timed out after {:?}", self.timeout))
        })??;

        let duration_ms = started.elapsed().as_millis() as u64;
        let parsed_req = parse_raw_request_metadata(raw_bytes);
        let content_type = res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone());

        Ok(HttpExchange {
            id: 0,
            timestamp_ms,
            scheme: if use_tls { "https" } else { "http" }.to_string(),
            host: host.to_string(),
            port,
            method: parsed_req.method,
            path: parsed_req.path,
            query: parsed_req.query,
            http_version: parsed_req.http_version,
            req_headers: parsed_req.headers,
            req_body: parsed_req.body,
            status: Some(status),
            res_headers,
            res_body,
            duration_ms,
            content_type,
            tags: Vec::new(),
            note: None,
            source: "replay".to_string(),
        })
    }

    fn tls_connector(&self) -> Result<TlsConnector> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| LooperError::Replay(format!("TLS config error: {e}")))?;

        let config = if self.accept_invalid_certs {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
                .with_no_client_auth()
        } else {
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        Ok(TlsConnector::from(Arc::new(config)))
    }
}

async fn send_hyper_http1<S>(
    stream: S,
    req: Request<Full<Bytes>>,
) -> Result<(u16, Vec<HeaderPair>, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| LooperError::Replay(format!("HTTP/1.1 handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let res = sender
        .send_request(req)
        .await
        .map_err(|e| LooperError::Replay(format!("HTTP request failed: {e}")))?;

    let status = res.status().as_u16();
    let res_headers = res
        .headers()
        .iter()
        .map(|(k, v)| HeaderPair::new(k.as_str(), v.to_str().unwrap_or_default()))
        .collect::<Vec<_>>();

    let collected = res
        .into_body()
        .collect()
        .await
        .map_err(|e| LooperError::Replay(format!("failed to read response body: {e}")))?;
    let res_body = collected.to_bytes().to_vec();

    Ok((status, res_headers, res_body))
}

async fn exchange_raw_http1_over_stream<S>(
    stream: &mut S,
    raw_bytes: &[u8],
) -> Result<(u16, Vec<HeaderPair>, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(raw_bytes)
        .await
        .map_err(|e| LooperError::Replay(format!("failed to write raw request: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| LooperError::Replay(format!("failed to flush raw request: {e}")))?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await.map_err(|e| {
            LooperError::Replay(format!("failed reading raw response headers: {e}"))
        })?;
        if n == 0 {
            return Err(LooperError::Replay(
                "connection closed before HTTP response headers completed".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end - 4];
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");

    let status_line = lines
        .next()
        .ok_or_else(|| LooperError::Replay("empty HTTP response status line".to_string()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| LooperError::Replay(format!("invalid HTTP status line: '{status_line}'")))?;

    let mut res_headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name_trimmed = name.trim();
            let val_trimmed = value.trim();
            if name_trimmed.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val_trimmed.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if name_trimmed.eq_ignore_ascii_case("transfer-encoding")
                && val_trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            res_headers.push(HeaderPair::new(name_trimmed, val_trimmed));
        }
    }

    let mut body_buf = buf[header_end..].to_vec();

    let res_body =
        if status == 204 || status == 304 || (100..200).contains(&status) {
            Vec::new()
        } else if let Some(expected) = content_length {
            while body_buf.len() < expected {
                let n = stream.read(&mut chunk).await.map_err(|e| {
                    LooperError::Replay(format!("failed reading response body: {e}"))
                })?;
                if n == 0 {
                    break;
                }
                body_buf.extend_from_slice(&chunk[..n]);
            }
            body_buf.truncate(expected);
            body_buf
        } else if is_chunked {
            loop {
                if let Some(decoded) = try_decode_chunked(&body_buf)? {
                    break decoded;
                }
                let n = stream.read(&mut chunk).await.map_err(|e| {
                    LooperError::Replay(format!("failed reading chunked body: {e}"))
                })?;
                if n == 0 {
                    return Err(LooperError::Replay(
                        "connection closed before chunked body completed".to_string(),
                    ));
                }
                body_buf.extend_from_slice(&chunk[..n]);
            }
        } else {
            loop {
                let n = stream.read(&mut chunk).await.map_err(|e| {
                    LooperError::Replay(format!("failed reading response body: {e}"))
                })?;
                if n == 0 {
                    break;
                }
                body_buf.extend_from_slice(&chunk[..n]);
            }
            body_buf
        };

    Ok((status, res_headers, res_body))
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn try_decode_chunked(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0;

    loop {
        let Some(crlf) = find_subsequence(&data[pos..], b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&data[pos..pos + crlf])
            .map_err(|e| LooperError::Replay(format!("invalid chunk size line: {e}")))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|e| LooperError::Replay(format!("invalid chunk size '{size_hex}': {e}")))?;
        pos += crlf + 2;

        if size == 0 {
            if data.len() < pos + 2 {
                return Ok(None);
            }
            return Ok(Some(out));
        }

        if data.len() < pos + size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

struct ParsedRawRequest {
    method: String,
    path: String,
    query: Option<String>,
    http_version: String,
    headers: Vec<HeaderPair>,
    body: Vec<u8>,
}

fn parse_raw_request_metadata(raw_bytes: &[u8]) -> ParsedRawRequest {
    let (head_bytes, body) = match find_subsequence(raw_bytes, b"\r\n\r\n") {
        Some(idx) => (&raw_bytes[..idx], raw_bytes[idx + 4..].to_vec()),
        None => (raw_bytes, Vec::new()),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/");
    let http_version = parts.next().unwrap_or("HTTP/1.1").to_string();

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };

    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push(HeaderPair::new(name.trim(), value.trim()));
        }
    }

    ParsedRawRequest {
        method,
        path,
        query,
        http_version,
        headers,
        body,
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}
