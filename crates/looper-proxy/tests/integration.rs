#![forbid(unsafe_code)]

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use looper_core::{HeaderPair, MatchReplaceRule, MatchTarget, ScopeRule, WsDirection};
use looper_proxy::{
    BreakpointRule, CapturedEvent, CertificateAuthority, InterceptDecision, ProxyConfig,
    ProxyServer,
};
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message as WsFrame;

async fn start_echo_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let custom_hdr = req
                        .headers()
                        .get("x-test-in")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let body_str = String::from_utf8_lossy(&body);
                    let resp_body = format!("http:{path}|hdr:{custom_hdr}|body:{body_str}");
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/plain")
                            .header("x-server-tag", "origin-val")
                            .body(Full::new(Bytes::from(resp_body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    addr
}

async fn start_echo_https_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Generate a self-signed server cert for 127.0.0.1
    let upstream_ca = CertificateAuthority::generate_in_memory().unwrap();
    let server_cfg = upstream_ca.server_config_for_host("127.0.0.1").unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let body_str = String::from_utf8_lossy(&body);
                    let resp_body = format!("https:{path}|body:{body_str}");
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::CREATED)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(resp_body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls_stream), svc)
                    .await;
            });
        }
    });

    addr
}

fn client_tls_trusting_ca(ca: &CertificateAuthority) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_cert_der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[test]
fn ca_load_or_generate_and_leaf_cache() {
    let dir = std::env::temp_dir().join(format!(
        "looper-proxy-ca-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let ca1 = CertificateAuthority::load_or_generate(&dir).unwrap();
    assert!(ca1.ca_cert_pem().contains("BEGIN CERTIFICATE"));
    assert_eq!(ca1.ca_cert_path(), Some(dir.join("ca.crt").as_path()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("ca.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Reload from disk and verify PEM matches
    let ca2 = CertificateAuthority::load_or_generate(&dir).unwrap();
    assert_eq!(ca1.ca_cert_pem(), ca2.ca_cert_pem());

    // Leaf certs for both DNS and IP
    let cfg_dns = ca2.server_config_for_host("api.example.com").unwrap();
    let cfg_dns_cached = ca2.server_config_for_host("API.EXAMPLE.COM").unwrap();
    assert!(Arc::ptr_eq(&cfg_dns, &cfg_dns_cached));

    let _cfg_ip = ca2.server_config_for_host("127.0.0.1").unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_proxy_capture_rewrite_and_scope() {
    let upstream_addr = start_echo_http_server().await;
    let ca = Arc::new(CertificateAuthority::generate_in_memory().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();

    let scope_rules = Arc::new(RwLock::new(vec![
        ScopeRule {
            include: true,
            host_pattern: "127.0.0.1".into(),
            path_prefix: Some("/api".into()),
        },
        ScopeRule {
            include: false,
            host_pattern: "127.0.0.1".into(),
            path_prefix: Some("/api/skip".into()),
        },
    ]));

    let mr_rules = Arc::new(RwLock::new(vec![
        MatchReplaceRule {
            name: "rewrite-req-hdr".into(),
            enabled: true,
            target: MatchTarget::RequestHeader,
            pattern: r"(?i)^x-test-in:\s*before$".into(),
            replacement: "x-test-in: after".into(),
        },
        MatchReplaceRule {
            name: "rewrite-req-body".into(),
            enabled: true,
            target: MatchTarget::RequestBody,
            pattern: "secret".into(),
            replacement: "redacted".into(),
        },
        MatchReplaceRule {
            name: "rewrite-res-hdr".into(),
            enabled: true,
            target: MatchTarget::ResponseHeader,
            pattern: r"(?i)^x-server-tag:\s*origin-val$".into(),
            replacement: "x-server-tag: proxied-val".into(),
        },
        MatchReplaceRule {
            name: "rewrite-res-body".into(),
            enabled: true,
            target: MatchTarget::ResponseBody,
            pattern: "redacted".into(),
            replacement: "rewritten".into(),
        },
    ]));

    let proxy = ProxyServer::new(
        ProxyConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            accept_invalid_upstream_certs: false,
        },
        ca,
        tx,
        scope_rules,
        mr_rules,
    );
    let handle = proxy.start().await.unwrap();
    let proxy_addr = handle.addr();

    // 1. In-scope request -> rewritten & captured
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{upstream_addr}/api/v1/items?foo=bar"))
        .header("host", upstream_addr.to_string())
        .header("x-test-in", "before")
        .body(Full::new(Bytes::from("hello secret")))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-server-tag")
            .unwrap()
            .to_str()
            .unwrap(),
        "proxied-val"
    );
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8_lossy(&resp_bytes),
        "http:/api/v1/items|hdr:after|body:hello rewritten"
    );

    let event = rx.recv().await.unwrap();
    let CapturedEvent::Http(ex) = event else {
        panic!("expected CapturedEvent::Http");
    };
    assert_eq!(ex.scheme, "http");
    assert_eq!(ex.host, "127.0.0.1");
    assert_eq!(ex.port, upstream_addr.port());
    assert_eq!(ex.method, "POST");
    assert_eq!(ex.path, "/api/v1/items");
    assert_eq!(ex.query.as_deref(), Some("foo=bar"));
    assert_eq!(ex.status, Some(200));
    assert_eq!(ex.source, "proxy");
    assert_eq!(ex.content_type.as_deref(), Some("text/plain"));
    assert_eq!(
        String::from_utf8_lossy(&ex.res_body),
        "http:/api/v1/items|hdr:after|body:hello rewritten"
    );

    // 2. Out-of-scope request -> forwarded untouched, NOT captured
    let stream2 = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(stream2))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn2.await;
    });

    let req2 = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{upstream_addr}/api/skip/me"))
        .header("host", upstream_addr.to_string())
        .header("x-test-in", "before")
        .body(Full::new(Bytes::from("hello secret")))
        .unwrap();

    let resp2 = sender2.send_request(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let resp2_bytes = resp2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8_lossy(&resp2_bytes),
        "http:/api/skip/me|hdr:before|body:hello secret"
    );
    assert!(
        rx.try_recv().is_err(),
        "out-of-scope request should not be captured"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn https_connect_mitm_capture() {
    let upstream_addr = start_echo_https_server().await;
    let ca = Arc::new(CertificateAuthority::generate_in_memory().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();

    let proxy = ProxyServer::new(
        ProxyConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            accept_invalid_upstream_certs: true,
        },
        Arc::clone(&ca),
        tx,
        Arc::new(RwLock::new(Vec::new())),
        Arc::new(RwLock::new(Vec::new())),
    );
    let handle = proxy.start().await.unwrap();
    let proxy_addr = handle.addr();

    // Connect to proxy and issue HTTP CONNECT
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!("CONNECT {upstream_addr} HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n");
    tcp.write_all(connect_req.as_bytes()).await.unwrap();

    let mut buf = [0u8; 256];
    let n = tcp.read(&mut buf).await.unwrap();
    let connect_resp = String::from_utf8_lossy(&buf[..n]);
    assert!(
        connect_resp.starts_with("HTTP/1.1 200"),
        "unexpected CONNECT response: {connect_resp}"
    );

    // Upgrade tunnel to TLS trusting ONLY our Proxy CA
    let tls_cfg = client_tls_trusting_ca(&ca);
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let tls_stream = connector.connect(server_name, tcp).await.unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("/secure/ping")
        .header("host", upstream_addr.to_string())
        .body(Full::new(Bytes::from("tls-payload")))
        .unwrap();

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8_lossy(&body),
        "https:/secure/ping|body:tls-payload"
    );

    let event = rx.recv().await.unwrap();
    let CapturedEvent::Http(ex) = event else {
        panic!("expected CapturedEvent::Http");
    };
    assert_eq!(ex.scheme, "https");
    assert_eq!(ex.host, "127.0.0.1");
    assert_eq!(ex.port, upstream_addr.port());
    assert_eq!(ex.path, "/secure/ping");
    assert_eq!(ex.status, Some(201));
    assert_eq!(ex.source, "proxy");
    assert_eq!(ex.content_type.as_deref(), Some("application/json"));
    assert_eq!(
        String::from_utf8_lossy(&ex.res_body),
        "https:/secure/ping|body:tls-payload"
    );

    handle.shutdown().await;
}

#[test]
fn ca_spki_sha256_b64_and_h2_alpn() {
    let dir = std::env::temp_dir().join(format!(
        "looper-proxy-spki-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let ca1 = CertificateAuthority::load_or_generate(&dir).unwrap();
    let spki1 = ca1.ca_spki_sha256_b64().unwrap();
    assert_eq!(spki1.len(), 44, "standard base64 SHA-256 must be 44 chars");
    assert!(spki1.ends_with('='));

    let ca2 = CertificateAuthority::load_or_generate(&dir).unwrap();
    let spki2 = ca2.ca_spki_sha256_b64().unwrap();
    assert_eq!(spki1, spki2, "SPKI hash must be stable across CA reloads");

    let cfg = ca2.server_config_for_host("example.com").unwrap();
    assert_eq!(
        cfg.alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        "leaf ServerConfig must advertise h2 and http/1.1 ALPN"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

async fn start_echo_ws_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        WsFrame::Text(t) => {
                            let _ = ws.send(WsFrame::Text(format!("echo:{t}"))).await;
                        }
                        WsFrame::Binary(b) => {
                            let mut out = b"bin:".to_vec();
                            out.extend_from_slice(&b);
                            let _ = ws.send(WsFrame::Binary(out)).await;
                        }
                        WsFrame::Close(c) => {
                            let _ = ws.send(WsFrame::Close(c)).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    addr
}

#[tokio::test]
async fn live_websocket_proxy_and_capture() {
    let ws_upstream_addr = start_echo_ws_server().await;
    let ca = Arc::new(CertificateAuthority::generate_in_memory().unwrap());
    let (tx, mut rx) = mpsc::unbounded_channel();

    let proxy = ProxyServer::new(
        ProxyConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            accept_invalid_upstream_certs: false,
        },
        ca,
        tx,
        Arc::new(RwLock::new(Vec::new())),
        Arc::new(RwLock::new(Vec::new())),
    );
    let handle = proxy.start().await.unwrap();
    let proxy_addr = handle.addr();

    // Connect TCP to proxy and perform WebSocket handshake targeting upstream via Host header
    let tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let ws_req = Request::builder()
        .uri(format!("ws://{ws_upstream_addr}/ws/chat"))
        .header("host", ws_upstream_addr.to_string())
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .unwrap();

    let (mut client_ws, resp) = tokio_tungstenite::client_async(ws_req, tcp).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    client_ws
        .send(WsFrame::Text("hello-ws".into()))
        .await
        .unwrap();
    let reply1 = client_ws.next().await.unwrap().unwrap();
    assert_eq!(reply1, WsFrame::Text("echo:hello-ws".into()));

    client_ws
        .send(WsFrame::Binary(vec![1, 2, 3]))
        .await
        .unwrap();
    let reply2 = client_ws.next().await.unwrap().unwrap();
    assert_eq!(reply2, WsFrame::Binary(b"bin:\x01\x02\x03".to_vec()));

    let _ = client_ws.close(None).await;

    // Collect captured events and verify WS frames in both directions
    let mut ws_events = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            Ok(Some(CapturedEvent::Ws(m))) => {
                ws_events.push(m);
                if ws_events.len() >= 4 {
                    break;
                }
            }
            Ok(Some(CapturedEvent::Http(_))) => {}
            _ => break,
        }
    }

    assert!(
        ws_events.iter().any(|m| {
            m.direction == WsDirection::ClientToServer
                && m.opcode == "text"
                && m.payload == b"hello-ws"
        }),
        "expected ClientToServer text WS event, got: {ws_events:?}"
    );
    assert!(
        ws_events.iter().any(|m| {
            m.direction == WsDirection::ServerToClient
                && m.opcode == "text"
                && m.payload == b"echo:hello-ws"
        }),
        "expected ServerToClient text WS event, got: {ws_events:?}"
    );
    assert!(
        ws_events.iter().any(|m| {
            m.direction == WsDirection::ClientToServer
                && m.opcode == "binary"
                && m.payload == vec![1, 2, 3]
        }),
        "expected ClientToServer binary WS event, got: {ws_events:?}"
    );
    assert!(
        ws_events.iter().any(|m| {
            m.direction == WsDirection::ServerToClient
                && m.opcode == "binary"
                && m.payload == b"bin:\x01\x02\x03"
        }),
        "expected ServerToClient binary WS event, got: {ws_events:?}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn conditional_breakpoint_pause_modify_and_forward() {
    let upstream_addr = start_echo_http_server().await;
    let ca = Arc::new(CertificateAuthority::generate_in_memory().unwrap());
    let (tx, _rx) = mpsc::unbounded_channel();

    let proxy = ProxyServer::new(
        ProxyConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            accept_invalid_upstream_certs: false,
        },
        ca,
        tx,
        Arc::new(RwLock::new(Vec::new())),
        Arc::new(RwLock::new(Vec::new())),
    );
    let handle = proxy.start().await.unwrap();
    let proxy_addr = handle.addr();

    // Install a conditional breakpoint matching POST /api/mutate on 127.0.0.1
    handle.breakpoints.write().unwrap().push(BreakpointRule {
        name: "pause-mutate".into(),
        enabled: true,
        host_pattern: "127.0.0.1".into(),
        path_prefix: Some("/api/mutate".into()),
        method: Some("POST".into()),
    });

    // Send matching request in background task
    let req_task = tokio::spawn(async move {
        let stream = TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{upstream_addr}/api/mutate/item"))
            .header("host", upstream_addr.to_string())
            .header("x-test-in", "original")
            .body(Full::new(Bytes::from("orig-body")))
            .unwrap();

        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    });

    // Wait for request to appear in pending list
    let pending_id = {
        let mut found = None;
        for _ in 0..50 {
            let list = handle.list_pending();
            if let Some(item) = list.first() {
                assert_eq!(item.rule_name, "pause-mutate");
                assert_eq!(item.method, "POST");
                assert_eq!(item.path, "/api/mutate/item");
                assert_eq!(item.req_body, b"orig-body");
                found = Some(item.id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        found.expect("request did not pause at breakpoint")
    };

    // Modify header + body and forward
    let resolved = handle.resolve_pending(
        pending_id,
        InterceptDecision::Modify {
            set_headers: vec![HeaderPair::new("x-test-in", "modified-hdr")],
            body: Some(b"modified-body".to_vec()),
        },
    );
    assert!(resolved);
    assert!(handle.list_pending().is_empty());

    let (status, resp_body) = req_task.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        resp_body,
        "http:/api/mutate/item|hdr:modified-hdr|body:modified-body"
    );

    handle.shutdown().await;
}
