#![forbid(unsafe_code)]

pub mod auth_matrix;
pub mod chain;
pub mod client;
pub mod diff;
pub mod repro;
pub mod session;

pub use auth_matrix::{
    run_auth_matrix, AuthAnomaly, AuthMatrixEntry, AuthMatrixReport, AuthMatrixRunner,
    DEFAULT_ANOMALY_SIMILARITY_THRESHOLD,
};
pub use chain::{extract_token, run_token_chain, TokenChainRule, TokenExtractor};
pub use client::{
    apply_overrides, apply_session_profile, encode_form_urlencoded, encode_multipart_form,
    gzip_bytes, MultipartPart, ReplayClient, ReplayOverrides, ReplayRequest,
};
pub use diff::{
    diff_exchanges, BodyDiff, ExchangeDiff, HeaderChange, HeaderDiff, JsonChange, JsonDiff,
    SemanticDiff, TextDiff, TextDiffLine, DEFAULT_MAX_TEXT_DIFF_LINES,
};
pub use repro::{
    run_repro_suite, ReproAssertion, ReproAssertionFailure, ReproCase, ReproCaseResult, ReproSuite,
    ReproSuiteReport,
};
pub use session::{
    apply_set_cookies_to_headers, apply_set_cookies_to_map, apply_set_cookies_to_profile,
    apply_set_cookies_to_profile_with_origin, cookie_matches_host, cookie_matches_path,
    extract_auth_profile_from_exchange, extract_set_cookies, format_cookie_header,
    import_profile_payload, inspect_profile_session, parse_cookie_header, parse_set_cookie,
    ParsedSetCookie, SessionUpdate,
};

#[cfg(test)]
mod tests {
    use super::*;
    use looper_core::{HeaderPair, HttpExchange, SessionProfile, Severity};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_exchange(
        port: u16,
        path: &str,
        req_headers: Vec<HeaderPair>,
        body: &[u8],
    ) -> HttpExchange {
        HttpExchange {
            id: 1,
            timestamp_ms: 1_700_000_000_000,
            scheme: "http".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            method: "GET".to_string(),
            path: path.to_string(),
            query: None,
            http_version: "HTTP/1.1".to_string(),
            req_headers,
            req_body: Vec::new(),
            status: Some(200),
            res_headers: vec![HeaderPair::new("content-type", "application/json")],
            res_body: body.to_vec(),
            duration_ms: 10,
            content_type: Some("application/json".to_string()),
            tags: Vec::new(),
            note: None,
            source: "proxy".to_string(),
        }
    }

    #[test]
    fn apply_session_profile_strips_and_sets_case_insensitively() {
        let ex = sample_exchange(
            8080,
            "/api/profile",
            vec![
                HeaderPair::new("Authorization", "Bearer admin-token"),
                HeaderPair::new("Cookie", "sid=admin"),
                HeaderPair::new("X-Trace", "123"),
            ],
            b"{}",
        );

        let mut set_headers = BTreeMap::new();
        set_headers.insert("Authorization".to_string(), "Bearer user-token".to_string());
        set_headers.insert("X-Role".to_string(), "user".to_string());

        let profile = SessionProfile {
            name: "user".to_string(),
            description: None,
            set_headers,
            remove_headers: vec!["cookie".to_string()],
            cookies: Vec::new(),
        };

        let out = apply_session_profile(&ex, &profile);
        assert_eq!(out.req_header("cookie"), None);
        assert_eq!(out.req_header("authorization"), Some("Bearer user-token"));
        assert_eq!(out.req_header("x-role"), Some("user"));
        assert_eq!(out.req_header("x-trace"), Some("123"));
    }

    #[test]
    fn json_structural_diff_detects_dot_paths_and_array_indices() {
        let base = sample_exchange(
            80,
            "/api/user",
            vec![],
            br#"{"user":{"id":1,"role":"admin","email":"a@b.com"},"items":[{"id":10},{"id":20}]}"#,
        );
        let mut cand = base.clone();
        cand.res_body = br#"{"user":{"id":1,"role":"viewer","extra":true},"items":[{"id":99},{"id":20},{"id":30}]}"#.to_vec();
        cand.res_headers.push(HeaderPair::new("X-Cache", "MISS"));

        let diff = diff_exchanges(&base, &cand);
        assert!(!diff.status_changed);
        assert_eq!(diff.headers.added.len(), 1);
        assert_eq!(diff.headers.added[0].name, "X-Cache");

        match &diff.body {
            BodyDiff::Json(j) => {
                assert!(j.added.contains(&"user.extra".to_string()));
                assert!(j.added.contains(&"items[2]".to_string()));
                assert!(j.removed.contains(&"user.email".to_string()));
                assert!(j
                    .changed
                    .iter()
                    .any(|c| c.path == "user.role" && c.before == "admin" && c.after == "viewer"));
                assert!(j
                    .changed
                    .iter()
                    .any(|c| c.path == "items[0].id" && c.before == 10 && c.after == 99));
            }
            _ => panic!("expected Json body diff"),
        }
        assert!(diff.similarity > 0.0 && diff.similarity < 1.0);
    }

    #[test]
    fn text_diff_computes_counts_and_similarity() {
        let base = sample_exchange(80, "/robots.txt", vec![], b"line1\nline2\nline3\n");
        let mut cand = base.clone();
        cand.res_body = b"line1\nchanged2\nline3\nline4\n".to_vec();

        let diff = diff_exchanges(&base, &cand);
        match &diff.body {
            BodyDiff::Text(t) => {
                assert_eq!(t.added_lines, 2);
                assert_eq!(t.removed_lines, 1);
                assert_eq!(t.changed_lines.len(), 2);
                assert_eq!(t.changed_lines[0].line_number, 2);
                assert_eq!(t.changed_lines[1].line_number, 4);
            }
            _ => panic!("expected Text body diff"),
        }
        assert!(diff.similarity > 0.4 && diff.similarity < 0.9);
    }

    #[tokio::test]
    async fn raw_http1_replay_preserves_exact_header_casing_and_order() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured_clone = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            captured_clone.lock().unwrap().extend_from_slice(&buf[..n]);
            let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            sock.write_all(resp).await.unwrap();
        });

        let raw_req = format!(
            "GET /raw-check HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Weird-CaSe: Alpha\r\nZ-Order-Second: Beta\r\nA-Order-Third: Gamma\r\nConnection: close\r\n\r\n",
            addr.port()
        );

        let client = ReplayClient::default();
        let res = client
            .send_raw_http1("127.0.0.1", addr.port(), false, raw_req.as_bytes())
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(res.source, "replay");
        assert_eq!(res.status, Some(200));
        assert_eq!(res.res_body, b"ok");
        assert_eq!(captured.lock().unwrap().as_slice(), raw_req.as_bytes());
    }

    #[tokio::test]
    async fn structured_replay_and_auth_matrix_detect_broken_access_control() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Tiny loopback HTTP/1.1 server with two endpoints:
        // - /api/admin/strict: requires Authorization: Bearer admin (403 otherwise)
        // - /api/admin/broken: forgets auth check and leaks admin JSON to everyone
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let is_admin = req_str
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("authorization: bearer admin"));

                    let (status_line, body) = match path {
                        "/api/admin/strict" => {
                            if is_admin {
                                (
                                    "HTTP/1.1 200 OK",
                                    r#"{"secret":"top-secret","role":"admin"}"#,
                                )
                            } else {
                                ("HTTP/1.1 403 Forbidden", r#"{"error":"forbidden"}"#)
                            }
                        }
                        "/api/admin/broken" => {
                            ("HTTP/1.1 200 OK", r#"{"secret":"leaked","role":"admin"}"#)
                        }
                        _ => ("HTTP/1.1 404 Not Found", r#"{"error":"not found"}"#),
                    };

                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = ReplayClient::default();

        // 1. Structured replay with overrides
        let base_strict = sample_exchange(
            addr.port(),
            "/api/admin/strict",
            vec![HeaderPair::new("Authorization", "Bearer admin")],
            br#"{"secret":"top-secret","role":"admin"}"#,
        );
        let replayed = client
            .execute(&ReplayRequest::from_exchange(base_strict.clone()))
            .await
            .unwrap();
        assert_eq!(replayed.source, "replay");
        assert_eq!(replayed.status, Some(200));
        assert_eq!(
            replayed.res_body,
            br#"{"secret":"top-secret","role":"admin"}"#
        );

        // 2. Auth matrix against strict endpoint -> no anomalies
        let profiles = vec![
            SessionProfile {
                name: "unauthenticated".to_string(),
                description: Some("Strips auth".to_string()),
                set_headers: BTreeMap::new(),
                remove_headers: vec!["Authorization".to_string()],
                cookies: Vec::new(),
            },
            SessionProfile {
                name: "low-priv-user".to_string(),
                description: None,
                set_headers: BTreeMap::from([(
                    "Authorization".to_string(),
                    "Bearer user".to_string(),
                )]),
                remove_headers: Vec::new(),
                cookies: Vec::new(),
            },
        ];

        let strict_report = run_auth_matrix(&client, &base_strict, &profiles)
            .await
            .unwrap();
        assert_eq!(strict_report.entries.len(), 2);
        assert!(strict_report.anomalies.is_empty());

        // 3. Auth matrix against broken endpoint -> flags both profiles (unauth as High)
        let base_broken = sample_exchange(
            addr.port(),
            "/api/admin/broken",
            vec![HeaderPair::new("Authorization", "Bearer admin")],
            br#"{"secret":"leaked","role":"admin"}"#,
        );
        let broken_report = run_auth_matrix(&client, &base_broken, &profiles)
            .await
            .unwrap();
        assert_eq!(broken_report.anomalies.len(), 2);
        assert_eq!(broken_report.anomalies[0].profile_name, "unauthenticated");
        assert_eq!(broken_report.anomalies[0].severity, Severity::High);
        assert_eq!(broken_report.anomalies[1].profile_name, "low-priv-user");
        assert_eq!(broken_report.anomalies[1].severity, Severity::Medium);

        server.abort();
    }

    #[tokio::test]
    async fn token_chain_refreshes_bearer_token_and_calls_protected_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let has_fresh_token = req_str
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("authorization: bearer fresh-jwt-999"));

                    let resp = match path {
                        "/auth/refresh" => {
                            let body = r#"{"data":{"auth":{"token":"fresh-jwt-999"}}}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-CSRF-Token: csrf-abc-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        "/auth/regex" => {
                            let body = "<html><input name=\"token\" value=\"re-tok-777\"/></html>";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        "/api/me" => {
                            if has_fresh_token {
                                let body = r#"{"user":"alice","authenticated":true}"#;
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            } else {
                                let body = r#"{"error":"unauthorized"}"#;
                                format!(
                                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            }
                        }
                        _ => {
                            let body = r#"{"error":"not found"}"#;
                            format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = ReplayClient::default();

        // 1. JsonPath extractor: /auth/refresh -> auto-inject Bearer token -> /api/me
        let mut refresh_ex = sample_exchange(addr.port(), "/auth/refresh", vec![], b"");
        refresh_ex.method = "POST".to_string();

        let rule = TokenChainRule {
            name: "jwt-refresh".to_string(),
            refresh_exchange: refresh_ex.clone(),
            extractor: TokenExtractor::JsonPath("$.data.auth.token".to_string()),
            target_header: "Authorization".to_string(),
            value_prefix: Some("Bearer ".to_string()),
        };

        let base_profile = SessionProfile {
            name: "alice".to_string(),
            description: None,
            set_headers: BTreeMap::from([(
                "authorization".to_string(),
                "Bearer expired-token".to_string(),
            )]),
            remove_headers: Vec::new(),
            cookies: Vec::new(),
        };

        let (updated_profile, token) = run_token_chain(&client, &rule, &base_profile)
            .await
            .unwrap();
        assert_eq!(token, "fresh-jwt-999");
        assert_eq!(
            updated_profile
                .set_headers
                .get("Authorization")
                .map(String::as_str),
            Some("Bearer fresh-jwt-999")
        );

        let me_req = sample_exchange(addr.port(), "/api/me", vec![], b"");
        let me_with_auth = apply_session_profile(&me_req, &updated_profile);
        let me_res = client.replay_exchange(&me_with_auth).await.unwrap();
        assert_eq!(me_res.status, Some(200));
        assert_eq!(me_res.res_body, br#"{"user":"alice","authenticated":true}"#);

        // 2. Header extractor: X-CSRF-Token
        let csrf_rule = TokenChainRule {
            name: "csrf-refresh".to_string(),
            refresh_exchange: refresh_ex,
            extractor: TokenExtractor::Header("X-CSRF-Token".to_string()),
            target_header: "X-CSRF-Token".to_string(),
            value_prefix: None,
        };
        let (csrf_profile, csrf_tok) = run_token_chain(&client, &csrf_rule, &updated_profile)
            .await
            .unwrap();
        assert_eq!(csrf_tok, "csrf-abc-123");
        assert_eq!(
            csrf_profile
                .set_headers
                .get("X-CSRF-Token")
                .map(String::as_str),
            Some("csrf-abc-123")
        );

        // 3. Regex extractor: first capture group
        let regex_ex = sample_exchange(addr.port(), "/auth/regex", vec![], b"");
        let regex_rule = TokenChainRule {
            name: "html-token".to_string(),
            refresh_exchange: regex_ex,
            extractor: TokenExtractor::Regex(r#"value="([^"]+)""#.to_string()),
            target_header: "X-Form-Token".to_string(),
            value_prefix: None,
        };
        let (regex_profile, regex_tok) = run_token_chain(&client, &regex_rule, &csrf_profile)
            .await
            .unwrap();
        assert_eq!(regex_tok, "re-tok-777");
        assert_eq!(
            regex_profile
                .set_headers
                .get("X-Form-Token")
                .map(String::as_str),
            Some("re-tok-777")
        );

        server.abort();
    }

    #[tokio::test]
    async fn repro_suite_evaluates_passing_and_failing_assertions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let is_admin = req_str
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("authorization: bearer admin"));

                    let (status_line, extra_hdr, body) = match path {
                        "/api/health" => (
                            "HTTP/1.1 200 OK",
                            "X-Service: looper-test",
                            r#"{"status":"ok"}"#,
                        ),
                        "/api/secret" if is_admin => (
                            "HTTP/1.1 200 OK",
                            "X-Service: looper-test",
                            r#"{"secret":"flag{ok}"}"#,
                        ),
                        "/api/secret" => (
                            "HTTP/1.1 403 Forbidden",
                            "X-Service: looper-test",
                            r#"{"error":"denied"}"#,
                        ),
                        _ => (
                            "HTTP/1.1 404 Not Found",
                            "X-Service: looper-test",
                            r#"{"error":"missing"}"#,
                        ),
                    };

                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\n{extra_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = ReplayClient::default();

        let suite = ReproSuite {
            name: "access-control-regression".to_string(),
            cases: vec![
                ReproCase {
                    name: "health-check-passes".to_string(),
                    request: sample_exchange(addr.port(), "/api/health", vec![], b""),
                    profile: None,
                    assertions: vec![
                        ReproAssertion::StatusEquals(200),
                        ReproAssertion::StatusNotEquals(500),
                        ReproAssertion::BodyContains("\"status\":\"ok\"".to_string()),
                        ReproAssertion::BodyNotContains("error".to_string()),
                        ReproAssertion::HeaderContains {
                            name: "X-Service".to_string(),
                            value: "looper-test".to_string(),
                        },
                        ReproAssertion::MaxDurationMs(5_000),
                    ],
                },
                ReproCase {
                    name: "secret-denied-without-admin".to_string(),
                    request: sample_exchange(
                        addr.port(),
                        "/api/secret",
                        vec![HeaderPair::new("Authorization", "Bearer admin")],
                        b"",
                    ),
                    profile: Some(SessionProfile {
                        name: "anon".to_string(),
                        description: None,
                        set_headers: BTreeMap::new(),
                        remove_headers: vec!["Authorization".to_string()],
                        cookies: Vec::new(),
                    }),
                    assertions: vec![
                        ReproAssertion::StatusEquals(403),
                        ReproAssertion::BodyNotContains("flag{".to_string()),
                    ],
                },
                ReproCase {
                    name: "intentional-failure-case".to_string(),
                    request: sample_exchange(addr.port(), "/api/health", vec![], b""),
                    profile: None,
                    assertions: vec![
                        ReproAssertion::StatusEquals(403),
                        ReproAssertion::BodyContains("nonexistent".to_string()),
                        ReproAssertion::HeaderContains {
                            name: "X-Missing".to_string(),
                            value: "nope".to_string(),
                        },
                    ],
                },
            ],
        };

        let report = run_repro_suite(&client, &suite).await;
        assert_eq!(report.suite_name, "access-control-regression");
        assert_eq!(report.results.len(), 3);
        assert_eq!(report.passed, 2);
        assert_eq!(report.failed, 1);
        assert!(!report.all_passed);
        assert!(report.results[0].passed);
        assert!(report.results[1].passed);
        assert!(!report.results[2].passed);
        assert_eq!(report.results[2].failures.len(), 3);

        // Passing-only suite reports all_passed = true
        let passing_suite = ReproSuite {
            name: "passing-only".to_string(),
            cases: vec![suite.cases[0].clone()],
        };
        let passing_report = run_repro_suite(&client, &passing_suite).await;
        assert_eq!(passing_report.passed, 1);
        assert_eq!(passing_report.failed, 0);
        assert!(passing_report.all_passed);

        server.abort();
    }
}
