#![forbid(unsafe_code)]

pub mod decode;
pub mod passive;
pub mod provenance;
pub mod sitemap;
pub mod tree;

pub use decode::{
    decode_jwt, decompress_body, find_jwts_in_exchange, parse_graphql_request, parse_sse_events,
    DecodedJwt, GraphQlCall, GraphQlOpType, SseEvent,
};
pub use passive::analyze_exchange;
pub use provenance::{trace_provenance, ProvenanceHit, ProvenanceReport};
pub use sitemap::{
    build_sitemap, extract_js_endpoints, infer_openapi, normalize_path, EndpointEntry, Sitemap,
};
pub use tree::{
    canonicalize_path_with_params, ApiEndpointNode, FrontierCandidate, LiveApiTree, ObservedParam,
    RankedTarget, TreeBranch, TreeSnapshot, TreeStats,
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use looper_core::{HeaderPair, HttpExchange, Severity};
    use serde_json::json;
    use std::io::Write;

    fn sample_exchange(id: i64, method: &str, path: &str) -> HttpExchange {
        HttpExchange {
            id,
            timestamp_ms: 1_700_000_000_000,
            scheme: "https".into(),
            host: "api.example.com".into(),
            port: 443,
            method: method.into(),
            path: path.into(),
            query: None,
            http_version: "HTTP/1.1".into(),
            req_headers: Vec::new(),
            req_body: Vec::new(),
            status: Some(200),
            res_headers: Vec::new(),
            res_body: Vec::new(),
            duration_ms: 12,
            content_type: Some("application/json".into()),
            tags: Vec::new(),
            note: None,
            source: "proxy".into(),
        }
    }

    fn make_jwt(header: serde_json::Value, payload: serde_json::Value, sig: &str) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        format!("{h}.{p}.{sig}")
    }

    #[test]
    fn decompress_gzip_deflate_brotli_and_fallback() {
        let original = b"hello mashbox-looper compression test payload 1234567890";

        // gzip
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(original).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(decompress_body(&gz_bytes, Some("gzip")), original);

        // deflate (zlib)
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(original).unwrap();
        let zl_bytes = zl.finish().unwrap();
        assert_eq!(decompress_body(&zl_bytes, Some("deflate")), original);

        // brotli
        let mut br_bytes = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 22);
            writer.write_all(original).unwrap();
        }
        assert_eq!(decompress_body(&br_bytes, Some("br")), original);

        // fallback on corrupted bytes
        let garbage = b"not valid compressed data";
        assert_eq!(decompress_body(garbage, Some("gzip")), garbage);
        assert_eq!(decompress_body(garbage, Some("br")), garbage);
        assert_eq!(decompress_body(garbage, None), garbage);
    }

    #[test]
    fn jwt_decode_and_find_in_exchange() {
        let tok1 = make_jwt(
            json!({"alg": "HS256", "typ": "JWT"}),
            json!({"iss": "auth.example.com", "sub": "user-42", "exp": 1900000000}),
            "sig123",
        );
        let decoded = decode_jwt(&format!("Bearer {tok1}")).expect("should decode");
        assert_eq!(decoded.alg.as_deref(), Some("HS256"));
        assert_eq!(decoded.iss.as_deref(), Some("auth.example.com"));
        assert_eq!(decoded.sub.as_deref(), Some("user-42"));
        assert_eq!(decoded.exp, Some(1900000000));
        assert_eq!(decoded.signature_b64, "sig123");

        let tok2 = make_jwt(json!({"alg": "none"}), json!({"sub": "anon"}), "");

        let mut ex = sample_exchange(1, "POST", "/v1/login");
        ex.req_headers
            .push(HeaderPair::new("Authorization", format!("Bearer {tok1}")));
        ex.res_body = serde_json::to_vec(&json!({ "refresh_token": tok2 })).unwrap();

        let found = find_jwts_in_exchange(&ex);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].sub.as_deref(), Some("user-42"));
        assert_eq!(found[0].source.as_deref(), Some("req.header.authorization"));
        assert_eq!(found[1].alg.as_deref(), Some("none"));

        // Regression test (#17): exact payload preservation ("O9", base64url '-'/'_', '=' and '%3D' padding, URL paths)
        let hdr_padded = base64::engine::general_purpose::URL_SAFE
            .encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let pay_padded = base64::engine::general_purpose::URL_SAFE
            .encode(br#"{"code":"O9","flag":"aO9b","other":"abO9","exp":2000000000}"#);
        let tok_padded = format!("{hdr_padded}.{pay_padded}.sig_1-2==");
        let d_pad = decode_jwt(&tok_padded).expect("padded jwt should decode");
        assert_eq!(d_pad.payload["code"], "O9");
        assert_eq!(d_pad.payload["flag"], "aO9b");
        assert_eq!(d_pad.payload["other"], "abO9");

        // URL-encoded %3D padding and path prefix must not corrupt header
        let hdr_pct = hdr_padded.replace('=', "%3D");
        let pay_pct = pay_padded.replace('=', "%3d");
        let d_pct = decode_jwt(&format!("{hdr_pct}.{pay_pct}.sig")).expect("pct-padded jwt");
        assert_eq!(d_pct.payload["code"], "O9");

        let mut ex_url = sample_exchange(2, "GET", &format!("/v1/verify/{tok_padded}"));
        ex_url.res_body = format!(r#"{{"url":"https://api.example.com/tok/{tok_padded}"}}"#).into_bytes();
        let found_url = find_jwts_in_exchange(&ex_url);
        assert_eq!(found_url.len(), 1);
        assert_eq!(found_url[0].payload["code"], "O9");
        assert_eq!(found[1].source.as_deref(), Some("res.body"));
    }

    #[test]
    fn graphql_parsing_post_and_get() {
        let mut ex = sample_exchange(2, "POST", "/graphql");
        ex.req_headers
            .push(HeaderPair::new("Content-Type", "application/json"));
        ex.req_body = serde_json::to_vec(&json!({
            "operationName": "CreateItem",
            "query": "mutation CreateItem($name: String!) { createItem(name: $name) { id } }",
            "variables": { "name": "widget" }
        }))
        .unwrap();

        let call = parse_graphql_request(&ex).expect("should parse graphql POST");
        assert_eq!(call.operation_name.as_deref(), Some("CreateItem"));
        assert_eq!(call.operation_type, GraphQlOpType::Mutation);
        assert_eq!(call.variables, Some(json!({ "name": "widget" })));

        let mut get_ex = sample_exchange(3, "GET", "/graphql");
        get_ex.query = Some("query=%7B%20viewer%20%7B%20id%20%7D%20%7D".into());
        let get_call = parse_graphql_request(&get_ex).expect("should parse graphql GET");
        assert_eq!(get_call.operation_type, GraphQlOpType::Query);
        assert_eq!(get_call.query, "{ viewer { id } }");
    }

    #[test]
    fn passive_analyzer_detects_findings() {
        let none_jwt = make_jwt(json!({"alg": "none"}), json!({"sub": "alice"}), "");
        let mut ex = sample_exchange(10, "GET", "/dashboard");
        ex.content_type = Some("text/html; charset=utf-8".into());
        ex.status = Some(500);
        ex.req_headers.push(HeaderPair::new(
            "Authorization",
            format!("Bearer {none_jwt}"),
        ));
        ex.res_headers
            .push(HeaderPair::new("Access-Control-Allow-Origin", "*"));
        ex.res_headers
            .push(HeaderPair::new("Access-Control-Allow-Credentials", "true"));
        ex.res_headers
            .push(HeaderPair::new("Set-Cookie", "session=abc123; Path=/"));
        ex.res_headers
            .push(HeaderPair::new("Server", "nginx/1.24.0"));
        ex.res_body = b"Traceback (most recent call last):\n  File \"app.py\", line 42".to_vec();

        let findings = analyze_exchange(&ex);
        assert!(findings
            .iter()
            .any(|f| f.category == "cors" && f.severity == Severity::High));
        assert!(findings.iter().any(|f| f.category == "security_headers"));
        assert!(findings
            .iter()
            .any(|f| f.category == "cookie_flags" && f.detail.contains("HttpOnly")));
        assert!(findings
            .iter()
            .any(|f| f.category == "info_disclosure" && f.title.contains("Server")));
        assert!(findings
            .iter()
            .any(|f| f.category == "info_disclosure" && f.severity == Severity::Medium));
        assert!(findings
            .iter()
            .any(|f| f.category == "jwt" && f.severity == Severity::High));
        assert!(findings
            .iter()
            .any(|f| f.category == "jwt" && f.title.contains("exp")));
    }

    #[test]
    fn js_endpoint_extraction_works() {
        let js = r#"
            const a = "/api/v1/users";
            fetch('/graphql', { method: 'POST' });
            const url = `https://cdn.example.com/v2/assets`;
            const other = "/v2/orders/{id}";
        "#;
        let eps = extract_js_endpoints(js);
        assert!(eps.contains(&"/api/v1/users".to_string()));
        assert!(eps.contains(&"/graphql".to_string()));
        assert!(eps.contains(&"https://cdn.example.com/v2/assets".to_string()));
        assert!(eps.contains(&"/v2/orders/{id}".to_string()));
    }

    #[test]
    fn sitemap_and_openapi_inference() {
        let mut ex1 = sample_exchange(100, "GET", "/api/v1/users/12345");
        ex1.query = Some("include=roles&limit=10".into());
        ex1.res_body =
            serde_json::to_vec(&json!({ "id": 12345, "name": "Alice", "active": true })).unwrap();

        let mut ex2 = sample_exchange(
            101,
            "POST",
            "/api/v1/users/550e8400-e29b-41d4-a716-446655440000",
        );
        ex2.status = Some(201);
        ex2.req_headers
            .push(HeaderPair::new("Content-Type", "application/json"));
        ex2.req_body = serde_json::to_vec(&json!({ "name": "Bob", "score": 9.5 })).unwrap();
        ex2.res_body = serde_json::to_vec(&json!({ "ok": true })).unwrap();

        let sm = build_sitemap(&[ex1.clone(), ex2.clone()]);
        let host_map = sm.hosts.get("api.example.com").expect("host present");
        let entry = host_map
            .get("/api/v1/users/{id}")
            .expect("normalized path present");
        assert!(entry.methods.contains("GET"));
        assert!(entry.methods.contains("POST"));
        assert!(entry.statuses.contains(&200));
        assert!(entry.statuses.contains(&201));
        assert!(entry.query_params.contains("include"));
        assert!(entry.query_params.contains("limit"));
        assert_eq!(entry.sample_exchange_ids, vec![100, 101]);

        let spec = infer_openapi(&[ex1, ex2], "api.example.com");
        assert_eq!(spec["openapi"], "3.0.3");
        let get_op = &spec["paths"]["/api/v1/users/{id}"]["get"];
        assert_eq!(
            get_op["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["id"]
                ["type"],
            "integer"
        );
        assert_eq!(
            get_op["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
                ["active"]["type"],
            "boolean"
        );
        let post_op = &spec["paths"]["/api/v1/users/{id}"]["post"];
        assert_eq!(
            post_op["requestBody"]["content"]["application/json"]["schema"]["properties"]["score"]
                ["type"],
            "number"
        );
    }

    #[test]
    fn provenance_auto_extracts_jwt_cookie_uuid_and_csrf() {
        let jwt = make_jwt(
            json!({"alg": "HS256", "typ": "JWT"}),
            json!({"sub": "user-99"}),
            "sig_abc123",
        );
        let session_cookie = "sess_9876543210abcdef";
        let csrf_token = "csrf_tok_778899";
        let resource_uuid = "550e8400-e29b-41d4-a716-446655440000";

        // Exchange 1: login mints JWT in nested JSON and session cookie in Set-Cookie
        let mut ex1 = sample_exchange(1, "POST", "/v1/auth/login");
        ex1.timestamp_ms = 1_700_000_001_000;
        ex1.res_headers.push(HeaderPair::new(
            "Set-Cookie",
            format!("sid={session_cookie}; HttpOnly; Secure; Path=/"),
        ));
        ex1.res_body = serde_json::to_vec(&json!({
            "auth": {
                "access_token": jwt,
                "csrf": csrf_token
            }
        }))
        .unwrap();

        // Exchange 2: list items returns UUID in a JSON array
        let mut ex2 = sample_exchange(2, "GET", "/v1/projects");
        ex2.timestamp_ms = 1_700_000_002_000;
        ex2.res_body = serde_json::to_vec(&json!({
            "items": [
                { "id": resource_uuid, "name": "alpha" }
            ]
        }))
        .unwrap();

        // Exchange 3 (target): uses JWT, cookie, CSRF header, and UUID in path
        let mut ex3 = sample_exchange(3, "DELETE", &format!("/v1/projects/{resource_uuid}"));
        ex3.timestamp_ms = 1_700_000_003_000;
        ex3.req_headers
            .push(HeaderPair::new("Authorization", format!("Bearer {jwt}")));
        ex3.req_headers.push(HeaderPair::new(
            "Cookie",
            format!("short=123; sid={session_cookie}"),
        ));
        ex3.req_headers
            .push(HeaderPair::new("X-CSRF-Token", csrf_token));

        let report = trace_provenance(&[ex1, ex2, ex3], 3, None);
        assert_eq!(report.target_exchange_id, 3);
        assert!(report.searched_values.contains(&jwt));
        assert!(report.searched_values.contains(&session_cookie.to_string()));
        assert!(report.searched_values.contains(&csrf_token.to_string()));
        assert!(report.searched_values.contains(&resource_uuid.to_string()));
        // Short cookie (< 8 chars) should not be auto-extracted
        assert!(!report.searched_values.contains(&"123".to_string()));

        // Verify JWT hit with JSON dot-path
        assert!(report.hits.iter().any(|h| {
            h.source_exchange_id == 1
                && h.matched_value == jwt
                && h.location == "res.body.json.auth.access_token"
        }));
        // Verify cookie hit in Set-Cookie header
        assert!(report.hits.iter().any(|h| {
            h.source_exchange_id == 1
                && h.matched_value == session_cookie
                && h.location == "res.header.set-cookie"
        }));
        // Verify CSRF hit in JSON
        assert!(report.hits.iter().any(|h| {
            h.source_exchange_id == 1
                && h.matched_value == csrf_token
                && h.location == "res.body.json.auth.csrf"
        }));
        // Verify UUID hit in JSON array dot-path
        assert!(report.hits.iter().any(|h| {
            h.source_exchange_id == 2
                && h.matched_value == resource_uuid
                && h.location == "res.body.json.items[0].id"
        }));
    }

    #[test]
    fn provenance_explicit_value_supports_gzip_and_headers() {
        let secret = "opaque-nonce-424242";

        let mut ex1 = sample_exchange(10, "GET", "/v1/redirect");
        ex1.timestamp_ms = 1_700_000_010_000;
        ex1.res_headers.push(HeaderPair::new(
            "Location",
            format!("https://api.example.com/callback?nonce={secret}"),
        ));

        let mut ex2 = sample_exchange(11, "GET", "/v1/state");
        ex2.timestamp_ms = 1_700_000_011_000;
        ex2.res_headers
            .push(HeaderPair::new("Content-Encoding", "gzip"));
        let raw_json = serde_json::to_vec(&json!({ "meta": { "nonce": secret } })).unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&raw_json).unwrap();
        ex2.res_body = gz.finish().unwrap();

        let mut ex3 = sample_exchange(12, "POST", "/v1/confirm");
        ex3.timestamp_ms = 1_700_000_012_000;

        let report = trace_provenance(&[ex1, ex2, ex3], 12, Some(secret));
        assert_eq!(report.searched_values, vec![secret.to_string()]);
        assert_eq!(report.hits.len(), 2);
        assert_eq!(report.hits[0].source_exchange_id, 10);
        assert_eq!(report.hits[0].location, "res.header.location");
        assert_eq!(report.hits[1].source_exchange_id, 11);
        assert_eq!(report.hits[1].location, "res.body.json.meta.nonce");
    }

    #[test]
    fn sse_parser_handles_events_multiline_comments_and_crlf() {
        let stream = concat!(
            "\u{feff}",
            ": keep-alive comment\r\n",
            "event: message\r\n",
            "id: 1\r\n",
            "data: hello\r\n",
            "data: world\r\n",
            "\r\n",
            "id: 2\n",
            "data: {\"delta\":\"chunk\"}\n",
            "\n",
            ": another comment\n",
            "\n",
            "event: done\n",
            "data: [DONE]"
        );

        let events = parse_sse_events(stream.as_bytes());
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0],
            SseEvent {
                event: Some("message".into()),
                id: Some("1".into()),
                data: "hello\nworld".into(),
            }
        );
        assert_eq!(
            events[1],
            SseEvent {
                event: None,
                id: Some("2".into()),
                data: "{\"delta\":\"chunk\"}".into(),
            }
        );
        assert_eq!(
            events[2],
            SseEvent {
                event: Some("done".into()),
                id: None,
                data: "[DONE]".into(),
            }
        );

        assert!(parse_sse_events(b"").is_empty());
    }
}
