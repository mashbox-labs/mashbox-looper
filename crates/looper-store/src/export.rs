use base64::Engine;
use chrono::{DateTime, Utc};
use looper_core::HttpExchange;
use std::fmt::Write as _;

const MAX_MARKDOWN_BODY_BYTES: usize = 4096;

/// Export an HTTP exchange as a clean, copy-pasteable `curl` command with
/// POSIX single-quote escaping.
///
/// Skips `Host`, `Content-Length`, and `Proxy-Connection` headers (curl
/// computes them from the URL and payload). Uses `--data-raw` for UTF-8 bodies
/// and `--data-binary $'...'` for non-UTF-8 binary bodies.
pub fn export_curl(ex: &HttpExchange) -> String {
    let mut parts = Vec::new();
    let method = if ex.method.is_empty() {
        "GET"
    } else {
        ex.method.as_str()
    };
    parts.push(format!("curl -X {method}"));

    let mut cookie_parts: Vec<&str> = Vec::new();
    for h in &ex.req_headers {
        if h.name.eq_ignore_ascii_case("host")
            || h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        if h.name.eq_ignore_ascii_case("cookie") {
            let trimmed = h.value.trim();
            if !trimmed.is_empty() {
                cookie_parts.push(trimmed);
            }
            continue;
        }
        let header_line = format!("{}: {}", h.name, h.value);
        parts.push(format!("-H {}", posix_single_quote(&header_line)));
    }
    if !cookie_parts.is_empty() {
        let joined = cookie_parts.join("; ");
        parts.push(format!("-b {}", posix_single_quote(&joined)));
    }

    if !ex.req_body.is_empty() {
        match std::str::from_utf8(&ex.req_body) {
            Ok(utf8) => {
                parts.push(format!("--data-raw {}", posix_single_quote(utf8)));
            }
            Err(_) => {
                parts.push(format!(
                    "--data-binary {}",
                    ansi_c_quote_bytes(&ex.req_body)
                ));
            }
        }
    }

    parts.push(posix_single_quote(&ex.full_url()));
    parts.join(" \\\n  ")
}

/// Export an HTTP exchange as exact raw HTTP/1.1 `(request, response)` strings,
/// ready to paste straight into Burp Repeater or Caido Replay.
pub fn export_raw_http(ex: &HttpExchange) -> (String, String) {
    let (req_bytes, res_bytes) = build_raw_http_bytes(ex);
    (
        String::from_utf8_lossy(&req_bytes).into_owned(),
        String::from_utf8_lossy(&res_bytes).into_owned(),
    )
}

/// Export an HTTP exchange as a concise, triager-friendly Markdown repro block
/// containing metadata, a `curl` command, and raw HTTP request/response blocks
/// (truncating huge bodies cleanly with byte counts).
pub fn export_markdown(ex: &HttpExchange) -> String {
    let mut out = String::new();
    let method = if ex.method.is_empty() {
        "GET"
    } else {
        ex.method.as_str()
    };
    let url = ex.full_url();
    let status_str = ex
        .status
        .map(|s| format!("{s} {}", http_reason_phrase(s)).trim().to_string())
        .unwrap_or_else(|| "N/A".to_string());

    let _ = writeln!(out, "### `{method}` {url}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- **Status:** {status_str}\n- **Duration:** {} ms",
        ex.duration_ms
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "#### cURL");
    let _ = writeln!(out);
    let _ = writeln!(out, "```bash");
    let _ = writeln!(out, "{}", export_curl(ex));
    let _ = writeln!(out, "```");
    let _ = writeln!(out);

    let req_head = build_raw_request_head(ex);
    let req_body_preview = format_markdown_body(&ex.req_body, MAX_MARKDOWN_BODY_BYTES);
    let _ = writeln!(out, "#### Raw Request");
    let _ = writeln!(out);
    let _ = writeln!(out, "```http");
    out.push_str(&req_head);
    out.push_str(&req_body_preview);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    let _ = writeln!(out, "```");

    if ex.status.is_some() || !ex.res_headers.is_empty() || !ex.res_body.is_empty() {
        let res_head = build_raw_response_head(ex);
        let res_body_preview = format_markdown_body(&ex.res_body, MAX_MARKDOWN_BODY_BYTES);
        let _ = writeln!(out);
        let _ = writeln!(out, "#### Raw Response");
        let _ = writeln!(out);
        let _ = writeln!(out, "```http");
        out.push_str(&res_head);
        out.push_str(&res_body_preview);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        let _ = writeln!(out, "```");
    }

    out
}

/// Export a slice of HTTP exchanges as valid Burp Suite XML
/// (`<items burpVersion="2024.1" exportTime="...">`) with base64-encoded
/// `<request base64="true">` and `<response base64="true">` elements.
pub fn export_burp_xml(exchanges: &[HttpExchange]) -> String {
    let export_time = Utc::now().to_rfc3339();
    let mut xml = String::new();
    let _ = writeln!(xml, "<?xml version=\"1.0\"?>");
    let _ = writeln!(
        xml,
        "<items burpVersion=\"2024.1\" exportTime=\"{}\">",
        xml_escape(&export_time)
    );

    for ex in exchanges {
        let (req_bytes, res_bytes) = build_raw_http_bytes(ex);
        let req_b64 = base64::engine::general_purpose::STANDARD.encode(&req_bytes);
        let res_b64 = base64::engine::general_purpose::STANDARD.encode(&res_bytes);

        let time_str = DateTime::from_timestamp_millis(ex.timestamp_ms)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_default();
        let url = ex.full_url();
        let path_with_query = path_and_query(ex);
        let status_str = ex.status.map(|s| s.to_string()).unwrap_or_default();
        let mimetype = ex.content_type.as_deref().unwrap_or("");
        let comment = ex.note.as_deref().unwrap_or("");

        let _ = writeln!(xml, "  <item>");
        let _ = writeln!(xml, "    <time>{}</time>", xml_escape(&time_str));
        let _ = writeln!(xml, "    <url>{}</url>", xml_escape(&url));
        let _ = writeln!(xml, "    <host>{}</host>", xml_escape(&ex.host));
        let _ = writeln!(xml, "    <port>{}</port>", ex.port);
        let _ = writeln!(xml, "    <protocol>{}</protocol>", xml_escape(&ex.scheme));
        let _ = writeln!(xml, "    <method>{}</method>", xml_escape(&ex.method));
        let _ = writeln!(xml, "    <path>{}</path>", xml_escape(&path_with_query));
        let _ = writeln!(xml, "    <status>{}</status>", xml_escape(&status_str));
        let _ = writeln!(
            xml,
            "    <responselength>{}</responselength>",
            res_bytes.len()
        );
        let _ = writeln!(xml, "    <mimetype>{}</mimetype>", xml_escape(mimetype));
        let _ = writeln!(xml, "    <request base64=\"true\">{req_b64}</request>");
        let _ = writeln!(xml, "    <response base64=\"true\">{res_b64}</response>");
        let _ = writeln!(xml, "    <comment>{}</comment>", xml_escape(comment));
        let _ = writeln!(xml, "  </item>");
    }

    let _ = writeln!(xml, "</items>");
    xml
}

fn posix_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn ansi_c_quote_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4 + 3);
    out.push_str("$'");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push('\'');
    out
}

fn path_and_query(ex: &HttpExchange) -> String {
    let path = if ex.path.is_empty() {
        "/"
    } else {
        ex.path.as_str()
    };
    match &ex.query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_string(),
    }
}

fn host_header_value(ex: &HttpExchange) -> String {
    let default_port =
        (ex.scheme == "http" && ex.port == 80) || (ex.scheme == "https" && ex.port == 443);
    if default_port || ex.port == 0 {
        ex.host.clone()
    } else {
        format!("{}:{}", ex.host, ex.port)
    }
}

fn build_raw_request_head(ex: &HttpExchange) -> String {
    let method = if ex.method.is_empty() {
        "GET"
    } else {
        ex.method.as_str()
    };
    let version = if ex.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        ex.http_version.as_str()
    };
    let target = path_and_query(ex);

    let mut head = format!("{method} {target} {version}\r\n");
    let has_host = ex
        .req_headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("host"));
    if !has_host && !ex.host.is_empty() {
        let _ = write!(head, "Host: {}\r\n", host_header_value(ex));
    }
    for h in &ex.req_headers {
        let _ = write!(head, "{}: {}\r\n", h.name, h.value);
    }
    head.push_str("\r\n");
    head
}

fn build_raw_response_head(ex: &HttpExchange) -> String {
    let version = if ex.http_version.is_empty() {
        "HTTP/1.1"
    } else {
        ex.http_version.as_str()
    };
    let status = ex.status.unwrap_or(200);
    let reason = http_reason_phrase(status);
    let mut head = if reason.is_empty() {
        format!("{version} {status}\r\n")
    } else {
        format!("{version} {status} {reason}\r\n")
    };
    for h in &ex.res_headers {
        let _ = write!(head, "{}: {}\r\n", h.name, h.value);
    }
    head.push_str("\r\n");
    head
}

fn build_raw_http_bytes(ex: &HttpExchange) -> (Vec<u8>, Vec<u8>) {
    let req_head = build_raw_request_head(ex);
    let mut req = Vec::with_capacity(req_head.len() + ex.req_body.len());
    req.extend_from_slice(req_head.as_bytes());
    req.extend_from_slice(&ex.req_body);

    let res = if ex.status.is_none() && ex.res_headers.is_empty() && ex.res_body.is_empty() {
        Vec::new()
    } else {
        let res_head = build_raw_response_head(ex);
        let mut buf = Vec::with_capacity(res_head.len() + ex.res_body.len());
        buf.extend_from_slice(res_head.as_bytes());
        buf.extend_from_slice(&ex.res_body);
        buf
    };

    (req, res)
}

fn format_markdown_body(body: &[u8], max_bytes: usize) -> String {
    if body.is_empty() {
        return String::new();
    }
    if body.len() <= max_bytes {
        return String::from_utf8_lossy(body).into_owned();
    }
    let slice = &body[..max_bytes];
    let preview = String::from_utf8_lossy(slice);
    format!("{preview}\n... [truncated, {} bytes total]", body.len())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LooperStore;
    use looper_core::{HeaderPair, HistoryFilter};

    fn sample_exchange() -> HttpExchange {
        HttpExchange {
            id: 42,
            timestamp_ms: 1_715_000_000_000,
            scheme: "https".to_string(),
            host: "api.example.com".to_string(),
            port: 443,
            method: "POST".to_string(),
            path: "/v1/orders".to_string(),
            query: Some("dry_run=true&tag=o'reilly".to_string()),
            http_version: "HTTP/1.1".to_string(),
            req_headers: vec![
                HeaderPair::new("Host", "api.example.com"),
                HeaderPair::new("Content-Length", "27"),
                HeaderPair::new("Content-Type", "application/json"),
                HeaderPair::new("X-Note", "it's a test"),
            ],
            req_body: br#"{"item":"o'brien","qty":1}"#.to_vec(),
            status: Some(201),
            res_headers: vec![
                HeaderPair::new("Content-Type", "application/json"),
                HeaderPair::new("X-Request-Id", "req-123"),
            ],
            res_body: br#"{"id":99,"ok":true}"#.to_vec(),
            duration_ms: 84,
            content_type: Some("application/json".to_string()),
            tags: vec!["auth".to_string()],
            note: Some("check <idor> & auth".to_string()),
            source: "proxy".to_string(),
        }
    }

    #[test]
    fn test_export_curl_utf8_and_escaping() {
        let mut ex = sample_exchange();
        ex.req_headers
            .push(HeaderPair::new("Proxy-Connection", "keep-alive"));
        let cmd = export_curl(&ex);

        assert!(cmd.starts_with("curl -X POST"));
        assert!(!cmd.contains("Host:"));
        assert!(!cmd.contains("Content-Length:"));
        assert!(!cmd.contains("Proxy-Connection:"));
        assert!(cmd.contains("-H 'Content-Type: application/json'"));
        assert!(cmd.contains("-H 'X-Note: it'\\''s a test'"));
        assert!(cmd.contains("--data-raw '{\"item\":\"o'\\''brien\",\"qty\":1}'"));
        assert!(cmd.contains("'https://api.example.com/v1/orders?dry_run=true&tag=o'\\''reilly'"));
    }

    #[test]
    fn test_export_curl_binary_body() {
        let mut ex = sample_exchange();
        ex.req_body = vec![0x00, 0xff, b'A', b'\'', b'\n'];
        let cmd = export_curl(&ex);

        assert!(cmd.contains("--data-binary $'\\x00\\xffA\\'\\n'"));
        assert!(!cmd.contains("--data-raw"));
    }

    #[test]
    fn test_export_raw_http() {
        let ex = sample_exchange();
        let (req, res) = export_raw_http(&ex);

        assert!(req.starts_with("POST /v1/orders?dry_run=true&tag=o'reilly HTTP/1.1\r\n"));
        assert!(req.contains("Host: api.example.com\r\n"));
        assert!(req.contains("Content-Type: application/json\r\n"));
        assert!(req.ends_with("\r\n\r\n{\"item\":\"o'brien\",\"qty\":1}"));

        assert!(res.starts_with("HTTP/1.1 201 Created\r\n"));
        assert!(res.contains("X-Request-Id: req-123\r\n"));
        assert!(res.ends_with("\r\n\r\n{\"id\":99,\"ok\":true}"));
    }

    #[test]
    fn test_export_markdown_and_truncation() {
        let mut ex = sample_exchange();
        ex.res_body = vec![b'x'; MAX_MARKDOWN_BODY_BYTES + 250];
        let md = export_markdown(&ex);

        assert!(
            md.contains("### `POST` https://api.example.com/v1/orders?dry_run=true&tag=o'reilly")
        );
        assert!(md.contains("- **Status:** 201 Created"));
        assert!(md.contains("- **Duration:** 84 ms"));
        assert!(md.contains("```bash\ncurl -X POST"));
        assert!(md.contains("```http\nPOST /v1/orders"));
        assert!(md.contains("```http\nHTTP/1.1 201 Created"));
        assert!(md.contains(&format!(
            "... [truncated, {} bytes total]",
            MAX_MARKDOWN_BODY_BYTES + 250
        )));
    }

    #[test]
    fn test_export_burp_xml_roundtrip() {
        let ex1 = sample_exchange();
        let mut ex2 = sample_exchange();
        ex2.scheme = "http".to_string();
        ex2.host = "internal.local".to_string();
        ex2.port = 8080;
        ex2.method = "GET".to_string();
        ex2.path = "/health".to_string();
        ex2.query = None;
        ex2.req_headers = vec![HeaderPair::new("Accept", "*/*")];
        ex2.req_body = Vec::new();
        ex2.status = Some(200);
        ex2.res_headers = vec![HeaderPair::new("Content-Type", "text/plain")];
        ex2.res_body = b"ok".to_vec();
        ex2.content_type = Some("text/plain".to_string());
        ex2.note = None;

        let xml = export_burp_xml(&[ex1.clone(), ex2.clone()]);
        assert!(xml.contains("<items burpVersion=\"2024.1\" exportTime=\""));
        assert!(xml.contains("<request base64=\"true\">"));
        assert!(xml.contains("<response base64=\"true\">"));
        assert!(xml.contains("<comment>check &lt;idor&gt; &amp; auth</comment>"));

        let store = LooperStore::open_in_memory().expect("open in-memory store");
        let imported = store.import_burp_xml(&xml).expect("import burp xml");
        assert_eq!(imported, 2);

        let rows = store
            .query_history(&HistoryFilter::default())
            .expect("query history");
        assert_eq!(rows.len(), 2);

        let loaded1 = store
            .get_exchange(rows[0].id)
            .expect("get ex1")
            .expect("ex1 exists");
        assert_eq!(loaded1.scheme, ex1.scheme);
        assert_eq!(loaded1.host, ex1.host);
        assert_eq!(loaded1.port, ex1.port);
        assert_eq!(loaded1.method, ex1.method);
        assert_eq!(loaded1.path, ex1.path);
        assert_eq!(loaded1.query, ex1.query);
        assert_eq!(loaded1.status, ex1.status);
        assert_eq!(loaded1.req_body, ex1.req_body);
        assert_eq!(loaded1.res_body, ex1.res_body);
        assert_eq!(loaded1.timestamp_ms, ex1.timestamp_ms);
        assert_eq!(loaded1.note, ex1.note);

        let loaded2 = store
            .get_exchange(rows[1].id)
            .expect("get ex2")
            .expect("ex2 exists");
        assert_eq!(loaded2.scheme, "http");
        assert_eq!(loaded2.host, "internal.local");
        assert_eq!(loaded2.port, 8080);
        assert_eq!(loaded2.method, "GET");
        assert_eq!(loaded2.path, "/health");
        assert_eq!(loaded2.query, None);
        assert_eq!(loaded2.status, Some(200));
        assert_eq!(loaded2.res_body, b"ok");
    }
}
