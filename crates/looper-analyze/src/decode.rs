use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use looper_core::HttpExchange;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::io::Read;
use std::sync::OnceLock;

/// Decompresses an HTTP body according to `Content-Encoding` (`gzip`, `deflate`, `br`).
/// Falls back gracefully to the raw input bytes on unknown encoding or decode error.
pub fn decompress_body(body: &[u8], content_encoding: Option<&str>) -> Vec<u8> {
    if body.is_empty() {
        return Vec::new();
    }
    let Some(enc_header) = content_encoding else {
        return body.to_vec();
    };

    let encodings: Vec<&str> = enc_header
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if encodings.is_empty() {
        return body.to_vec();
    }

    let mut current = body.to_vec();
    // Apply encodings in reverse order per HTTP semantics (last applied is decoded first).
    for enc in encodings.into_iter().rev() {
        let lower = enc.to_ascii_lowercase();
        let next = match lower.as_str() {
            "identity" => Ok(current.clone()),
            "gzip" | "x-gzip" => {
                let mut decoder = GzDecoder::new(current.as_slice());
                let mut out = Vec::new();
                decoder.read_to_end(&mut out).map(|_| out)
            }
            "deflate" => {
                let mut z = ZlibDecoder::new(current.as_slice());
                let mut out = Vec::new();
                match z.read_to_end(&mut out) {
                    Ok(_) => Ok(out),
                    Err(_) => {
                        let mut d = DeflateDecoder::new(current.as_slice());
                        let mut raw_out = Vec::new();
                        d.read_to_end(&mut raw_out).map(|_| raw_out)
                    }
                }
            }
            "br" => {
                let mut decoder = brotli::Decompressor::new(current.as_slice(), 4096);
                let mut out = Vec::new();
                decoder.read_to_end(&mut out).map(|_| out)
            }
            _ => return body.to_vec(),
        };

        match next {
            Ok(decoded) => current = decoded,
            Err(_) => return body.to_vec(),
        }
    }

    current
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecodedJwt {
    pub raw: String,
    pub header: Value,
    pub payload: Value,
    pub signature_b64: String,
    pub alg: Option<String>,
    pub iss: Option<String>,
    pub sub: Option<String>,
    pub exp: Option<i64>,
    pub source: Option<String>,
}

fn decode_b64url_json(segment: &str) -> Option<Value> {
    // Strip standard '=' padding and any URL-encoded '%3D'/'%3d' padding without altering payload bytes.
    let mut trimmed = segment.trim();
    loop {
        if let Some(s) = trimmed.strip_suffix('=') {
            trimmed = s;
        } else if let Some(s) = trimmed.strip_suffix("%3D").or_else(|| trimmed.strip_suffix("%3d")) {
            trimmed = s;
        } else {
            break;
        }
    }
    if trimmed.is_empty() {
        return None;
    }

    static URL_SAFE_FLEX: OnceLock<GeneralPurpose> = OnceLock::new();
    let url_engine = URL_SAFE_FLEX.get_or_init(|| {
        GeneralPurpose::new(
            &alphabet::URL_SAFE,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        )
    });

    static STD_FLEX: OnceLock<GeneralPurpose> = OnceLock::new();
    let std_engine = STD_FLEX.get_or_init(|| {
        GeneralPurpose::new(
            &alphabet::STANDARD,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        )
    });

    let bytes = if trimmed.contains('+') || trimmed.contains('/') {
        std_engine.decode(trimmed).ok()?
    } else {
        url_engine
            .decode(trimmed)
            .or_else(|_| std_engine.decode(trimmed))
            .ok()?
    };

    let val: Value = serde_json::from_slice(&bytes).ok()?;
    if val.is_object() {
        Some(val)
    } else {
        None
    }
}

/// Decodes a JWT string (`header.payload.signature`), tolerating an optional `Bearer ` prefix.
pub fn decode_jwt(token: &str) -> Option<DecodedJwt> {
    let mut cleaned = token.trim();
    if let Some(rest) = cleaned
        .strip_prefix("Bearer ")
        .or_else(|| cleaned.strip_prefix("bearer "))
    {
        cleaned = rest.trim();
    }

    let mut parts = cleaned.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let sig_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let header = decode_b64url_json(h_b64)?;
    let payload = decode_b64url_json(p_b64)?;

    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .map(str::to_string);
    let iss = payload
        .get("iss")
        .and_then(Value::as_str)
        .map(str::to_string);
    let sub = payload
        .get("sub")
        .and_then(Value::as_str)
        .map(str::to_string);
    let exp = payload.get("exp").and_then(Value::as_i64);

    Some(DecodedJwt {
        raw: cleaned.to_string(),
        header,
        payload,
        signature_b64: sig_b64.to_string(),
        alg,
        iss,
        sub,
        exp,
        source: None,
    })
}

fn jwt_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"([A-Za-z0-9_-]{4,}={0,2}\.[A-Za-z0-9_-]{4,}={0,2}\.[A-Za-z0-9_-]*={0,2})")
            .expect("valid jwt regex")
    })
}

fn collect_jwts_from_str(
    input: &str,
    source: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<DecodedJwt>,
) {
    for cap in jwt_regex().captures_iter(input) {
        if let Some(m) = cap.get(1) {
            let candidate = m.as_str();
            if seen.contains(candidate) {
                continue;
            }
            if let Some(mut decoded) = decode_jwt(candidate) {
                decoded.source = Some(source.to_string());
                seen.insert(decoded.raw.clone());
                out.push(decoded);
            }
        }
    }
}

fn collect_jwts_from_json(
    val: &Value,
    source: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<DecodedJwt>,
) {
    match val {
        Value::String(s) => collect_jwts_from_str(s, source, seen, out),
        Value::Array(arr) => {
            for item in arr {
                collect_jwts_from_json(item, source, seen, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_jwts_from_json(v, source, seen, out);
            }
        }
        _ => {}
    }
}

/// Finds and decodes all JWTs in an `HttpExchange` across Authorization headers,
/// cookies (`Cookie`, `Set-Cookie`), and JSON request/response bodies.
pub fn find_jwts_in_exchange(ex: &HttpExchange) -> Vec<DecodedJwt> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for h in &ex.req_headers {
        let lower = h.name.to_ascii_lowercase();
        if lower == "authorization" || lower == "cookie" {
            collect_jwts_from_str(
                &h.value,
                &format!("req.header.{lower}"),
                &mut seen,
                &mut out,
            );
        }
    }

    for h in &ex.res_headers {
        let lower = h.name.to_ascii_lowercase();
        if lower == "authorization" || lower == "set-cookie" {
            collect_jwts_from_str(
                &h.value,
                &format!("res.header.{lower}"),
                &mut seen,
                &mut out,
            );
        }
    }

    if !ex.req_body.is_empty() {
        let req_bytes = decompress_body(&ex.req_body, ex.req_header("content-encoding"));
        if let Ok(val) = serde_json::from_slice::<Value>(&req_bytes) {
            collect_jwts_from_json(&val, "req.body", &mut seen, &mut out);
        }
    }

    if !ex.res_body.is_empty() {
        let res_bytes = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
        if let Ok(val) = serde_json::from_slice::<Value>(&res_bytes) {
            collect_jwts_from_json(&val, "res.body", &mut seen, &mut out);
        }
    }

    out
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GraphQlOpType {
    Query,
    Mutation,
    Subscription,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphQlCall {
    pub operation_name: Option<String>,
    pub operation_type: GraphQlOpType,
    pub query: String,
    pub variables: Option<Value>,
}

fn infer_graphql_op(query: &str) -> (GraphQlOpType, Option<String>) {
    // Skip leading comments and whitespace.
    let mut rest = query;
    loop {
        rest = rest.trim_start();
        if let Some(after_hash) = rest.strip_prefix('#') {
            match after_hash.find('\n') {
                Some(idx) => rest = &after_hash[idx + 1..],
                None => return (GraphQlOpType::Unknown, None),
            }
        } else {
            break;
        }
    }

    if rest.starts_with('{') {
        return (GraphQlOpType::Query, None);
    }

    static OP_RE: OnceLock<Regex> = OnceLock::new();
    let re = OP_RE.get_or_init(|| {
        Regex::new(r"^(query|mutation|subscription)\b(?:\s+([A-Za-z_][A-Za-z0-9_]*))?")
            .expect("valid graphql op regex")
    });

    if let Some(caps) = re.captures(rest) {
        let op_type = match caps.get(1).map(|m| m.as_str()) {
            Some("query") => GraphQlOpType::Query,
            Some("mutation") => GraphQlOpType::Mutation,
            Some("subscription") => GraphQlOpType::Subscription,
            _ => GraphQlOpType::Unknown,
        };
        let op_name = caps.get(2).map(|m| m.as_str().to_string());
        (op_type, op_name)
    } else {
        (GraphQlOpType::Unknown, None)
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a GraphQL request from an `HttpExchange` (JSON POST body, `application/graphql` body,
/// or GET query parameters).
pub fn parse_graphql_request(ex: &HttpExchange) -> Option<GraphQlCall> {
    // 1. Try JSON body
    if !ex.req_body.is_empty() {
        let body_bytes = decompress_body(&ex.req_body, ex.req_header("content-encoding"));
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&body_bytes) {
            if let Some(query) = map.get("query").and_then(Value::as_str) {
                let (op_type, inferred_name) = infer_graphql_op(query);
                let operation_name = map
                    .get("operationName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or(inferred_name);
                let variables = map.get("variables").cloned().filter(|v| !v.is_null());
                return Some(GraphQlCall {
                    operation_name,
                    operation_type: op_type,
                    query: query.to_string(),
                    variables,
                });
            }
        }

        // 2. Try raw application/graphql body
        if let Some(ct) = ex.req_header("content-type") {
            if ct.to_ascii_lowercase().contains("application/graphql") {
                if let Ok(query) = std::str::from_utf8(&body_bytes) {
                    let trimmed = query.trim();
                    if !trimmed.is_empty() {
                        let (op_type, inferred_name) = infer_graphql_op(trimmed);
                        return Some(GraphQlCall {
                            operation_name: inferred_name,
                            operation_type: op_type,
                            query: trimmed.to_string(),
                            variables: None,
                        });
                    }
                }
            }
        }
    }

    // 3. Try GET query parameters
    if let Some(qs) = &ex.query {
        let mut query: Option<String> = None;
        let mut op_name: Option<String> = None;
        let mut variables: Option<Value> = None;

        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "query" => query = Some(percent_decode(v)),
                    "operationName" => {
                        let decoded = percent_decode(v);
                        if !decoded.is_empty() {
                            op_name = Some(decoded);
                        }
                    }
                    "variables" => {
                        let decoded = percent_decode(v);
                        if let Ok(val) = serde_json::from_str::<Value>(&decoded) {
                            variables = Some(val);
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(q) = query {
            let (op_type, inferred_name) = infer_graphql_op(&q);
            return Some(GraphQlCall {
                operation_name: op_name.or(inferred_name),
                operation_type: op_type,
                query: q,
                variables,
            });
        }
    }

    None
}

/// A single parsed Server-Sent Event (`text/event-stream`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
}

/// Parses a `text/event-stream` response body into a sequence of [`SseEvent`]s.
///
/// Follows the WHATWG SSE framing rules:
/// - Handles `\r\n`, `\n`, and `\r` line endings and strips an optional leading UTF-8 BOM.
/// - Ignores comment lines starting with `:`.
/// - Joins multiple `data:` lines within an event with `\n`.
/// - Dispatches on blank lines and flushes any trailing non-empty event at EOF.
pub fn parse_sse_events(body: &[u8]) -> Vec<SseEvent> {
    if body.is_empty() {
        return Vec::new();
    }

    let raw = String::from_utf8_lossy(body);
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);

    let mut events = Vec::new();
    let mut current_event: Option<String> = None;
    let mut current_id: Option<String> = None;
    let mut data_lines: Vec<String> = Vec::new();

    let flush = |events: &mut Vec<SseEvent>,
                 current_event: &mut Option<String>,
                 current_id: &mut Option<String>,
                 data_lines: &mut Vec<String>| {
        if !data_lines.is_empty() {
            events.push(SseEvent {
                event: current_event.take(),
                id: current_id.take(),
                data: data_lines.join("\n"),
            });
            data_lines.clear();
        } else {
            *current_event = None;
            *current_id = None;
        }
    };

    // Split on \r\n, \n, or \r without losing empty lines.
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        let is_eol = i == bytes.len() || bytes[i] == b'\n' || bytes[i] == b'\r';
        if is_eol {
            let line = &text[start..i];
            let at_eof = i == bytes.len();

            if i < bytes.len() && bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n'
            {
                i += 2;
            } else {
                i += 1;
            }
            start = i;

            if line.is_empty() {
                if !at_eof {
                    flush(
                        &mut events,
                        &mut current_event,
                        &mut current_id,
                        &mut data_lines,
                    );
                }
                continue;
            }

            // Comment line
            if line.starts_with(':') {
                continue;
            }

            let (field, value) = match line.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (line, ""),
            };

            match field {
                "event" => {
                    current_event = if value.is_empty() {
                        None
                    } else {
                        Some(value.to_string())
                    };
                }
                "data" => {
                    data_lines.push(value.to_string());
                }
                "id" if !value.contains('\0') => {
                    current_id = if value.is_empty() {
                        None
                    } else {
                        Some(value.to_string())
                    };
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }

    // Flush any unterminated trailing event.
    flush(
        &mut events,
        &mut current_event,
        &mut current_id,
        &mut data_lines,
    );

    events
}
