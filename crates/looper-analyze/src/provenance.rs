use crate::decode::decompress_body;
use looper_core::HttpExchange;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::OnceLock;

/// A single provenance match showing where a value used in a target request
/// originated in an earlier HTTP response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceHit {
    pub source_exchange_id: i64,
    pub source_url: String,
    pub location: String,
    pub matched_value: String,
    pub snippet: String,
}

/// Result of tracing data-flow provenance backwards from a target exchange.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceReport {
    pub target_exchange_id: i64,
    pub searched_values: Vec<String>,
    pub hits: Vec<ProvenanceHit>,
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        )
        .expect("valid uuid regex")
    })
}

fn push_unique(vec: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    if !value.is_empty() && seen.insert(value.clone()) {
        vec.push(value);
    }
}

fn extract_uuids_from_str(text: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    for m in uuid_regex().find_iter(text) {
        push_unique(out, seen, m.as_str().to_string());
    }
}

fn extract_uuids_from_json(val: &Value, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    match val {
        Value::String(s) => extract_uuids_from_str(s, out, seen),
        Value::Array(arr) => {
            for item in arr {
                extract_uuids_from_json(item, out, seen);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                extract_uuids_from_json(v, out, seen);
            }
        }
        _ => {}
    }
}

fn extract_candidate_values(target: &HttpExchange) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // 1. Request headers: Authorization (Bearer tokens), Cookie (>= 8 chars),
    //    X-CSRF-Token / X-XSRF-Token / X-API-Key.
    for h in &target.req_headers {
        let lower = h.name.to_ascii_lowercase();
        let val = h.value.trim();
        if val.is_empty() {
            continue;
        }
        match lower.as_str() {
            "authorization" => {
                if let Some(rest) = val
                    .strip_prefix("Bearer ")
                    .or_else(|| val.strip_prefix("bearer "))
                    .or_else(|| val.strip_prefix("Token "))
                    .or_else(|| val.strip_prefix("token "))
                {
                    let tok = rest.trim();
                    if tok.len() >= 8 {
                        push_unique(&mut out, &mut seen, tok.to_string());
                    }
                } else if val.len() >= 8 {
                    push_unique(&mut out, &mut seen, val.to_string());
                }
            }
            "cookie" => {
                for pair in val.split(';') {
                    if let Some((_k, v)) = pair.split_once('=') {
                        let cleaned = v.trim().trim_matches('"');
                        if cleaned.len() >= 8 {
                            push_unique(&mut out, &mut seen, cleaned.to_string());
                        }
                    }
                }
            }
            "x-csrf-token" | "x-xsrf-token" | "x-api-key" | "api-key" => {
                if val.len() >= 4 {
                    push_unique(&mut out, &mut seen, val.to_string());
                }
            }
            _ => {}
        }
    }

    // 2. UUIDs in path and query
    extract_uuids_from_str(&target.path, &mut out, &mut seen);
    if let Some(q) = &target.query {
        extract_uuids_from_str(q, &mut out, &mut seen);
    }

    // 3. UUIDs in decompressed request body (JSON or raw text)
    if !target.req_body.is_empty() {
        let req_bytes = decompress_body(&target.req_body, target.req_header("content-encoding"));
        if let Ok(json_val) = serde_json::from_slice::<Value>(&req_bytes) {
            extract_uuids_from_json(&json_val, &mut out, &mut seen);
        } else {
            let text = String::from_utf8_lossy(&req_bytes);
            extract_uuids_from_str(&text, &mut out, &mut seen);
        }
    }

    out
}

fn format_url(ex: &HttpExchange) -> String {
    let default_port =
        (ex.scheme == "http" && ex.port == 80) || (ex.scheme == "https" && ex.port == 443);
    let authority = if default_port {
        ex.host.clone()
    } else {
        format!("{}:{}", ex.host, ex.port)
    };
    match &ex.query {
        Some(q) if !q.is_empty() => format!("{}://{}{}?{}", ex.scheme, authority, ex.path, q),
        _ => format!("{}://{}{}", ex.scheme, authority, ex.path),
    }
}

fn make_snippet(haystack: &str, needle: &str) -> String {
    let Some(byte_idx) = haystack.find(needle) else {
        return haystack.chars().take(120).collect();
    };

    const CONTEXT: usize = 32;
    let mut start = byte_idx.saturating_sub(CONTEXT);
    while start > 0 && !haystack.is_char_boundary(start) {
        start -= 1;
    }

    let match_end = byte_idx + needle.len();
    let mut end = (match_end + CONTEXT).min(haystack.len());
    while end < haystack.len() && !haystack.is_char_boundary(end) {
        end += 1;
    }

    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    out.push_str(&haystack[start..end]);
    if end < haystack.len() {
        out.push_str("...");
    }
    out
}

fn search_json_for_value(
    val: &Value,
    needle: &str,
    path: &str,
    source_id: i64,
    source_url: &str,
    hits: &mut Vec<ProvenanceHit>,
) {
    match val {
        Value::String(s) => {
            if s.contains(needle) {
                let loc = if path.is_empty() {
                    "res.body.json".to_string()
                } else {
                    format!("res.body.json.{path}")
                };
                hits.push(ProvenanceHit {
                    source_exchange_id: source_id,
                    source_url: source_url.to_string(),
                    location: loc,
                    matched_value: needle.to_string(),
                    snippet: make_snippet(s, needle),
                });
            }
        }
        Value::Number(n) => {
            let s = n.to_string();
            if s == needle {
                let loc = if path.is_empty() {
                    "res.body.json".to_string()
                } else {
                    format!("res.body.json.{path}")
                };
                hits.push(ProvenanceHit {
                    source_exchange_id: source_id,
                    source_url: source_url.to_string(),
                    location: loc,
                    matched_value: needle.to_string(),
                    snippet: s,
                });
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let next_path = if path.is_empty() {
                    format!("[{idx}]")
                } else {
                    format!("{path}[{idx}]")
                };
                search_json_for_value(item, needle, &next_path, source_id, source_url, hits);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let next_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                search_json_for_value(v, needle, &next_path, source_id, source_url, hits);
            }
        }
        _ => {}
    }
}

fn search_exchange_response(ex: &HttpExchange, needle: &str, hits: &mut Vec<ProvenanceHit>) {
    let source_url = format_url(ex);

    // 1. Response headers (Set-Cookie, Location, Authorization, etc.)
    for h in &ex.res_headers {
        if h.value.contains(needle) {
            hits.push(ProvenanceHit {
                source_exchange_id: ex.id,
                source_url: source_url.clone(),
                location: format!("res.header.{}", h.name.to_ascii_lowercase()),
                matched_value: needle.to_string(),
                snippet: make_snippet(&h.value, needle),
            });
        }
    }

    // 2. Decompressed response body (JSON dot-path localization if valid JSON, else raw text)
    if !ex.res_body.is_empty() {
        let body_bytes = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
        if let Ok(json_val) = serde_json::from_slice::<Value>(&body_bytes) {
            search_json_for_value(&json_val, needle, "", ex.id, &source_url, hits);
        } else {
            let text = String::from_utf8_lossy(&body_bytes);
            if text.contains(needle) {
                hits.push(ProvenanceHit {
                    source_exchange_id: ex.id,
                    source_url,
                    location: "res.body".to_string(),
                    matched_value: needle.to_string(),
                    snippet: make_snippet(&text, needle),
                });
            }
        }
    }
}

/// Traces data-flow provenance backwards from `target_id` across earlier exchanges.
///
/// - When `explicit_value` is `Some(v)`, searches all earlier exchanges' response headers
///   and decompressed response bodies (with JSON dot-path localization) for `v`.
/// - When `explicit_value` is `None`, automatically extracts candidate values from `target`'s
///   request (Bearer tokens, cookie values >= 8 chars, UUIDs in path/query/body,
///   `X-CSRF-Token` / `X-API-Key` headers) and finds the earliest response that minted each one.
pub fn trace_provenance(
    exchanges: &[HttpExchange],
    target_id: i64,
    explicit_value: Option<&str>,
) -> ProvenanceReport {
    let target = exchanges.iter().find(|ex| ex.id == target_id);

    let searched_values: Vec<String> = match explicit_value {
        Some(v) => {
            if v.is_empty() {
                Vec::new()
            } else {
                vec![v.to_string()]
            }
        }
        None => match target {
            Some(t) => extract_candidate_values(t),
            None => Vec::new(),
        },
    };

    if searched_values.is_empty() {
        return ProvenanceReport {
            target_exchange_id: target_id,
            searched_values,
            hits: Vec::new(),
        };
    }

    let mut earlier: Vec<&HttpExchange> = exchanges
        .iter()
        .filter(|ex| {
            if ex.id == target_id {
                return false;
            }
            match target {
                Some(t) => ex.id < target_id || ex.timestamp_ms <= t.timestamp_ms,
                None => ex.id < target_id,
            }
        })
        .collect();

    earlier.sort_by_key(|ex| (ex.timestamp_ms, ex.id));

    let mut hits = Vec::new();
    let stop_at_first_mint = explicit_value.is_none();

    for needle in &searched_values {
        for ex in &earlier {
            let before = hits.len();
            search_exchange_response(ex, needle, &mut hits);
            if stop_at_first_mint && hits.len() > before {
                break;
            }
        }
    }

    ProvenanceReport {
        target_exchange_id: target_id,
        searched_values,
        hits,
    }
}
