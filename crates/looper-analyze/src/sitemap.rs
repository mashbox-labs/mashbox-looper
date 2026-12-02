use crate::decode::decompress_body;
use looper_core::HttpExchange;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const MAX_SAMPLE_EXCHANGE_IDS: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointEntry {
    pub path: String,
    pub methods: BTreeSet<String>,
    pub statuses: BTreeSet<u16>,
    pub content_types: BTreeSet<String>,
    pub query_params: BTreeSet<String>,
    pub sample_exchange_ids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Sitemap {
    /// host -> normalized_path -> EndpointEntry
    pub hosts: BTreeMap<String, BTreeMap<String, EndpointEntry>>,
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("valid uuid regex")
    })
}

fn hex_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{24,}$").expect("valid hex regex"))
}

/// Normalizes dynamic path segments (integers, UUIDs, long hex IDs) to `{id}`.
pub fn normalize_path(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }
    let clean = path.split('?').next().unwrap_or(path);
    let normalized: Vec<&str> = clean
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                ""
            } else if seg.chars().all(|c| c.is_ascii_digit())
                || uuid_regex().is_match(seg)
                || hex_id_regex().is_match(seg)
            {
                "{id}"
            } else {
                seg
            }
        })
        .collect();
    let joined = normalized.join("/");
    if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    }
}

fn base_media_type(ct: &str) -> String {
    ct.split(';')
        .next()
        .unwrap_or(ct)
        .trim()
        .to_ascii_lowercase()
}

fn extract_query_param_names(query: Option<&str>) -> Vec<String> {
    let Some(q) = query else {
        return Vec::new();
    };
    q.split('&')
        .filter_map(|pair| {
            let name = pair.split('=').next().unwrap_or("").trim();
            if name.is_empty() {
                None
            } else {
                Some(name.to_string())
            }
        })
        .collect()
}

/// Groups captured HTTP exchanges by `host -> normalized_path` with methods, statuses,
/// content types, query param names, and sample exchange IDs.
pub fn build_sitemap(exchanges: &[HttpExchange]) -> Sitemap {
    let mut hosts: BTreeMap<String, BTreeMap<String, EndpointEntry>> = BTreeMap::new();

    for ex in exchanges {
        let host = ex.host.to_ascii_lowercase();
        let norm_path = normalize_path(&ex.path);
        let entry = hosts
            .entry(host)
            .or_default()
            .entry(norm_path.clone())
            .or_insert_with(|| EndpointEntry {
                path: norm_path,
                ..Default::default()
            });

        entry.methods.insert(ex.method.to_ascii_uppercase());
        if let Some(st) = ex.status {
            entry.statuses.insert(st);
        }
        if let Some(ct) = ex
            .content_type
            .as_deref()
            .or_else(|| ex.res_header("content-type"))
        {
            let media = base_media_type(ct);
            if !media.is_empty() {
                entry.content_types.insert(media);
            }
        }
        for param in extract_query_param_names(ex.query.as_deref()) {
            entry.query_params.insert(param);
        }
        if entry.sample_exchange_ids.len() < MAX_SAMPLE_EXCHANGE_IDS
            && !entry.sample_exchange_ids.contains(&ex.id)
        {
            entry.sample_exchange_ids.push(ex.id);
        }
    }

    Sitemap { hosts }
}

fn js_endpoint_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"["'`]((?:https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+|/(?:api|v\d+|graphql|auth|oauth|rest|internal|admin)(?:/[A-Za-z0-9._~:/?#@!$&()*+,;=%{}-]*)?))["'`]"#,
        )
        .expect("valid js endpoint regex")
    })
}

/// Extracts API paths (`/api/...`, `/v1/...`, `/graphql`, etc.) and full `http(s)://...` URLs
/// from JavaScript source/bundle text.
pub fn extract_js_endpoints(body: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for cap in js_endpoint_regex().captures_iter(body) {
        if let Some(m) = cap.get(1) {
            let candidate = m.as_str().trim();
            if !candidate.is_empty() {
                seen.insert(candidate.to_string());
            }
        }
    }
    seen.into_iter().collect()
}

fn infer_json_schema(val: &Value) -> Value {
    match val {
        Value::Null => json!({ "nullable": true }),
        Value::Bool(_) => json!({ "type": "boolean" }),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                json!({ "type": "integer" })
            } else {
                json!({ "type": "number" })
            }
        }
        Value::String(_) => json!({ "type": "string" }),
        Value::Array(arr) => {
            let items = arr
                .first()
                .map(infer_json_schema)
                .unwrap_or_else(|| json!({}));
            json!({
                "type": "array",
                "items": items
            })
        }
        Value::Object(map) => {
            let mut props = Map::new();
            for (k, v) in map {
                props.insert(k.clone(), infer_json_schema(v));
            }
            json!({
                "type": "object",
                "properties": props
            })
        }
    }
}

/// Infers an OpenAPI 3.0.3 JSON specification for a given `host` from captured `HttpExchange`s.
pub fn infer_openapi(exchanges: &[HttpExchange], host: &str) -> Value {
    let matching: Vec<&HttpExchange> = exchanges
        .iter()
        .filter(|ex| ex.host.eq_ignore_ascii_case(host))
        .collect();

    let scheme = matching
        .first()
        .map(|ex| ex.scheme.as_str())
        .unwrap_or("https");

    // normalized_path -> lowercase_method -> Vec<&HttpExchange>
    let mut grouped: BTreeMap<String, BTreeMap<String, Vec<&HttpExchange>>> = BTreeMap::new();
    for ex in &matching {
        let path = normalize_path(&ex.path);
        let method = ex.method.to_ascii_lowercase();
        grouped
            .entry(path)
            .or_default()
            .entry(method)
            .or_default()
            .push(*ex);
    }

    let mut paths_obj = Map::new();

    for (path, methods_map) in grouped {
        let mut path_item = Map::new();
        let has_id_param = path.contains("{id}");

        for (method, exs) in methods_map {
            let mut params: Vec<Value> = Vec::new();
            if has_id_param {
                params.push(json!({
                    "name": "id",
                    "in": "path",
                    "required": true,
                    "schema": { "type": "string" }
                }));
            }

            let mut query_names = BTreeSet::new();
            for ex in &exs {
                for qn in extract_query_param_names(ex.query.as_deref()) {
                    query_names.insert(qn);
                }
            }
            for qn in query_names {
                params.push(json!({
                    "name": qn,
                    "in": "query",
                    "required": false,
                    "schema": { "type": "string" }
                }));
            }

            let mut op = Map::new();
            if !params.is_empty() {
                op.insert("parameters".to_string(), Value::Array(params));
            }

            // Infer requestBody from first exchange with a non-empty request body
            let mut req_content = Map::new();
            for ex in &exs {
                if !ex.req_body.is_empty() {
                    let media = ex
                        .req_header("content-type")
                        .map(base_media_type)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "application/octet-stream".to_string());
                    let body_bytes =
                        decompress_body(&ex.req_body, ex.req_header("content-encoding"));
                    let schema = if media.contains("json") {
                        serde_json::from_slice::<Value>(&body_bytes)
                            .map(|v| infer_json_schema(&v))
                            .unwrap_or_else(|_| json!({ "type": "string" }))
                    } else {
                        json!({ "type": "string" })
                    };
                    req_content.insert(media, json!({ "schema": schema }));
                    break;
                }
            }
            if !req_content.is_empty() {
                op.insert("requestBody".to_string(), json!({ "content": req_content }));
            }

            // Infer responses grouped by status code
            let mut responses = Map::new();
            for ex in &exs {
                let status_key = ex
                    .status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "default".to_string());
                if responses.contains_key(&status_key) {
                    continue;
                }
                let mut resp_obj = Map::new();
                resp_obj.insert(
                    "description".to_string(),
                    Value::String(format!("HTTP {status_key} response")),
                );

                if !ex.res_body.is_empty() {
                    let media = ex
                        .content_type
                        .as_deref()
                        .or_else(|| ex.res_header("content-type"))
                        .map(base_media_type)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "application/octet-stream".to_string());
                    let body_bytes =
                        decompress_body(&ex.res_body, ex.res_header("content-encoding"));
                    let schema = if media.contains("json") {
                        serde_json::from_slice::<Value>(&body_bytes)
                            .map(|v| infer_json_schema(&v))
                            .unwrap_or_else(|_| json!({ "type": "string" }))
                    } else {
                        json!({ "type": "string" })
                    };
                    let mut content = Map::new();
                    content.insert(media, json!({ "schema": schema }));
                    resp_obj.insert("content".to_string(), Value::Object(content));
                }

                responses.insert(status_key, Value::Object(resp_obj));
            }
            if responses.is_empty() {
                responses.insert("default".to_string(), json!({ "description": "Response" }));
            }
            op.insert("responses".to_string(), Value::Object(responses));

            path_item.insert(method, Value::Object(op));
        }

        paths_obj.insert(path, Value::Object(path_item));
    }

    json!({
        "openapi": "3.0.3",
        "info": {
            "title": format!("{host} API"),
            "version": "0.1.0"
        },
        "servers": [
            { "url": format!("{scheme}://{host}") }
        ],
        "paths": paths_obj
    })
}
