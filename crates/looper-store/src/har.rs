use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};
use looper_core::{HeaderPair, HistoryFilter, HttpExchange, LooperError, Result};
use serde::{Deserialize, Serialize};

use crate::{parse_url_parts, LooperStore};

#[derive(Debug, Serialize, Deserialize)]
struct HarRoot {
    log: HarLog,
}

#[derive(Debug, Serialize, Deserialize)]
struct HarLog {
    #[serde(default = "default_har_version")]
    version: String,
    #[serde(default = "default_creator")]
    creator: HarCreator,
    #[serde(default)]
    entries: Vec<HarEntry>,
}

fn default_har_version() -> String {
    "1.2".to_string()
}

fn default_creator() -> HarCreator {
    HarCreator {
        name: "mashbox-looper".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct HarCreator {
    name: String,
    version: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarEntry {
    #[serde(default)]
    started_date_time: String,
    #[serde(default)]
    time: f64,
    request: HarRequest,
    response: HarResponse,
    #[serde(default)]
    cache: serde_json::Value,
    #[serde(default)]
    timings: HarTimings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    comment: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarRequest {
    method: String,
    url: String,
    #[serde(default = "default_http_version")]
    http_version: String,
    #[serde(default)]
    cookies: Vec<serde_json::Value>,
    #[serde(default)]
    headers: Vec<HarNameValue>,
    #[serde(default)]
    query_string: Vec<HarNameValue>,
    #[serde(default = "default_neg_one")]
    headers_size: i64,
    #[serde(default)]
    body_size: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    post_data: Option<HarPostData>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarPostData {
    #[serde(default)]
    mime_type: String,
    #[serde(default)]
    text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encoding: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarResponse {
    #[serde(default)]
    status: u16,
    #[serde(default)]
    status_text: String,
    #[serde(default = "default_http_version")]
    http_version: String,
    #[serde(default)]
    cookies: Vec<serde_json::Value>,
    #[serde(default)]
    headers: Vec<HarNameValue>,
    #[serde(default)]
    content: HarContent,
    #[serde(default)]
    redirect_url: String,
    #[serde(default = "default_neg_one")]
    headers_size: i64,
    #[serde(default)]
    body_size: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HarContent {
    #[serde(default)]
    size: i64,
    #[serde(default)]
    mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encoding: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HarNameValue {
    name: String,
    value: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HarTimings {
    #[serde(default)]
    send: f64,
    #[serde(default)]
    wait: f64,
    #[serde(default)]
    receive: f64,
}

fn default_http_version() -> String {
    "HTTP/1.1".to_string()
}

fn default_neg_one() -> i64 {
    -1
}

impl LooperStore {
    /// Import HTTP exchanges from a HAR 1.2 JSON document.
    /// Returns the number of imported exchanges.
    pub fn import_har(&self, json: &str) -> Result<usize> {
        let root: HarRoot = serde_json::from_str(json)?;
        let mut count = 0usize;

        for entry in root.log.entries {
            let timestamp_ms = DateTime::parse_from_rfc3339(&entry.started_date_time)
                .map(|dt| dt.timestamp_millis())
                .unwrap_or(0);

            let (scheme, host, port, path, query) = parse_url_parts(&entry.request.url)
                .ok_or_else(|| {
                    LooperError::InvalidInput(format!("invalid HAR URL: {}", entry.request.url))
                })?;

            let req_headers: Vec<HeaderPair> = entry
                .request
                .headers
                .into_iter()
                .map(|h| HeaderPair::new(h.name, h.value))
                .collect();

            let req_body = match entry.request.post_data {
                Some(pd) => decode_body(&pd.text, pd.encoding.as_deref())?,
                None => Vec::new(),
            };

            let res_headers: Vec<HeaderPair> = entry
                .response
                .headers
                .into_iter()
                .map(|h| HeaderPair::new(h.name, h.value))
                .collect();

            let res_body = match entry.response.content.text {
                Some(text) => decode_body(&text, entry.response.content.encoding.as_deref())?,
                None => Vec::new(),
            };

            let content_type = if !entry.response.content.mime_type.is_empty() {
                Some(entry.response.content.mime_type)
            } else {
                res_headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                    .map(|h| h.value.clone())
            };

            let status = if entry.response.status == 0 {
                None
            } else {
                Some(entry.response.status)
            };

            let ex = HttpExchange {
                id: 0,
                timestamp_ms,
                scheme,
                host,
                port,
                method: entry.request.method,
                path,
                query,
                http_version: entry.request.http_version,
                req_headers,
                req_body,
                status,
                res_headers,
                res_body,
                duration_ms: entry.time.max(0.0).round() as u64,
                content_type,
                tags: Vec::new(),
                note: entry.comment,
                source: "import".to_string(),
            };

            self.insert_exchange(&ex)?;
            count += 1;
        }

        Ok(count)
    }

    /// Export matching HTTP exchanges to a HAR 1.2 JSON string.
    pub fn export_har(&self, filter: &HistoryFilter) -> Result<String> {
        let summaries = self.query_history(filter)?;
        let mut entries = Vec::with_capacity(summaries.len());

        for s in summaries {
            let Some(ex) = self.get_exchange(s.id)? else {
                continue;
            };

            let started_date_time = Utc
                .timestamp_millis_opt(ex.timestamp_ms)
                .single()
                .unwrap_or_else(|| Utc.timestamp_millis_opt(0).unwrap())
                .to_rfc3339();

            let url = ex.full_url();
            let query_string = ex
                .query
                .as_deref()
                .map(parse_query_pairs)
                .unwrap_or_default();

            let req_headers: Vec<HarNameValue> = ex
                .req_headers
                .iter()
                .map(|h| HarNameValue {
                    name: h.name.clone(),
                    value: h.value.clone(),
                })
                .collect();

            let post_data = if ex.req_body.is_empty() {
                None
            } else {
                let mime_type = ex
                    .req_header("content-type")
                    .unwrap_or("application/octet-stream")
                    .to_string();
                let (text, encoding) = encode_body(&ex.req_body);
                Some(HarPostData {
                    mime_type,
                    text,
                    encoding,
                })
            };

            let res_headers: Vec<HarNameValue> = ex
                .res_headers
                .iter()
                .map(|h| HarNameValue {
                    name: h.name.clone(),
                    value: h.value.clone(),
                })
                .collect();

            let (res_text, res_encoding) = if ex.res_body.is_empty() {
                (Some(String::new()), None)
            } else {
                let (t, enc) = encode_body(&ex.res_body);
                (Some(t), enc)
            };

            let mime_type = ex
                .content_type
                .clone()
                .or_else(|| ex.res_header("content-type").map(str::to_string))
                .unwrap_or_default();

            let duration = ex.duration_ms as f64;
            let entry = HarEntry {
                started_date_time,
                time: duration,
                request: HarRequest {
                    method: ex.method,
                    url,
                    http_version: ex.http_version.clone(),
                    cookies: Vec::new(),
                    headers: req_headers,
                    query_string,
                    headers_size: -1,
                    body_size: ex.req_body.len() as i64,
                    post_data,
                },
                response: HarResponse {
                    status: ex.status.unwrap_or(0),
                    status_text: String::new(),
                    http_version: ex.http_version,
                    cookies: Vec::new(),
                    headers: res_headers,
                    content: HarContent {
                        size: ex.res_body.len() as i64,
                        mime_type,
                        text: res_text,
                        encoding: res_encoding,
                    },
                    redirect_url: String::new(),
                    headers_size: -1,
                    body_size: ex.res_body.len() as i64,
                },
                cache: serde_json::json!({}),
                timings: HarTimings {
                    send: 0.0,
                    wait: duration,
                    receive: 0.0,
                },
                comment: ex.note,
            };

            entries.push(entry);
        }

        let root = HarRoot {
            log: HarLog {
                version: default_har_version(),
                creator: default_creator(),
                entries,
            },
        };

        Ok(serde_json::to_string_pretty(&root)?)
    }
}

fn encode_body(bytes: &[u8]) -> (String, Option<String>) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (s.to_string(), None),
        Err(_) => (
            base64::engine::general_purpose::STANDARD.encode(bytes),
            Some("base64".to_string()),
        ),
    }
}

fn decode_body(text: &str, encoding: Option<&str>) -> Result<Vec<u8>> {
    if encoding
        .map(|e| e.eq_ignore_ascii_case("base64"))
        .unwrap_or(false)
    {
        base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|e| LooperError::InvalidInput(format!("invalid base64 in HAR: {e}")))
    } else {
        Ok(text.as_bytes().to_vec())
    }
}

fn parse_query_pairs(query: &str) -> Vec<HarNameValue> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => HarNameValue {
                name: k.to_string(),
                value: v.to_string(),
            },
            None => HarNameValue {
                name: part.to_string(),
                value: String::new(),
            },
        })
        .collect()
}
