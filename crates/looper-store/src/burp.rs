use base64::Engine;
use chrono::DateTime;
use looper_core::{HeaderPair, HttpExchange, LooperError, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::{parse_url_parts, LooperStore};

#[derive(Default)]
struct BurpItem {
    time: String,
    url: String,
    host: String,
    port: Option<u16>,
    protocol: String,
    method: String,
    path: String,
    status: Option<u16>,
    mimetype: String,
    comment: String,
    request_raw: String,
    request_base64: bool,
    response_raw: String,
    response_base64: bool,
}

impl LooperStore {
    /// Import HTTP exchanges from a Burp Suite XML export (`<items><item>...</item></items>`).
    /// Supports both plain-text and `base64="true"` `<request>` and `<response>` elements.
    /// Returns the number of imported exchanges.
    pub fn import_burp_xml(&self, xml: &str) -> Result<usize> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut buf = Vec::new();
        let mut in_item = false;
        let mut current_tag: Option<String> = None;
        let mut item = BurpItem::default();
        let mut count = 0usize;

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) => {
                    let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                    if tag == "item" {
                        in_item = true;
                        item = BurpItem::default();
                        current_tag = None;
                    } else if in_item {
                        if tag == "request" {
                            item.request_base64 = has_base64_true(&e);
                        } else if tag == "response" {
                            item.response_base64 = has_base64_true(&e);
                        }
                        current_tag = Some(tag);
                    }
                }
                Ok(Event::End(e)) => {
                    let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                    if tag == "item" && in_item {
                        let ex = burp_item_to_exchange(item)?;
                        self.insert_exchange(&ex)?;
                        count += 1;
                        in_item = false;
                        item = BurpItem::default();
                        current_tag = None;
                    } else if in_item {
                        current_tag = None;
                    }
                }
                Ok(Event::Text(e)) => {
                    if in_item {
                        if let Some(tag) = current_tag.as_deref() {
                            let text = e.unescape().map_err(|err| {
                                LooperError::InvalidInput(format!("Burp XML text error: {err}"))
                            })?;
                            append_field(&mut item, tag, &text);
                        }
                    }
                }
                Ok(Event::CData(e)) => {
                    if in_item {
                        if let Some(tag) = current_tag.as_deref() {
                            let text = String::from_utf8_lossy(e.as_ref());
                            append_field(&mut item, tag, &text);
                        }
                    }
                }
                Ok(Event::Eof) => break,
                Err(e) => {
                    return Err(LooperError::InvalidInput(format!(
                        "Burp XML parse error: {e}"
                    )));
                }
                _ => {}
            }
            buf.clear();
        }

        Ok(count)
    }
}

fn has_base64_true(e: &quick_xml::events::BytesStart<'_>) -> bool {
    for attr in e.attributes().flatten() {
        if attr.key.as_ref() == b"base64" {
            if let Ok(val) = attr.unescape_value() {
                return val.eq_ignore_ascii_case("true");
            }
        }
    }
    false
}

fn append_field(item: &mut BurpItem, tag: &str, text: &str) {
    match tag {
        "time" => item.time.push_str(text),
        "url" => item.url.push_str(text),
        "host" => item.host.push_str(text),
        "port" => {
            let trimmed = text.trim();
            if let Ok(p) = trimmed.parse::<u16>() {
                item.port = Some(p);
            }
        }
        "protocol" => item.protocol.push_str(text),
        "method" => item.method.push_str(text),
        "path" => item.path.push_str(text),
        "status" => {
            let trimmed = text.trim();
            if let Ok(s) = trimmed.parse::<u16>() {
                item.status = Some(s);
            }
        }
        "mimetype" => item.mimetype.push_str(text),
        "comment" => item.comment.push_str(text),
        "request" => item.request_raw.push_str(text),
        "response" => item.response_raw.push_str(text),
        _ => {}
    }
}

fn decode_burp_payload(raw: &str, is_base64: bool) -> Result<Vec<u8>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if is_base64 {
        let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .map_err(|e| LooperError::InvalidInput(format!("invalid base64 in Burp XML: {e}")))
    } else {
        Ok(raw.as_bytes().to_vec())
    }
}

fn burp_item_to_exchange(item: BurpItem) -> Result<HttpExchange> {
    let req_bytes = decode_burp_payload(&item.request_raw, item.request_base64)?;
    let res_bytes = decode_burp_payload(&item.response_raw, item.response_base64)?;

    let (parsed_method, parsed_target, parsed_version, req_headers, req_body) =
        parse_raw_http_request(&req_bytes);
    let (parsed_status, res_headers, res_body) = parse_raw_http_response(&res_bytes);

    let (url_scheme, url_host, url_port, url_path, url_query) = parse_url_parts(item.url.trim())
        .unwrap_or_else(|| {
            let scheme = if item.protocol.trim().is_empty() {
                "http".to_string()
            } else {
                item.protocol.trim().to_ascii_lowercase()
            };
            let default_port = if scheme == "https" { 443 } else { 80 };
            let raw_path = if !item.path.trim().is_empty() {
                item.path.trim().to_string()
            } else {
                parsed_target.clone()
            };
            let (p, q) = split_path_query(&raw_path);
            (scheme, item.host.trim().to_string(), default_port, p, q)
        });

    let scheme = if !item.protocol.trim().is_empty() {
        item.protocol.trim().to_ascii_lowercase()
    } else {
        url_scheme
    };
    let host = if !item.host.trim().is_empty() {
        item.host.trim().to_string()
    } else {
        url_host
    };
    let port = item.port.unwrap_or(url_port);
    let method = if !item.method.trim().is_empty() {
        item.method.trim().to_string()
    } else if !parsed_method.is_empty() {
        parsed_method
    } else {
        "GET".to_string()
    };

    let (path, query) = if !url_path.is_empty() {
        (url_path, url_query)
    } else if !item.path.trim().is_empty() {
        split_path_query(item.path.trim())
    } else {
        split_path_query(&parsed_target)
    };

    let status = item.status.or(parsed_status);
    let content_type = res_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.clone())
        .or_else(|| {
            let mt = item.mimetype.trim();
            if mt.is_empty() {
                None
            } else {
                Some(mt.to_string())
            }
        });

    let timestamp_ms = parse_burp_time(item.time.trim()).unwrap_or(0);
    let note = {
        let c = item.comment.trim();
        if c.is_empty() {
            None
        } else {
            Some(c.to_string())
        }
    };

    Ok(HttpExchange {
        id: 0,
        timestamp_ms,
        scheme,
        host,
        port,
        method,
        path,
        query,
        http_version: if parsed_version.is_empty() {
            "HTTP/1.1".to_string()
        } else {
            parsed_version
        },
        req_headers,
        req_body,
        status,
        res_headers,
        res_body,
        duration_ms: 0,
        content_type,
        tags: Vec::new(),
        note,
        source: "import".to_string(),
    })
}

fn parse_burp_time(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(s) {
        return Some(dt.timestamp_millis());
    }
    None
}

fn split_path_query(target: &str) -> (String, Option<String>) {
    match target.split_once('?') {
        Some((p, q)) => (
            if p.is_empty() {
                "/".to_string()
            } else {
                p.to_string()
            },
            if q.is_empty() {
                None
            } else {
                Some(q.to_string())
            },
        ),
        None => (
            if target.is_empty() {
                "/".to_string()
            } else {
                target.to_string()
            },
            None,
        ),
    }
}

fn split_head_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[])
    }
}

fn parse_headers_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<HeaderPair> {
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if let Some((name, value)) = line.split_once(':') {
            headers.push(HeaderPair::new(name.trim(), value.trim()));
        }
    }
    headers
}

fn parse_raw_http_request(raw: &[u8]) -> (String, String, String, Vec<HeaderPair>, Vec<u8>) {
    if raw.is_empty() {
        return (
            String::new(),
            "/".to_string(),
            "HTTP/1.1".to_string(),
            Vec::new(),
            Vec::new(),
        );
    }
    let (head, body) = split_head_body(raw);
    let head_str = String::from_utf8_lossy(head);
    let mut lines = head_str.lines();
    let request_line = lines.next().unwrap_or_default().trim_end_matches('\r');
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let headers = parse_headers_lines(lines);
    (method, target, version, headers, body.to_vec())
}

fn parse_raw_http_response(raw: &[u8]) -> (Option<u16>, Vec<HeaderPair>, Vec<u8>) {
    if raw.is_empty() {
        return (None, Vec::new(), Vec::new());
    }
    let (head, body) = split_head_body(raw);
    let head_str = String::from_utf8_lossy(head);
    let mut lines = head_str.lines();
    let status_line = lines.next().unwrap_or_default().trim_end_matches('\r');
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    let headers = parse_headers_lines(lines);
    (status, headers, body.to_vec())
}
