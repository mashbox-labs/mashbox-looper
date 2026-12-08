use looper_analyze::decompress_body;
use looper_core::{HttpExchange, LooperError, Result};
use looper_replay::{extract_set_cookies, extract_token, TokenExtractor};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

/// Default threshold above which response bodies automatically spill to disk with a short digest.
pub const DEFAULT_BODY_TO_FILE_BYTES: usize = 32 * 1024;

// ---------------------------------------------------------------------------
// 1. Per-host politeness: rate limiting & concurrency control (#14)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRatePolicy {
    pub host: String,
    pub min_interval_ms: u64,
    pub max_concurrency: usize,
}

struct HostRuntime {
    min_interval_ms: u64,
    max_concurrency: usize,
    last_req: Arc<AsyncMutex<Option<Instant>>>,
    sem: Option<Arc<Semaphore>>,
}

#[derive(Default)]
pub struct HostRateLimiter {
    hosts: RwLock<BTreeMap<String, Arc<HostRuntime>>>,
}

pub struct HostPermit {
    _sem_permit: Option<OwnedSemaphorePermit>,
}

impl HostRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_policy(&self, host: &str, min_interval_ms: u64, max_concurrency: usize) {
        let key = host.trim().to_ascii_lowercase();
        let rt = Arc::new(HostRuntime {
            min_interval_ms,
            max_concurrency,
            last_req: Arc::new(AsyncMutex::new(None)),
            sem: if max_concurrency > 0 {
                Some(Arc::new(Semaphore::new(max_concurrency)))
            } else {
                None
            },
        });
        if let Ok(mut guard) = self.hosts.write() {
            if min_interval_ms == 0 && max_concurrency == 0 {
                guard.remove(&key);
            } else {
                guard.insert(key, rt);
            }
        }
    }

    pub fn list_policies(&self) -> Vec<HostRatePolicy> {
        let Ok(guard) = self.hosts.read() else {
            return Vec::new();
        };
        guard
            .iter()
            .map(|(host, rt)| HostRatePolicy {
                host: host.clone(),
                min_interval_ms: rt.min_interval_ms,
                max_concurrency: rt.max_concurrency,
            })
            .collect()
    }

    pub async fn acquire(&self, host: &str) -> HostPermit {
        let key = host.trim().to_ascii_lowercase();
        let rt = {
            let Ok(guard) = self.hosts.read() else {
                return HostPermit { _sem_permit: None };
            };
            guard
                .get(&key)
                .or_else(|| guard.get("*"))
                .cloned()
        };
        let Some(rt) = rt else {
            return HostPermit { _sem_permit: None };
        };

        let sem_permit = if let Some(ref sem) = rt.sem {
            Arc::clone(sem).acquire_owned().await.ok()
        } else {
            None
        };

        if rt.min_interval_ms > 0 {
            let mut last = rt.last_req.lock().await;
            let interval = Duration::from_millis(rt.min_interval_ms);
            if let Some(prev) = *last {
                let elapsed = prev.elapsed();
                if elapsed < interval {
                    tokio::time::sleep(interval - elapsed).await;
                }
            }
            *last = Some(Instant::now());
        }

        HostPermit {
            _sem_permit: sem_permit,
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Variable templating & extraction (#8)
// ---------------------------------------------------------------------------

/// Replace `{{var}}` (with optional whitespace `{{ var }}`) in `input` using `vars`.
pub fn render_template(input: &str, vars: &BTreeMap<String, String>) -> String {
    if vars.is_empty() || !input.contains("{{") {
        return input.to_string();
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}").expect("valid regex"));
    re.replace_all(input, |caps: &regex::Captures<'_>| {
        let key = &caps[1];
        vars.get(key)
            .cloned()
            .unwrap_or_else(|| caps[0].to_string())
    })
    .into_owned()
}

/// Recursively apply `render_template` to all strings (and object keys) in a JSON `Value`.
pub fn render_value_templates(val: &Value, vars: &BTreeMap<String, String>) -> Value {
    if vars.is_empty() {
        return val.clone();
    }
    match val {
        Value::String(s) => Value::String(render_template(s, vars)),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| render_value_templates(v, vars))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(render_template(k, vars), render_value_templates(v, vars));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Extract a variable value from an `HttpExchange` response using a compact spec:
/// - `json:$.path.to[0].field` (or shorthand `$.path.to.field`)
/// - `regex:<pattern>` (first capture group, or full match)
/// - `header:<Header-Name>`
/// - `cookie:<Cookie-Name>` (byte-exact from `Set-Cookie`)
/// - `status`
pub fn extract_var_from_exchange(ex: &HttpExchange, spec: &str) -> Result<String> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("status") {
        return ex
            .status
            .map(|s| s.to_string())
            .ok_or_else(|| LooperError::Replay("exchange has no status code".to_string()));
    }

    if let Some(hdr) = trimmed.strip_prefix("header:") {
        let name = hdr.trim();
        return extract_token(ex, &TokenExtractor::Header(name.to_string()));
    }

    if let Some(cname) = trimmed.strip_prefix("cookie:") {
        let name = cname.trim();
        let scs = extract_set_cookies(&ex.res_headers);
        for sc in scs.into_iter().rev() {
            if sc.name == name && !sc.deleted {
                return Ok(sc.value);
            }
        }
        return Err(LooperError::Replay(format!(
            "Set-Cookie '{name}' not found in response"
        )));
    }

    // Decompress response body for JSONPath / Regex extraction
    let res_bytes = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
    let mut decoded_ex = ex.clone();
    decoded_ex.res_body = res_bytes;

    if let Some(jp) = trimmed.strip_prefix("json:") {
        return extract_token(&decoded_ex, &TokenExtractor::JsonPath(jp.trim().to_string()));
    }
    if trimmed.starts_with("$.") || trimmed == "$" {
        return extract_token(&decoded_ex, &TokenExtractor::JsonPath(trimmed.to_string()));
    }
    if let Some(pat) = trimmed.strip_prefix("regex:") {
        return extract_token(&decoded_ex, &TokenExtractor::Regex(pat.trim().to_string()));
    }

    // Default fallback: treat as JSONPath
    extract_token(&decoded_ex, &TokenExtractor::JsonPath(trimmed.to_string()))
}

// ---------------------------------------------------------------------------
// 3. Response size / output control (#10 projection, #11 preview, #12 body-to-file)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OutputControl {
    /// JSONPath(s) to project from JSON response body (e.g. `["$.user.id", "$.items[*].name"]`).
    #[serde(default)]
    pub select_json: Option<Value>,
    /// Allow-list of response header names (case-insensitive).
    #[serde(default)]
    pub select_headers: Option<Vec<String>>,
    /// Preview mode: `full` | `head_tail` | `text` | `headers_only`.
    #[serde(default)]
    pub preview_mode: Option<String>,
    /// Byte budget for `head_tail` (per end, default 512) or `text` (total, default 4096).
    #[serde(default)]
    pub preview_bytes: Option<usize>,
    /// Force saving response body to disk and returning path + sha256 + short preview.
    #[serde(default)]
    pub body_to_file: bool,
    /// Auto-spill threshold in bytes (default 32768; pass 0 to disable auto-spill).
    #[serde(default)]
    pub body_to_file_bytes: Option<usize>,
}

/// Apply projection, header allow-list, preview mode, and automatic body-to-file spill onto an inspect JSON object.
pub fn apply_output_control(
    inspect_obj: &mut Value,
    ex: &HttpExchange,
    ctrl: &OutputControl,
    bodies_dir: &Path,
) {
    let Some(map) = inspect_obj.as_object_mut() else {
        return;
    };

    // 1. Header allow-list (#10)
    if let Some(ref allow) = ctrl.select_headers {
        let filtered: Vec<_> = ex
            .res_headers
            .iter()
            .filter(|h| allow.iter().any(|a| h.name.eq_ignore_ascii_case(a.trim())))
            .cloned()
            .collect();
        map.insert(
            "res_headers".to_string(),
            serde_json::to_value(filtered).unwrap_or(Value::Array(Vec::new())),
        );
    }

    let res_bytes = decompress_body(&ex.res_body, ex.res_header("content-encoding"));

    // 1b. If caller explicitly asked for body_to_file=true, always spill the raw body even when
    // combined with select_json or preview_mode so they get both the compact view and disk path.
    if ctrl.body_to_file && !res_bytes.is_empty() {
        let digest = sha256_hex(&res_bytes);
        let short = &digest[..12];
        let ext = guess_ext(ex.content_type.as_deref());
        let fname = if ex.id > 0 {
            format!("ex-{}-{short}.{ext}", ex.id)
        } else {
            format!("ex-{}-{short}.{ext}", ex.timestamp_ms)
        };
        if std::fs::create_dir_all(bodies_dir).is_ok() {
            let fpath = bodies_dir.join(fname);
            if std::fs::write(&fpath, &res_bytes).is_ok() {
                map.insert(
                    "res_body_file".to_string(),
                    Value::String(fpath.display().to_string()),
                );
                map.insert("res_body_sha256".to_string(), Value::String(digest));
                map.insert("res_body_spilled".to_string(), Value::Bool(true));
            }
        }
    }

    // 2. JSONPath projection (#10)
    if let Some(ref sel_val) = ctrl.select_json {
        let paths = parse_selector_list(sel_val);
        if !paths.is_empty() {
            match serde_json::from_slice::<Value>(&res_bytes) {
                Ok(root) => {
                    let mut projected = Map::new();
                    for p in &paths {
                        let val = select_json_path(&root, p);
                        projected.insert(p.clone(), val);
                    }
                    map.insert("projected_json".to_string(), Value::Object(projected));
                    // Omit bulky raw body when projection is explicitly requested
                    map.insert("res_body".to_string(), Value::Null);
                    map.insert("res_body_truncated".to_string(), Value::Bool(true));
                    return;
                }
                Err(e) => {
                    map.insert(
                        "select_json_error".to_string(),
                        Value::String(format!("response is not valid JSON: {e}")),
                    );
                }
            }
        }
    }

    // 3. Preview modes (#11)
    let mode = ctrl
        .preview_mode
        .as_deref()
        .unwrap_or("full")
        .to_ascii_lowercase();
    match mode.as_str() {
        "headers_only" => {
            map.insert("res_body".to_string(), Value::Null);
            map.insert("res_body_truncated".to_string(), Value::Bool(!res_bytes.is_empty()));
            map.insert("preview_mode".to_string(), Value::String("headers_only".to_string()));
            return;
        }
        "head_tail" => {
            let n = ctrl.preview_bytes.unwrap_or(512).max(32);
            let txt = String::from_utf8_lossy(&res_bytes);
            let preview = head_tail_preview(&txt, n);
            map.insert("res_body".to_string(), Value::String(preview));
            map.insert(
                "res_body_truncated".to_string(),
                Value::Bool(res_bytes.len() > n.saturating_mul(2)),
            );
            map.insert("preview_mode".to_string(), Value::String("head_tail".to_string()));
            return;
        }
        "text" | "html_text" => {
            let max_chars = ctrl.preview_bytes.unwrap_or(4096).max(64);
            let raw_txt = String::from_utf8_lossy(&res_bytes);
            let stripped = html_to_text(&raw_txt);
            let truncated = stripped.len() > max_chars;
            let clipped = if truncated {
                truncate_utf8(&stripped, max_chars).to_string()
            } else {
                stripped
            };
            map.insert("res_body".to_string(), Value::String(clipped));
            map.insert("res_body_truncated".to_string(), Value::Bool(truncated));
            map.insert("preview_mode".to_string(), Value::String("text".to_string()));
            return;
        }
        _ => {}
    }

    // 4. Automatic body-to-file spill (#12)
    let threshold = ctrl.body_to_file_bytes.unwrap_or(DEFAULT_BODY_TO_FILE_BYTES);
    let should_spill = ctrl.body_to_file || (threshold > 0 && res_bytes.len() > threshold);
    if should_spill && !res_bytes.is_empty() {
        let digest = sha256_hex(&res_bytes);
        let short = &digest[..12];
        let ext = guess_ext(ex.content_type.as_deref());
        let fname = if ex.id > 0 {
            format!("ex-{}-{short}.{ext}", ex.id)
        } else {
            format!("ex-{}-{short}.{ext}", ex.timestamp_ms)
        };
        if std::fs::create_dir_all(bodies_dir).is_ok() {
            let fpath = bodies_dir.join(fname);
            if std::fs::write(&fpath, &res_bytes).is_ok() {
                let preview_len = ctrl.preview_bytes.unwrap_or(1024).min(4096);
                let txt = String::from_utf8_lossy(&res_bytes);
                let head = truncate_utf8(&txt, preview_len).to_string();
                map.insert(
                    "res_body_file".to_string(),
                    Value::String(fpath.display().to_string()),
                );
                map.insert("res_body_sha256".to_string(), Value::String(digest));
                map.insert("res_body_spilled".to_string(), Value::Bool(true));
                map.insert("res_body_truncated".to_string(), Value::Bool(true));
                map.insert("res_body".to_string(), Value::String(head));
            }
        }
    }
}

fn parse_selector_list(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Evaluate a simple jq/JSONPath selector (`$.a.b`, `$.items[0].id`, `$.items[*].name`).
pub fn select_json_path(root: &Value, path: &str) -> Value {
    let trimmed = path.trim();
    let trimmed = trimmed
        .strip_prefix("$.")
        .or_else(|| trimmed.strip_prefix('$'))
        .or_else(|| trimmed.strip_prefix('.'))
        .unwrap_or(trimmed);
    if trimmed.is_empty() {
        return root.clone();
    }
    let segments: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    eval_segments(root, &segments)
}

fn eval_segments(cur: &Value, segs: &[&str]) -> Value {
    if segs.is_empty() {
        return cur.clone();
    }
    let head = segs[0];
    let rest = &segs[1..];

    if let Some(bracket) = head.find('[') {
        let key = &head[..bracket];
        let base = if key.is_empty() {
            cur
        } else if let Some(v) = cur.get(key) {
            v
        } else {
            return Value::Null;
        };

        let mut bracket_rest = &head[bracket..];
        let mut node = base.clone();
        while let Some(after) = bracket_rest.strip_prefix('[') {
            let Some(close) = after.find(']') else {
                return Value::Null;
            };
            let inner = after[..close].trim();
            bracket_rest = &after[close + 1..];
            if inner == "*" {
                let Some(arr) = node.as_array() else {
                    return Value::Null;
                };
                if bracket_rest.is_empty() {
                    return Value::Array(arr.iter().map(|el| eval_segments(el, rest)).collect());
                } else {
                    let mut sub_segs = vec![bracket_rest];
                    sub_segs.extend_from_slice(rest);
                    return Value::Array(
                        arr.iter().map(|el| eval_segments(el, &sub_segs)).collect(),
                    );
                }
            } else if let Ok(idx) = inner.parse::<usize>() {
                match node.get(idx) {
                    Some(v) => node = v.clone(),
                    None => return Value::Null,
                }
            } else {
                return Value::Null;
            }
        }
        return eval_segments(&node, rest);
    }

    if let Some(next) = cur.get(head) {
        eval_segments(next, rest)
    } else if let Ok(idx) = head.parse::<usize>() {
        cur.get(idx)
            .map(|next| eval_segments(next, rest))
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn head_tail_preview(s: &str, per_side: usize) -> String {
    if s.len() <= per_side.saturating_mul(2) {
        return s.to_string();
    }
    let head = truncate_utf8(s, per_side);
    let mut tail_start = s.len().saturating_sub(per_side);
    while tail_start < s.len() && !s.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let tail = &s[tail_start..];
    let omitted = s.len().saturating_sub(head.len() + tail.len());
    format!("{head}\n... [{omitted} bytes omitted] ...\n{tail}")
}

/// Strip `<script>`, `<style>`, HTML tags, and collapse whitespace for compact text preview.
pub fn html_to_text(html: &str) -> String {
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static STYLE_RE: OnceLock<Regex> = OnceLock::new();
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();

    let script_re = SCRIPT_RE
        .get_or_init(|| Regex::new(r"(?is)<script\b[^>]*>.*?</script>").expect("script regex"));
    let style_re = STYLE_RE
        .get_or_init(|| Regex::new(r"(?is)<style\b[^>]*>.*?</style>").expect("style regex"));
    let tag_re = TAG_RE.get_or_init(|| Regex::new(r"(?s)<[^>]+>").expect("tag regex"));
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"[ \t\r\n]+").expect("ws regex"));

    let s = script_re.replace_all(html, " ");
    let s = style_re.replace_all(&s, " ");
    let s = tag_re.replace_all(&s, " ");
    let s = s
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    ws_re.replace_all(s.trim(), " ").into_owned()
}

fn guess_ext(ct: Option<&str>) -> &'static str {
    let lower = ct.unwrap_or("").to_ascii_lowercase();
    if lower.contains("json") {
        "json"
    } else if lower.contains("html") {
        "html"
    } else if lower.contains("javascript") || lower.contains("ecmascript") {
        "js"
    } else if lower.contains("xml") {
        "xml"
    } else if lower.contains("text") {
        "txt"
    } else {
        "bin"
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero extra crate dependency).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    h.iter().map(|v| format!("{v:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn templating_and_json_projection_work() {
        let mut vars = BTreeMap::new();
        vars.insert("token".to_string(), "abc+123".to_string());
        vars.insert("nonce".to_string(), "n42".to_string());
        assert_eq!(
            render_template("Bearer {{token}} & {{ nonce }}", &vars),
            "Bearer abc+123 & n42"
        );

        let doc = json!({"user": {"id": 7}, "items": [{"name": "a"}, {"name": "b"}]});
        assert_eq!(select_json_path(&doc, "$.user.id"), json!(7));
        assert_eq!(select_json_path(&doc, "$.items[*].name"), json!(["a", "b"]));
    }

    #[test]
    fn html_to_text_strips_scripts_and_tags() {
        let html = "<html><head><style>body{color:red}</style></head><body><h1>Hello &amp; Welcome</h1><script>alert(1)</script><p>World</p></body></html>";
        assert_eq!(html_to_text(html), "Hello & Welcome World");
    }
}
