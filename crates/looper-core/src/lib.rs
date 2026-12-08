#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LooperError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("regex error: {0}")]
    Regex(#[from] regex::Error),
    #[error("store error: {0}")]
    Store(String),
    #[error("proxy error: {0}")]
    Proxy(String),
    #[error("replay error: {0}")]
    Replay(String),
    #[error("analyze error: {0}")]
    Analyze(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type Result<T> = std::result::Result<T, LooperError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderPair {
    pub name: String,
    pub value: String,
}

impl HeaderPair {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// A single captured HTTP request/response exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpExchange {
    pub id: i64,
    pub timestamp_ms: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub http_version: String,
    pub req_headers: Vec<HeaderPair>,
    pub req_body: Vec<u8>,
    pub status: Option<u16>,
    pub res_headers: Vec<HeaderPair>,
    pub res_body: Vec<u8>,
    pub duration_ms: u64,
    pub content_type: Option<String>,
    pub tags: Vec<String>,
    pub note: Option<String>,
    pub source: String, // "proxy" | "replay" | "import"
}

impl HttpExchange {
    pub fn full_url(&self) -> String {
        let default_port = (self.scheme == "http" && self.port == 80)
            || (self.scheme == "https" && self.port == 443);
        let authority = if default_port {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        match &self.query {
            Some(q) if !q.is_empty() => {
                format!("{}://{}{}?{}", self.scheme, authority, self.path, q)
            }
            _ => format!("{}://{}{}", self.scheme, authority, self.path),
        }
    }

    pub fn req_header(&self, name: &str) -> Option<&str> {
        self.req_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    pub fn res_header(&self, name: &str) -> Option<&str> {
        self.res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    pub fn res_headers_all(&self, name: &str) -> Vec<&str> {
        self.res_headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
            .collect()
    }
}

/// Compact summary row for fast history listings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExchangeSummary {
    pub id: i64,
    pub timestamp_ms: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub status: Option<u16>,
    pub req_len: usize,
    pub res_len: usize,
    pub duration_ms: u64,
    pub content_type: Option<String>,
    pub tags: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsMessage {
    pub id: i64,
    pub exchange_id: i64,
    pub timestamp_ms: i64,
    pub direction: WsDirection,
    pub opcode: String, // "text" | "binary" | "ping" | "pong" | "close"
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeRule {
    pub include: bool,
    pub host_pattern: String,
    pub path_prefix: Option<String>,
}

impl ScopeRule {
    pub fn matches(&self, host: &str, path: &str) -> bool {
        let host_ok = if let Some(suffix) = self.host_pattern.strip_prefix("*.") {
            host == suffix || host.ends_with(&format!(".{suffix}"))
        } else if self.host_pattern == "*" {
            true
        } else {
            host.eq_ignore_ascii_case(&self.host_pattern)
        };
        if !host_ok {
            return false;
        }
        match &self.path_prefix {
            Some(prefix) => path.starts_with(prefix),
            None => true,
        }
    }
}

/// Evaluates an ordered list of scope rules. If no include rules exist, everything is in scope
/// unless matched by an exclude rule.
pub fn is_in_scope(rules: &[ScopeRule], host: &str, path: &str) -> bool {
    let has_includes = rules.iter().any(|r| r.include);
    let mut allowed = !has_includes;
    for r in rules {
        if r.matches(host, path) {
            allowed = r.include;
        }
    }
    allowed
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchTarget {
    RequestHeader,
    RequestBody,
    ResponseHeader,
    ResponseBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchReplaceRule {
    pub name: String,
    pub enabled: bool,
    pub target: MatchTarget,
    pub pattern: String,
    pub replacement: String,
}

/// A single HTTP cookie stored in a `SessionProfile` jar with byte-exact value fidelity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CookieEntry {
    pub name: String,
    /// Byte-exact cookie value (never URL-decoded, re-encoded, or stripped of quotes).
    pub value: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Absolute UTC expiration timestamp in milliseconds (`None` = session cookie).
    #[serde(default)]
    pub expires_ms: Option<i64>,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub same_site: Option<String>,
    /// Origin host that set this cookie (used for host-only cookies when `domain` is `None`).
    #[serde(default)]
    pub origin_host: Option<String>,
}

/// Named auth/session profile for multi-role replay, persistent cookie jars, and auth-matrix diffing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionProfile {
    pub name: String,
    pub description: Option<String>,
    /// Headers to set/overwrite (e.g., Authorization, Cookie, X-API-Key).
    pub set_headers: BTreeMap<String, String>,
    /// Header names (case-insensitive) to strip (e.g., Cookie, Authorization for unauth role).
    pub remove_headers: Vec<String>,
    /// Persistent named cookie jar entries (byte-exact values + domain/path/expiry/flags).
    #[serde(default)]
    pub cookies: Vec<CookieEntry>,
}

/// A saved multi-step request flow that can be replayed as one unit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedFlow {
    pub name: String,
    pub description: Option<String>,
    pub steps_json: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: i64,
    pub timestamp_ms: i64,
    pub exchange_id: Option<i64>,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub detail: String,
    pub host: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryFilter {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    pub content_type: Option<String>,
    pub path_contains: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(alias = "query")]
    pub search: Option<String>, // FTS5 or substring query
    pub tag: Option<String>,
    pub source: Option<String>,
    /// Filter by exact header name (case-insensitive) across request & response headers.
    #[serde(default)]
    pub header_name: Option<String>,
    /// Filter by substring in header value (paired with `header_name` or any header).
    #[serde(default)]
    pub header_value: Option<String>,
    /// Shorthand header filter: `"Set-Cookie: sid"` or `"Authorization: Bearer"`.
    #[serde(default)]
    pub header: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_rules_work() {
        let rules = vec![
            ScopeRule {
                include: true,
                host_pattern: "*.example.com".into(),
                path_prefix: Some("/api".into()),
            },
            ScopeRule {
                include: false,
                host_pattern: "static.example.com".into(),
                path_prefix: None,
            },
        ];
        assert!(is_in_scope(&rules, "api.example.com", "/api/v1/users"));
        assert!(is_in_scope(&rules, "example.com", "/api/health"));
        assert!(!is_in_scope(&rules, "api.example.com", "/home"));
        assert!(!is_in_scope(&rules, "static.example.com", "/api/v1"));
        assert!(!is_in_scope(&rules, "other.org", "/api/v1"));
    }
}
