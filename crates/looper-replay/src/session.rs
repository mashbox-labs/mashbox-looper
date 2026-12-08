use chrono::{DateTime, NaiveDateTime, Utc};
use looper_core::{CookieEntry, HeaderPair, HttpExchange, SessionProfile};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// A parsed HTTP `Set-Cookie` response header with byte-exact value fidelity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSetCookie {
    pub name: String,
    /// Byte-exact cookie value (never URL-decoded, re-encoded, or stripped of quotes).
    pub value: String,
    pub deleted: bool,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub expires_ms: Option<i64>,
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
}

/// Summary of session cookie mutations applied by a replay or redirect chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionUpdate {
    pub cookies_set: Vec<String>,
    pub cookies_removed: Vec<String>,
}

impl SessionUpdate {
    pub fn is_empty(&self) -> bool {
        self.cookies_set.is_empty() && self.cookies_removed.is_empty()
    }
}

/// Split a cookie header or `Set-Cookie` header on `;` WITHOUT splitting inside double quotes `"..."`.
/// Preserves byte-exact values containing `%`, `+`, quotes, and semicolons inside quotes.
fn split_cookie_segments_quote_aware(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = raw.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if b == b';' && !in_quotes {
            parts.push(&raw[start..i]);
            start = i + 1;
        }
    }
    if start <= raw.len() {
        parts.push(&raw[start..]);
    }
    parts
}

/// Parse a single `Set-Cookie` header value with full attribute fidelity and byte-exact value.
pub fn parse_set_cookie(raw: &str) -> Option<ParsedSetCookie> {
    let segments = split_cookie_segments_quote_aware(raw);
    let mut iter = segments.into_iter();
    let first = iter.next()?.trim();
    let (name_raw, value_raw) = first.split_once('=')?;
    let name = name_raw.trim();
    if name.is_empty() {
        return None;
    }
    // Preserve value byte-exact (only strip leading/trailing OWS per RFC 6265; keep quotes, %, +, ;).
    let value = value_raw.trim_matches(|c| c == ' ' || c == '\t').to_string();

    let mut deleted = false;
    let mut domain: Option<String> = None;
    let mut path: Option<String> = None;
    let mut expires_ms: Option<i64> = None;
    let mut has_max_age = false;
    let mut http_only = false;
    let mut secure = false;
    let mut same_site: Option<String> = None;

    let now_ms = Utc::now().timestamp_millis();

    for attr in iter {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        if attr.eq_ignore_ascii_case("httponly") {
            http_only = true;
            continue;
        }
        if attr.eq_ignore_ascii_case("secure") {
            secure = true;
            continue;
        }
        let Some((k_raw, v_raw)) = attr.split_once('=') else {
            continue;
        };
        let k = k_raw.trim();
        let v = v_raw.trim();
        if k.eq_ignore_ascii_case("max-age") {
            if let Ok(secs) = v.parse::<i64>() {
                has_max_age = true;
                if secs <= 0 {
                    deleted = true;
                    expires_ms = Some(0);
                } else {
                    expires_ms = Some(now_ms.saturating_add(secs.saturating_mul(1000)));
                }
            }
        } else if k.eq_ignore_ascii_case("expires") {
            if !has_max_age {
                if let Some(ts) = parse_http_date_ms(v) {
                    expires_ms = Some(ts);
                    if ts <= now_ms {
                        deleted = true;
                    }
                } else if v.contains("1970") || v.contains("1969") {
                    deleted = true;
                    expires_ms = Some(0);
                }
            }
        } else if k.eq_ignore_ascii_case("domain") {
            let cleaned = v.trim_start_matches('.').to_ascii_lowercase();
            if !cleaned.is_empty() {
                domain = Some(cleaned);
            }
        } else if k.eq_ignore_ascii_case("path") {
            if !v.is_empty() {
                path = Some(v.to_string());
            }
        } else if k.eq_ignore_ascii_case("samesite") && !v.is_empty() {
            same_site = Some(v.to_string());
        }
    }

    Some(ParsedSetCookie {
        name: name.to_string(),
        value,
        deleted,
        domain,
        path,
        expires_ms,
        http_only,
        secure,
        same_site,
    })
}

fn parse_http_date_ms(expires: &str) -> Option<i64> {
    let trimmed = expires.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = DateTime::parse_from_rfc2822(trimmed) {
        return Some(parsed.with_timezone(&Utc).timestamp_millis());
    }
    if let Ok(parsed) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(parsed.with_timezone(&Utc).timestamp_millis());
    }
    // RFC 6265 / IMF-fixdate / Netscape dates (also tolerant of mismatched weekday names)
    let without_day = match trimmed.split_once(',') {
        Some((_, rest)) => rest.trim(),
        None => trimmed,
    };
    let clean = without_day
        .trim_end_matches("GMT")
        .trim_end_matches("gmt")
        .trim_end_matches("UTC")
        .trim_end_matches("utc")
        .trim()
        .replace('-', " ");
    for fmt in [
        "%d %b %Y %H:%M:%S",
        "%d %B %Y %H:%M:%S",
        "%d %b %y %H:%M:%S",
        "%b %d %H:%M:%S %Y",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&clean, fmt) {
            return Some(naive.and_utc().timestamp_millis());
        }
    }
    None
}

/// Extract all valid `Set-Cookie` headers from an `HttpExchange`'s response headers.
pub fn extract_set_cookies(res_headers: &[HeaderPair]) -> Vec<ParsedSetCookie> {
    res_headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|h| parse_set_cookie(&h.value))
        .collect()
}

/// Returns true if a cookie set by `origin_host` with optional `cookie_domain` may be sent to `target_host`.
pub fn cookie_matches_host(
    cookie_domain: Option<&str>,
    origin_host: &str,
    target_host: &str,
) -> bool {
    let target = target_host.to_ascii_lowercase();
    match cookie_domain {
        None => {
            if origin_host.is_empty() {
                true
            } else {
                target == origin_host.to_ascii_lowercase()
            }
        }
        Some(dom) => {
            let d = dom.trim_start_matches('.').to_ascii_lowercase();
            if d.is_empty() {
                return false;
            }
            target == d || target.ends_with(&format!(".{d}"))
        }
    }
}

/// Returns true if `req_path` matches cookie `cookie_path` per RFC 6265 section 5.1.4.
pub fn cookie_matches_path(cookie_path: Option<&str>, req_path: &str) -> bool {
    let Some(cp) = cookie_path else {
        return true;
    };
    if cp.is_empty() || cp == "/" {
        return true;
    }
    if req_path == cp {
        return true;
    }
    if req_path.starts_with(cp) {
        return cp.ends_with('/') || req_path.as_bytes().get(cp.len()) == Some(&b'/');
    }
    false
}

/// Parse a `Cookie` request header into a `BTreeMap` preserving byte-exact values (quote-aware).
pub fn parse_cookie_header(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in split_cookie_segments_quote_aware(raw) {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                let val = v.trim_matches(|c| c == ' ' || c == '\t');
                map.insert(key.to_string(), val.to_string());
            }
        }
    }
    map
}

/// Format a cookie map as a byte-exact `Cookie` header string (`a=1; b=2`).
pub fn format_cookie_header(cookies: &BTreeMap<String, String>) -> String {
    cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Apply `Set-Cookie` updates onto a `BTreeMap<String, String>` cookie jar, returning what changed.
pub fn apply_set_cookies_to_map(
    jar: &mut BTreeMap<String, String>,
    set_cookies: &[ParsedSetCookie],
) -> SessionUpdate {
    let mut update = SessionUpdate::default();
    for sc in set_cookies {
        if sc.deleted {
            if jar.remove(&sc.name).is_some() && !update.cookies_removed.contains(&sc.name) {
                update.cookies_removed.push(sc.name.clone());
            }
            update.cookies_set.retain(|n| n != &sc.name);
        } else {
            let changed = jar.get(&sc.name).map(String::as_str) != Some(sc.value.as_str());
            jar.insert(sc.name.clone(), sc.value.clone());
            if changed && !update.cookies_set.contains(&sc.name) {
                update.cookies_set.push(sc.name.clone());
            }
            update.cookies_removed.retain(|n| n != &sc.name);
        }
    }
    update
}

/// Apply `(origin_host, ParsedSetCookie)` items onto a `SessionProfile`'s persistent cookie jar
/// (both `profile.cookies` with full metadata AND synced `profile.set_headers["Cookie"]`).
pub fn apply_set_cookies_to_profile_with_origin(
    profile: &mut SessionProfile,
    set_cookies: &[(String, ParsedSetCookie)],
) -> SessionUpdate {
    if set_cookies.is_empty() {
        return SessionUpdate::default();
    }

    let mut update = SessionUpdate::default();

    for (origin_host, sc) in set_cookies {
        let norm_domain = sc.domain.as_deref().map(|d| d.to_ascii_lowercase());
        let norm_path = sc.path.as_deref().unwrap_or("/");
        if sc.deleted {
            let before = profile.cookies.len();
            profile.cookies.retain(|c| {
                !(c.name == sc.name
                    && (norm_domain.is_none()
                        || c.domain.as_deref().map(str::to_ascii_lowercase) == norm_domain))
            });
            if profile.cookies.len() != before && !update.cookies_removed.contains(&sc.name) {
                update.cookies_removed.push(sc.name.clone());
            }
            update.cookies_set.retain(|n| n != &sc.name);
        } else {
            let mut replaced = false;
            let mut changed = true;
            for existing in &mut profile.cookies {
                let same_domain = existing.domain.as_deref().map(str::to_ascii_lowercase)
                    == norm_domain
                    || (existing.domain.is_none()
                        && norm_domain.is_none()
                        && existing.origin_host.as_deref().map(str::to_ascii_lowercase)
                            == Some(origin_host.to_ascii_lowercase()));
                let same_path = existing.path.as_deref().unwrap_or("/") == norm_path;
                if existing.name == sc.name && same_domain && same_path {
                    changed = existing.value != sc.value
                        || existing.expires_ms != sc.expires_ms
                        || existing.http_only != sc.http_only
                        || existing.secure != sc.secure;
                    existing.value = sc.value.clone();
                    existing.expires_ms = sc.expires_ms;
                    existing.http_only = sc.http_only;
                    existing.secure = sc.secure;
                    existing.same_site = sc.same_site.clone();
                    if existing.origin_host.is_none() && !origin_host.is_empty() {
                        existing.origin_host = Some(origin_host.clone());
                    }
                    replaced = true;
                    break;
                }
            }
            if !replaced {
                profile.cookies.push(CookieEntry {
                    name: sc.name.clone(),
                    value: sc.value.clone(),
                    domain: sc.domain.clone(),
                    path: sc.path.clone(),
                    expires_ms: sc.expires_ms,
                    http_only: sc.http_only,
                    secure: sc.secure,
                    same_site: sc.same_site.clone(),
                    origin_host: if origin_host.is_empty() {
                        None
                    } else {
                        Some(origin_host.clone())
                    },
                });
            }
            if changed && !update.cookies_set.contains(&sc.name) {
                update.cookies_set.push(sc.name.clone());
            }
            update.cookies_removed.retain(|n| n != &sc.name);
        }
    }

    // Also update legacy `set_headers["Cookie"]` if it was already populated or if cookies were removed
    let plain_sc: Vec<ParsedSetCookie> = set_cookies.iter().map(|(_, sc)| sc.clone()).collect();
    let existing_key = profile
        .set_headers
        .keys()
        .find(|k| k.eq_ignore_ascii_case("cookie"))
        .cloned();
    if let Some(old_k) = existing_key {
        let mut jar = profile
            .set_headers
            .get(&old_k)
            .map(|v| parse_cookie_header(v))
            .unwrap_or_default();
        let hdr_upd = apply_set_cookies_to_map(&mut jar, &plain_sc);
        for n in hdr_upd.cookies_set {
            if !update.cookies_set.contains(&n) {
                update.cookies_set.push(n);
            }
        }
        for n in hdr_upd.cookies_removed {
            if !update.cookies_removed.contains(&n) {
                update.cookies_removed.push(n);
            }
        }
        profile.set_headers.remove(&old_k);
        if !jar.is_empty() {
            profile
                .set_headers
                .insert("Cookie".to_string(), format_cookie_header(&jar));
        }
    }

    if !profile.cookies.is_empty() {
        profile
            .remove_headers
            .retain(|h| !h.eq_ignore_ascii_case("cookie"));
    }

    update
}

/// Convenience wrapper when origin host is empty/unknown.
pub fn apply_set_cookies_to_profile(
    profile: &mut SessionProfile,
    set_cookies: &[ParsedSetCookie],
) -> SessionUpdate {
    let paired: Vec<(String, ParsedSetCookie)> = set_cookies
        .iter()
        .map(|sc| (String::new(), sc.clone()))
        .collect();
    apply_set_cookies_to_profile_with_origin(profile, &paired)
}

/// Merge `Set-Cookie` headers into a request header list (filtering by `origin_host` -> `target_host` + `target_path` + `is_https`).
pub fn apply_set_cookies_to_headers(
    headers: &mut Vec<HeaderPair>,
    set_cookies: &[(String, ParsedSetCookie)],
    target_host: &str,
    target_path: &str,
    is_https: bool,
) -> SessionUpdate {
    let mut jar = BTreeMap::new();
    for h in headers.iter().filter(|h| h.name.eq_ignore_ascii_case("cookie")) {
        for (k, v) in parse_cookie_header(&h.value) {
            jar.insert(k, v);
        }
    }

    let matching: Vec<ParsedSetCookie> = set_cookies
        .iter()
        .filter(|(origin, sc)| {
            cookie_matches_host(sc.domain.as_deref(), origin, target_host)
                && cookie_matches_path(sc.path.as_deref(), target_path)
                && (!sc.secure || is_https)
        })
        .map(|(_, sc)| sc.clone())
        .collect();

    let update = apply_set_cookies_to_map(&mut jar, &matching);

    headers.retain(|h| !h.name.eq_ignore_ascii_case("cookie"));
    if !jar.is_empty() {
        headers.push(HeaderPair::new("Cookie", format_cookie_header(&jar)));
    }

    update
}

/// Inspect a `SessionProfile`'s cookie jar + header/cookie JWT expiry status.
pub fn inspect_profile_session(profile: &SessionProfile) -> Value {
    let now_ms = Utc::now().timestamp_millis();
    let mut cookies_out = Vec::new();
    let mut expired_cookies = Vec::new();
    let mut expiring_soon = Vec::new();

    for c in &profile.cookies {
        let expires_in_sec = c.expires_ms.map(|ts| (ts - now_ms) / 1000);
        let expired = expires_in_sec.map(|s| s <= 0).unwrap_or(false);
        let soon = expires_in_sec
            .map(|s| s > 0 && s <= 300)
            .unwrap_or(false);
        if expired {
            expired_cookies.push(c.name.clone());
        } else if soon {
            expiring_soon.push(c.name.clone());
        }
        let expires_at = c
            .expires_ms
            .and_then(DateTime::from_timestamp_millis)
            .map(|d| d.to_rfc3339());
        let value_preview = if c.value.len() > 48 {
            format!("{}...({}B)", &c.value[..48], c.value.len())
        } else {
            c.value.clone()
        };
        cookies_out.push(json!({
            "name": c.name,
            "value_preview": value_preview,
            "value_len": c.value.len(),
            "domain": c.domain,
            "origin_host": c.origin_host,
            "path": c.path.as_deref().unwrap_or("/"),
            "expires_at": expires_at,
            "expires_in_seconds": expires_in_sec,
            "expired": expired,
            "expiring_soon": soon,
            "http_only": c.http_only,
            "secure": c.secure,
            "same_site": c.same_site,
        }));
    }

    // Also inspect any legacy `set_headers["Cookie"]` entries not in `profile.cookies`
    if let Some((_, raw_cookie)) = profile
        .set_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
    {
        for (k, v) in parse_cookie_header(raw_cookie) {
            if profile.cookies.iter().any(|c| c.name == k) {
                continue;
            }
            let value_preview = if v.len() > 48 {
                format!("{}...({}B)", &v[..48], v.len())
            } else {
                v.clone()
            };
            cookies_out.push(json!({
                "name": k,
                "value_preview": value_preview,
                "value_len": v.len(),
                "domain": Value::Null,
                "origin_host": Value::Null,
                "path": "/",
                "expires_at": Value::Null,
                "expires_in_seconds": Value::Null,
                "expired": false,
                "expiring_soon": false,
                "http_only": false,
                "secure": false,
                "same_site": Value::Null,
                "source": "header",
            }));
        }
    }

    // Check JWT `exp` claims in set_headers (Authorization, etc.) and cookie values
    let mut jwt_checks = Vec::new();
    let now_sec = Utc::now().timestamp();
    for (k, v) in &profile.set_headers {
        if let Some(exp) = extract_jwt_exp_from_str(v) {
            let rem = exp - now_sec;
            jwt_checks.push(json!({
                "source": format!("header:{k}"),
                "exp": exp,
                "expires_at": DateTime::from_timestamp(exp, 0).map(|d| d.to_rfc3339()),
                "expires_in_seconds": rem,
                "expired": rem <= 0,
                "expiring_soon": rem > 0 && rem <= 300,
            }));
        }
    }
    for c in &profile.cookies {
        if let Some(exp) = extract_jwt_exp_from_str(&c.value) {
            let rem = exp - now_sec;
            jwt_checks.push(json!({
                "source": format!("cookie:{}", c.name),
                "exp": exp,
                "expires_at": DateTime::from_timestamp(exp, 0).map(|d| d.to_rfc3339()),
                "expires_in_seconds": rem,
                "expired": rem <= 0,
                "expiring_soon": rem > 0 && rem <= 300,
            }));
        }
    }

    let any_expired = !expired_cookies.is_empty()
        || jwt_checks
            .iter()
            .any(|j| j.get("expired").and_then(Value::as_bool) == Some(true));
    let any_expiring_soon = !expiring_soon.is_empty()
        || jwt_checks
            .iter()
            .any(|j| j.get("expiring_soon").and_then(Value::as_bool) == Some(true));

    json!({
        "profile": profile.name,
        "cookie_count": cookies_out.len(),
        "cookies": cookies_out,
        "headers": profile.set_headers.keys().collect::<Vec<_>>(),
        "strip_headers": profile.remove_headers,
        "expired_cookies": expired_cookies,
        "expiring_soon_cookies": expiring_soon,
        "jwt_expiry": jwt_checks,
        "stale": any_expired,
        "expiring_soon": any_expiring_soon,
    })
}

fn extract_jwt_exp_from_str(s: &str) -> Option<i64> {
    use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
    use base64::engine::DecodePaddingMode;
    use base64::{alphabet, Engine};

    let cleaned = s
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| s.trim().strip_prefix("bearer "))
        .unwrap_or(s.trim());
    let mut parts = cleaned.split('.');
    let _h = parts.next()?;
    let p = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() || p.len() < 4 {
        return None;
    }
    let engine = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let bytes = engine.decode(p.trim_end_matches('=')).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.get("exp").and_then(Value::as_i64)
}

/// Import cookies or a full profile from flexible formats:
/// 1) Exported Looper profile JSON (`{set_headers, remove_headers, cookies}`)
/// 2) Browser cookie array JSON (Playwright / Chrome / Cookie-Editor format)
/// 3) Netscape `cookies.txt` text
/// 4) Raw `Cookie: k=v; ...` header string
pub fn import_profile_payload(
    name: String,
    raw: &Value,
) -> std::result::Result<SessionProfile, String> {
    // Case A: String input (could be JSON string, Netscape cookies.txt, or Cookie header)
    if let Some(s) = raw.as_str() {
        let trimmed = s.trim();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(parsed_json) = serde_json::from_str::<Value>(trimmed) {
                return import_profile_payload(name, &parsed_json);
            }
        }
        // Check Netscape cookies.txt (tab-separated >= 7 columns on non-comment lines)
        let mut netscape_cookies = Vec::new();
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() || (l.starts_with('#') && !l.starts_with("#HttpOnly_")) {
                continue;
            }
            let (http_only, rest) = match l.strip_prefix("#HttpOnly_") {
                Some(r) => (true, r),
                None => (false, l),
            };
            let cols: Vec<&str> = rest.split('\t').collect();
            if cols.len() >= 7 {
                let dom = cols[0].trim_start_matches('.').to_ascii_lowercase();
                let path = cols[2].to_string();
                let secure = cols[3].eq_ignore_ascii_case("true");
                let exp_sec = cols[4].parse::<i64>().unwrap_or(0);
                let expires_ms = if exp_sec > 0 {
                    Some(exp_sec.saturating_mul(1000))
                } else {
                    None
                };
                let cname = cols[5].to_string();
                let cval = cols[6].to_string();
                if !cname.is_empty() {
                    netscape_cookies.push(CookieEntry {
                        name: cname,
                        value: cval,
                        domain: if dom.is_empty() { None } else { Some(dom) },
                        path: if path.is_empty() { None } else { Some(path) },
                        expires_ms,
                        http_only,
                        secure,
                        same_site: None,
                        origin_host: None,
                    });
                }
            }
        }
        if !netscape_cookies.is_empty() {
            return Ok(SessionProfile {
                name,
                description: Some("Imported from Netscape cookies.txt".to_string()),
                set_headers: BTreeMap::new(),
                remove_headers: Vec::new(),
                cookies: netscape_cookies,
            });
        }
        // Fallback: raw `Cookie: ...` header string
        let header_val = trimmed
            .strip_prefix("Cookie:")
            .or_else(|| trimmed.strip_prefix("cookie:"))
            .unwrap_or(trimmed)
            .trim();
        let jar = parse_cookie_header(header_val);
        if jar.is_empty() {
            return Err("no cookies found in input string".to_string());
        }
        let cookies = jar
            .into_iter()
            .map(|(k, v)| CookieEntry {
                name: k,
                value: v,
                domain: None,
                path: Some("/".to_string()),
                expires_ms: None,
                http_only: false,
                secure: false,
                same_site: None,
                origin_host: None,
            })
            .collect();
        return Ok(SessionProfile {
            name,
            description: Some("Imported from raw Cookie header".to_string()),
            set_headers: BTreeMap::new(),
            remove_headers: Vec::new(),
            cookies,
        });
    }

    // Case B: JSON array of browser cookies (Playwright / Chrome / Cookie-Editor)
    if let Some(arr) = raw.as_array() {
        let cookies = parse_browser_cookie_array(arr)?;
        return Ok(SessionProfile {
            name,
            description: Some(format!("Imported {} browser cookies", cookies.len())),
            set_headers: BTreeMap::new(),
            remove_headers: Vec::new(),
            cookies,
        });
    }

    // Case C: JSON object (either exported Looper profile or `{cookies: [...]}` wrapper)
    if let Some(obj) = raw.as_object() {
        let mut set_headers = BTreeMap::new();
        if let Some(sh) = obj
            .get("set_headers")
            .or_else(|| obj.get("headers"))
            .and_then(Value::as_object)
        {
            for (k, v) in sh {
                if let Some(sv) = v.as_str() {
                    set_headers.insert(k.clone(), sv.to_string());
                }
            }
        }
        let mut remove_headers = Vec::new();
        if let Some(rh) = obj
            .get("remove_headers")
            .or_else(|| obj.get("strip_headers"))
            .and_then(Value::as_array)
        {
            for item in rh {
                if let Some(s) = item.as_str() {
                    remove_headers.push(s.to_string());
                }
            }
        }
        let mut cookies = Vec::new();
        if let Some(cval) = obj.get("cookies") {
            if let Some(arr) = cval.as_array() {
                cookies = parse_browser_cookie_array(arr)?;
            } else if let Some(cmap) = cval.as_object() {
                for (k, v) in cmap {
                    if let Some(sv) = v.as_str() {
                        cookies.push(CookieEntry {
                            name: k.clone(),
                            value: sv.to_string(),
                            domain: None,
                            path: Some("/".to_string()),
                            expires_ms: None,
                            http_only: false,
                            secure: false,
                            same_site: None,
                            origin_host: None,
                        });
                    }
                }
            }
        }
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| Some("Imported profile".to_string()));
        return Ok(SessionProfile {
            name,
            description,
            set_headers,
            remove_headers,
            cookies,
        });
    }

    Err("unsupported profile_import payload format".to_string())
}

fn parse_browser_cookie_array(arr: &[Value]) -> std::result::Result<Vec<CookieEntry>, String> {
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(cname) = obj.get("name").and_then(Value::as_str) else {
            continue;
        };
        if cname.is_empty() {
            continue;
        }
        let cval = obj
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let domain = obj
            .get("domain")
            .and_then(Value::as_str)
            .map(|d| d.trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        let expires_ms = if let Some(ms) = obj.get("expires_ms").and_then(Value::as_i64) {
            Some(ms)
        } else if let Some(exp) = obj
            .get("expires")
            .or_else(|| obj.get("expirationDate"))
            .and_then(Value::as_f64)
        {
            if exp > 0.0 {
                // Playwright/Chrome `expires` / `expirationDate` is Unix seconds (float); > 1e12 is already ms
                if exp > 1e12 {
                    Some(exp as i64)
                } else {
                    Some((exp * 1000.0) as i64)
                }
            } else {
                None
            }
        } else {
            None
        };
        let http_only = obj
            .get("http_only")
            .or_else(|| obj.get("httpOnly"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let secure = obj.get("secure").and_then(Value::as_bool).unwrap_or(false);
        let same_site = obj
            .get("same_site")
            .or_else(|| obj.get("sameSite"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let origin_host = obj
            .get("origin_host")
            .and_then(Value::as_str)
            .map(str::to_string);

        out.push(CookieEntry {
            name: cname.to_string(),
            value: cval,
            domain,
            path,
            expires_ms,
            http_only,
            secure,
            same_site,
            origin_host,
        });
    }
    Ok(out)
}

fn is_auth_or_csrf_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-session-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "csrf-token"
            | "x-requested-with"
    ) || (lower.starts_with("x-")
        && (lower.contains("auth")
            || lower.contains("token")
            || lower.contains("csrf")
            || lower.contains("xsrf")
            || lower.contains("session")))
}

/// Build a `SessionProfile` from an existing captured/replayed `HttpExchange`,
/// pulling request auth/CSRF headers and merging request `Cookie` + response `Set-Cookie` headers
/// into the structured `cookies` jar with byte-exact fidelity.
pub fn extract_auth_profile_from_exchange(
    exchange: &HttpExchange,
    name: impl Into<String>,
) -> SessionProfile {
    let mut set_headers = BTreeMap::new();
    let mut cookies: Vec<CookieEntry> = Vec::new();

    for h in &exchange.req_headers {
        if h.name.eq_ignore_ascii_case("cookie") {
            for (k, v) in parse_cookie_header(&h.value) {
                cookies.push(CookieEntry {
                    name: k,
                    value: v,
                    domain: None,
                    path: Some("/".to_string()),
                    expires_ms: None,
                    http_only: false,
                    secure: exchange.scheme.eq_ignore_ascii_case("https"),
                    same_site: None,
                    origin_host: Some(exchange.host.clone()),
                });
            }
        } else if is_auth_or_csrf_header(&h.name) {
            set_headers.insert(h.name.clone(), h.value.clone());
        }
    }

    let mut profile = SessionProfile {
        name: name.into(),
        description: Some(format!(
            "Extracted from exchange #{} ({} {})",
            exchange.id, exchange.method, exchange.path
        )),
        set_headers,
        remove_headers: Vec::new(),
        cookies,
    };

    let res_cookies: Vec<(String, ParsedSetCookie)> = extract_set_cookies(&exchange.res_headers)
        .into_iter()
        .map(|sc| (exchange.host.clone(), sc))
        .collect();
    if !res_cookies.is_empty() {
        apply_set_cookies_to_profile_with_origin(&mut profile, &res_cookies);
    }

    profile
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_set_cookie_byte_exact_with_special_chars_and_quotes() {
        // Values with %, +, ; inside quotes, and quotes must stay byte-exact!
        let sc = parse_set_cookie(
            r#"tok="a%2Bb+c;d=e"; Path=/api; HttpOnly; Secure; SameSite=Lax; Domain=.Example.COM"#,
        )
        .expect("should parse");
        assert_eq!(sc.name, "tok");
        assert_eq!(sc.value, r#""a%2Bb+c;d=e""#);
        assert_eq!(sc.path.as_deref(), Some("/api"));
        assert_eq!(sc.domain.as_deref(), Some("example.com"));
        assert!(sc.http_only);
        assert!(sc.secure);
        assert_eq!(sc.same_site.as_deref(), Some("Lax"));
        assert!(!sc.deleted);

        let del_max_age =
            parse_set_cookie("sid=; Path=/; Max-Age=0").expect("should parse deletion");
        assert!(del_max_age.deleted);

        let del_expires =
            parse_set_cookie("sid=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/")
                .expect("should parse expires");
        assert!(del_expires.deleted);
    }

    #[test]
    fn merges_and_removes_cookies_on_profile_jar() {
        let mut set_headers = BTreeMap::new();
        set_headers.insert("Authorization".to_string(), "Bearer tok".to_string());
        let mut prof = SessionProfile {
            name: "u1".to_string(),
            description: None,
            set_headers,
            remove_headers: vec!["Cookie".to_string()],
            cookies: vec![
                CookieEntry {
                    name: "a".to_string(),
                    value: "1".to_string(),
                    domain: None,
                    path: Some("/".to_string()),
                    expires_ms: None,
                    http_only: false,
                    secure: false,
                    same_site: None,
                    origin_host: Some("api.example.com".to_string()),
                },
                CookieEntry {
                    name: "sid".to_string(),
                    value: "old%2B1".to_string(),
                    domain: None,
                    path: Some("/".to_string()),
                    expires_ms: None,
                    http_only: true,
                    secure: true,
                    same_site: None,
                    origin_host: Some("api.example.com".to_string()),
                },
            ],
        };

        let incoming = vec![
            (
                "api.example.com".to_string(),
                parse_set_cookie("sid=new%2Bval+2; Path=/; HttpOnly").unwrap(),
            ),
            (
                "api.example.com".to_string(),
                parse_set_cookie("XSRF-TOKEN=xyz; Path=/").unwrap(),
            ),
            (
                "api.example.com".to_string(),
                parse_set_cookie("a=; Max-Age=0").unwrap(),
            ),
        ];

        let upd = apply_set_cookies_to_profile_with_origin(&mut prof, &incoming);
        assert_eq!(upd.cookies_set, vec!["sid", "XSRF-TOKEN"]);
        assert_eq!(upd.cookies_removed, vec!["a"]);
        assert_eq!(prof.cookies.len(), 2);
        let sid = prof.cookies.iter().find(|c| c.name == "sid").unwrap();
        assert_eq!(sid.value, "new%2Bval+2");
        assert!(prof.remove_headers.is_empty());
    }

    #[test]
    fn imports_browser_cookies_and_netscape_format() {
        let pw = json!([
            {"name": "sid", "value": "a%2Bb+c", "domain": ".app.example.com", "path": "/", "expires": 4102444800.0, "httpOnly": true, "secure": true, "sameSite": "Lax"}
        ]);
        let p = import_profile_payload("browser".to_string(), &pw).unwrap();
        assert_eq!(p.cookies.len(), 1);
        assert_eq!(p.cookies[0].value, "a%2Bb+c");
        assert_eq!(p.cookies[0].domain.as_deref(), Some("app.example.com"));
        assert!(p.cookies[0].http_only);

        let netscape = Value::String(
            "# Netscape HTTP Cookie File\n#HttpOnly_.example.com\tTRUE\t/\tTRUE\t4102444800\tsess\tfoo+bar%3D\n"
                .to_string(),
        );
        let p2 = import_profile_payload("net".to_string(), &netscape).unwrap();
        assert_eq!(p2.cookies.len(), 1);
        assert_eq!(p2.cookies[0].name, "sess");
        assert_eq!(p2.cookies[0].value, "foo+bar%3D");
        assert!(p2.cookies[0].http_only);

        // Expires= HTTP-date parsing (RFC 7231 / Netscape dash-date / mismatched weekday tolerance)
        let exp1 = parse_set_cookie("tok=v1; Path=/; Expires=Wed, 21 Oct 2035 07:28:00 GMT").unwrap();
        assert!(exp1.expires_ms.is_some());
        let exp2 = parse_set_cookie("tok=v2; Path=/; Expires=Thu, 01-Jan-1970 00:00:00 GMT").unwrap();
        assert!(exp2.deleted);
    }
}
