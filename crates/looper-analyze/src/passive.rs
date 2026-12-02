use crate::decode::{decompress_body, find_jwts_in_exchange};
use chrono::Utc;
use looper_core::{Finding, HttpExchange, Severity};
use regex::Regex;
use std::sync::OnceLock;

fn make_finding(
    ex: &HttpExchange,
    title: impl Into<String>,
    category: impl Into<String>,
    severity: Severity,
    detail: impl Into<String>,
) -> Finding {
    let ts = if ex.timestamp_ms > 0 {
        ex.timestamp_ms
    } else {
        Utc::now().timestamp_millis()
    };
    Finding {
        id: 0,
        timestamp_ms: ts,
        exchange_id: Some(ex.id),
        title: title.into(),
        category: category.into(),
        severity,
        detail: detail.into(),
        host: Some(ex.host.clone()),
        path: Some(ex.path.clone()),
    }
}

fn check_cors(ex: &HttpExchange, findings: &mut Vec<Finding>) {
    let Some(acao) = ex.res_header("access-control-allow-origin") else {
        return;
    };
    let acao_trimmed = acao.trim();
    let creds_true = ex
        .res_header("access-control-allow-credentials")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if acao_trimmed == "*" && creds_true {
        findings.push(make_finding(
            ex,
            "Permissive CORS: wildcard origin with credentials",
            "cors",
            Severity::High,
            "Response sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
        ));
        return;
    }

    if let Some(req_origin) = ex
        .req_header("origin")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if acao_trimmed.eq_ignore_ascii_case(req_origin) {
            let severity = if creds_true {
                Severity::High
            } else {
                Severity::Low
            };
            let detail = if creds_true {
                format!(
                    "Response reflects request Origin '{req_origin}' in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true."
                )
            } else {
                format!(
                    "Response reflects request Origin '{req_origin}' in Access-Control-Allow-Origin."
                )
            };
            findings.push(make_finding(
                ex,
                "Reflected CORS Access-Control-Allow-Origin",
                "cors",
                severity,
                detail,
            ));
        }
    }
}

fn check_security_headers(ex: &HttpExchange, findings: &mut Vec<Finding>) {
    if ex.status.is_none() {
        return;
    }

    let ct = ex
        .content_type
        .as_deref()
        .or_else(|| ex.res_header("content-type"))
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_html = ct.contains("text/html") || ct.contains("application/xhtml");
    let is_api = ct.contains("application/json")
        || ct.contains("application/graphql")
        || ct.contains("+json");

    if !is_html && !is_api {
        return;
    }

    let mut missing = Vec::new();
    if ex.scheme.eq_ignore_ascii_case("https")
        && ex.res_header("strict-transport-security").is_none()
    {
        missing.push("Strict-Transport-Security");
    }
    if ex.res_header("x-content-type-options").is_none() {
        missing.push("X-Content-Type-Options");
    }
    if is_html {
        if ex.res_header("content-security-policy").is_none() {
            missing.push("Content-Security-Policy");
        }
        if ex.res_header("x-frame-options").is_none() {
            missing.push("X-Frame-Options");
        }
    }

    if !missing.is_empty() {
        findings.push(make_finding(
            ex,
            "Missing security headers",
            "security_headers",
            Severity::Low,
            format!(
                "Response is missing security headers: {}",
                missing.join(", ")
            ),
        ));
    }
}

fn check_cookies(ex: &HttpExchange, findings: &mut Vec<Finding>) {
    for raw_cookie in ex.res_headers_all("set-cookie") {
        let mut parts = raw_cookie.split(';');
        let first = parts.next().unwrap_or("").trim();
        let cookie_name = first
            .split_once('=')
            .map(|(k, _)| k.trim())
            .filter(|k| !k.is_empty())
            .unwrap_or("<unnamed>");

        let mut has_httponly = false;
        let mut has_secure = false;
        let mut has_samesite = false;

        for attr in parts {
            let trimmed = attr.trim().to_ascii_lowercase();
            if trimmed == "httponly" {
                has_httponly = true;
            } else if trimmed == "secure" {
                has_secure = true;
            } else if trimmed.starts_with("samesite=") {
                has_samesite = true;
            }
        }

        let mut missing = Vec::new();
        if !has_httponly {
            missing.push("HttpOnly");
        }
        if !has_secure {
            missing.push("Secure");
        }
        if !has_samesite {
            missing.push("SameSite");
        }

        if !missing.is_empty() {
            findings.push(make_finding(
                ex,
                format!("Cookie '{cookie_name}' missing security flags"),
                "cookie_flags",
                Severity::Low,
                format!(
                    "Set-Cookie for '{cookie_name}' is missing: {}",
                    missing.join(", ")
                ),
            ));
        }
    }
}

fn version_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d+\.\d+").expect("valid version regex"))
}

fn stack_trace_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(Traceback \(most recent call last\)|stack backtrace:|Exception in thread|SQLSTATE\[|Fatal error:|at [^\s]+\.(?:js|ts|java|cs|py|rb|php):\d+|panicked at )",
        )
        .expect("valid stack trace regex")
    })
}

fn check_info_disclosure(ex: &HttpExchange, findings: &mut Vec<Finding>) {
    if let Some(server) = ex.res_header("server") {
        if version_regex().is_match(server) {
            findings.push(make_finding(
                ex,
                "Verbose Server header",
                "info_disclosure",
                Severity::Info,
                format!("Response exposes versioned Server header: '{server}'"),
            ));
        }
    }

    if let Some(powered_by) = ex.res_header("x-powered-by") {
        if !powered_by.trim().is_empty() {
            findings.push(make_finding(
                ex,
                "Verbose X-Powered-By header",
                "info_disclosure",
                Severity::Info,
                format!("Response exposes X-Powered-By header: '{powered_by}'"),
            ));
        }
    }

    if let Some(status) = ex.status {
        if status >= 500 && !ex.res_body.is_empty() {
            let body_bytes = decompress_body(&ex.res_body, ex.res_header("content-encoding"));
            let body_text = String::from_utf8_lossy(&body_bytes);
            if let Some(m) = stack_trace_regex().find(&body_text) {
                findings.push(make_finding(
                    ex,
                    "Possible stack trace or debug info in 5xx response",
                    "info_disclosure",
                    Severity::Medium,
                    format!(
                        "HTTP {status} response body matched error/stack-trace pattern: '{}'",
                        m.as_str()
                    ),
                ));
            }
        }
    }
}

fn check_jwts(ex: &HttpExchange, findings: &mut Vec<Finding>) {
    let jwts = find_jwts_in_exchange(ex);
    for jwt in jwts {
        let src = jwt.source.as_deref().unwrap_or("exchange");
        if jwt
            .alg
            .as_deref()
            .map(|a| a.eq_ignore_ascii_case("none"))
            .unwrap_or(false)
        {
            findings.push(make_finding(
                ex,
                "JWT uses insecure 'none' algorithm",
                "jwt",
                Severity::High,
                format!("JWT found in {src} specifies alg=none."),
            ));
        }
        if jwt.exp.is_none() {
            findings.push(make_finding(
                ex,
                "JWT missing 'exp' claim",
                "jwt",
                Severity::Low,
                format!("JWT found in {src} has no 'exp' expiration claim."),
            ));
        }
    }
}

/// Runs passive, defensive-only traffic analysis checks on a single `HttpExchange`.
pub fn analyze_exchange(ex: &HttpExchange) -> Vec<Finding> {
    let mut findings = Vec::new();
    check_cors(ex, &mut findings);
    check_security_headers(ex, &mut findings);
    check_cookies(ex, &mut findings);
    check_info_disclosure(ex, &mut findings);
    check_jwts(ex, &mut findings);
    findings
}
