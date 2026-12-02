use crate::client::{apply_session_profile, ReplayClient};
use looper_core::{HttpExchange, LooperError, Result, SessionProfile};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Strategy for extracting a fresh token from a refresh response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenExtractor {
    /// Dot-path into a JSON response body (e.g. `$.access_token` or `data.auth.token`).
    JsonPath(String),
    /// Extract from a response header (case-insensitive, e.g. `X-CSRF-Token` or `Set-Cookie`).
    Header(String),
    /// Extract the first capture group (or full match if no capture group) from the response body.
    Regex(String),
}

/// Rule describing how to refresh a session token and inject it into a `SessionProfile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenChainRule {
    pub name: String,
    pub refresh_exchange: HttpExchange,
    pub extractor: TokenExtractor,
    pub target_header: String,
    pub value_prefix: Option<String>,
}

/// Extract a token string from an `HttpExchange` response using the given `TokenExtractor`.
pub fn extract_token(exchange: &HttpExchange, extractor: &TokenExtractor) -> Result<String> {
    match extractor {
        TokenExtractor::JsonPath(path) => extract_json_path(&exchange.res_body, path),
        TokenExtractor::Header(name) => {
            exchange
                .res_header(name)
                .map(str::to_string)
                .ok_or_else(|| {
                    LooperError::Replay(format!(
                        "response header '{name}' not found for token extraction"
                    ))
                })
        }
        TokenExtractor::Regex(pattern) => {
            let re = Regex::new(pattern)?;
            let body = String::from_utf8_lossy(&exchange.res_body);
            let caps = re.captures(&body).ok_or_else(|| {
                LooperError::Replay(format!(
                    "regex '{pattern}' did not match response body during token extraction"
                ))
            })?;
            let matched = caps.get(1).or_else(|| caps.get(0)).ok_or_else(|| {
                LooperError::Replay(format!(
                    "regex '{pattern}' matched but produced no capture group"
                ))
            })?;
            Ok(matched.as_str().to_string())
        }
    }
}

/// Execute `rule.refresh_exchange`, extract a fresh token, and return an updated
/// `SessionProfile` with `rule.target_header` set to `value_prefix + token` alongside
/// the raw extracted token.
pub async fn run_token_chain(
    client: &ReplayClient,
    rule: &TokenChainRule,
    profile: &SessionProfile,
) -> Result<(SessionProfile, String)> {
    let refresh_req = apply_session_profile(&rule.refresh_exchange, profile);
    let response = client.replay_exchange(&refresh_req).await?;
    let token = extract_token(&response, &rule.extractor)?;

    let header_value = match &rule.value_prefix {
        Some(prefix) => format!("{prefix}{token}"),
        None => token.clone(),
    };

    let mut updated = profile.clone();
    updated
        .remove_headers
        .retain(|h| !h.eq_ignore_ascii_case(&rule.target_header));
    let existing_keys: Vec<String> = updated
        .set_headers
        .keys()
        .filter(|k| k.eq_ignore_ascii_case(&rule.target_header))
        .cloned()
        .collect();
    for key in existing_keys {
        updated.set_headers.remove(&key);
    }
    updated
        .set_headers
        .insert(rule.target_header.clone(), header_value);

    Ok((updated, token))
}

fn extract_json_path(body: &[u8], path: &str) -> Result<String> {
    let root: Value = serde_json::from_slice(body)?;
    let trimmed = path.trim();
    let trimmed = trimmed
        .strip_prefix("$.")
        .or_else(|| trimmed.strip_prefix('$'))
        .unwrap_or(trimmed);

    if trimmed.is_empty() {
        return value_to_token(&root, path);
    }

    let mut current = &root;
    for raw_segment in trimmed.split('.') {
        if raw_segment.is_empty() {
            continue;
        }
        if let Some(bracket_start) = raw_segment.find('[') {
            let key = &raw_segment[..bracket_start];
            if !key.is_empty() {
                current = current.get(key).ok_or_else(|| {
                    LooperError::Replay(format!("JSON path '{path}' missing key '{key}'"))
                })?;
            }
            let mut rest = &raw_segment[bracket_start..];
            while let Some(after_open) = rest.strip_prefix('[') {
                let close = after_open.find(']').ok_or_else(|| {
                    LooperError::InvalidInput(format!("unclosed '[' in JSON path '{path}'"))
                })?;
                let idx_str = &after_open[..close];
                let idx: usize = idx_str.parse().map_err(|_| {
                    LooperError::InvalidInput(format!(
                        "invalid array index '{idx_str}' in JSON path '{path}'"
                    ))
                })?;
                current = current.get(idx).ok_or_else(|| {
                    LooperError::Replay(format!(
                        "JSON path '{path}' array index {idx} out of bounds"
                    ))
                })?;
                rest = &after_open[close + 1..];
            }
        } else if let Some(next) = current.get(raw_segment) {
            current = next;
        } else if let Ok(idx) = raw_segment.parse::<usize>() {
            current = current.get(idx).ok_or_else(|| {
                LooperError::Replay(format!(
                    "JSON path '{path}' missing key/index '{raw_segment}'"
                ))
            })?;
        } else {
            return Err(LooperError::Replay(format!(
                "JSON path '{path}' missing key '{raw_segment}'"
            )));
        }
    }

    value_to_token(current, path)
}

fn value_to_token(value: &Value, path: &str) -> Result<String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(LooperError::Replay(format!(
            "JSON path '{path}' resolved to non-scalar value"
        ))),
    }
}
