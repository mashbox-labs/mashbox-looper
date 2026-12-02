use looper_core::{HeaderPair, MatchReplaceRule, MatchTarget};
use regex::Regex;
use tracing::warn;

pub fn apply_header_rules(
    headers: &mut Vec<HeaderPair>,
    rules: &[MatchReplaceRule],
    target: MatchTarget,
) {
    for rule in rules {
        if !rule.enabled || rule.target != target {
            continue;
        }
        let re = match Regex::new(&rule.pattern) {
            Ok(re) => re,
            Err(e) => {
                warn!(rule = %rule.name, error = %e, "skipping invalid match-replace regex");
                continue;
            }
        };

        let mut updated = Vec::with_capacity(headers.len());
        for header in headers.drain(..) {
            let line = format!("{}: {}", header.name, header.value);
            if re.is_match(&line) {
                let replaced = re.replace_all(&line, rule.replacement.as_str());
                let trimmed = replaced.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some((name, value)) = trimmed.split_once(':') {
                    updated.push(HeaderPair::new(name.trim(), value.trim()));
                } else {
                    updated.push(header);
                }
            } else {
                updated.push(header);
            }
        }
        *headers = updated;
    }
}

pub fn apply_body_rules(body: &mut Vec<u8>, rules: &[MatchReplaceRule], target: MatchTarget) {
    let mut active_rules = Vec::new();
    for rule in rules {
        if !rule.enabled || rule.target != target {
            continue;
        }
        match Regex::new(&rule.pattern) {
            Ok(re) => active_rules.push((re, rule.replacement.as_str())),
            Err(e) => {
                warn!(rule = %rule.name, error = %e, "skipping invalid match-replace regex");
            }
        }
    }

    if active_rules.is_empty() || body.is_empty() {
        return;
    }

    let Ok(mut text) = String::from_utf8(body.clone()) else {
        return;
    };

    let mut changed = false;
    for (re, replacement) in active_rules {
        if re.is_match(&text) {
            text = re.replace_all(&text, replacement).into_owned();
            changed = true;
        }
    }

    if changed {
        *body = text.into_bytes();
    }
}
