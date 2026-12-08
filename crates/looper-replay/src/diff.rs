use looper_core::{HeaderPair, HttpExchange};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Default maximum number of changed lines included in a compact text diff summary.
pub const DEFAULT_MAX_TEXT_DIFF_LINES: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderChange {
    pub name: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderDiff {
    pub added: Vec<HeaderPair>,
    pub removed: Vec<HeaderPair>,
    pub changed: Vec<HeaderChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonChange {
    pub path: String,
    pub before: Value,
    pub after: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct JsonDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<JsonChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextDiffLine {
    pub line_number: usize,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextDiff {
    pub added_lines: usize,
    pub removed_lines: usize,
    pub changed_lines: Vec<TextDiffLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BodyDiff {
    Json(JsonDiff),
    Text(TextDiff),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExchangeDiff {
    pub baseline_status: Option<u16>,
    pub candidate_status: Option<u16>,
    pub status_changed: bool,
    pub baseline_body_len: usize,
    pub candidate_body_len: usize,
    pub body_len_delta: i64,
    pub duration_delta_ms: i64,
    pub req_headers: HeaderDiff,
    pub headers: HeaderDiff,
    pub body: BodyDiff,
    pub similarity: f64,
}

/// Semantic differ for comparing two HTTP exchanges.
#[derive(Debug, Clone, Copy)]
pub struct SemanticDiff {
    pub max_text_diff_lines: usize,
}

impl Default for SemanticDiff {
    fn default() -> Self {
        Self {
            max_text_diff_lines: DEFAULT_MAX_TEXT_DIFF_LINES,
        }
    }
}

impl SemanticDiff {
    pub fn new(max_text_diff_lines: usize) -> Self {
        Self {
            max_text_diff_lines,
        }
    }

    pub fn diff(&self, baseline: &HttpExchange, candidate: &HttpExchange) -> ExchangeDiff {
        let req_headers = diff_headers(&baseline.req_headers, &candidate.req_headers);
        let headers = diff_headers(&baseline.res_headers, &candidate.res_headers);
        let status_changed = baseline.status != candidate.status;
        let baseline_body_len = baseline.res_body.len();
        let candidate_body_len = candidate.res_body.len();
        let body_len_delta = candidate_body_len as i64 - baseline_body_len as i64;
        let duration_delta_ms = candidate.duration_ms as i64 - baseline.duration_ms as i64;

        let (body, body_similarity) = match (
            serde_json::from_slice::<Value>(&baseline.res_body),
            serde_json::from_slice::<Value>(&candidate.res_body),
        ) {
            (Ok(base_json), Ok(cand_json)) => {
                let (json_diff, sim) = diff_json(&base_json, &cand_json);
                (BodyDiff::Json(json_diff), sim)
            }
            _ => {
                let base_text = String::from_utf8_lossy(&baseline.res_body);
                let cand_text = String::from_utf8_lossy(&candidate.res_body);
                let (text_diff, sim) = diff_text(&base_text, &cand_text, self.max_text_diff_lines);
                (BodyDiff::Text(text_diff), sim)
            }
        };

        // Combine body similarity (dominant) with status match.
        let status_score = if status_changed { 0.0 } else { 1.0 };
        let similarity = (0.85 * body_similarity + 0.15 * status_score).clamp(0.0, 1.0);

        ExchangeDiff {
            baseline_status: baseline.status,
            candidate_status: candidate.status,
            status_changed,
            baseline_body_len,
            candidate_body_len,
            body_len_delta,
            duration_delta_ms,
            req_headers,
            headers,
            body,
            similarity,
        }
    }
}

/// Convenience function using `SemanticDiff::default()`.
pub fn diff_exchanges(baseline: &HttpExchange, candidate: &HttpExchange) -> ExchangeDiff {
    SemanticDiff::default().diff(baseline, candidate)
}

fn diff_headers(baseline: &[HeaderPair], candidate: &[HeaderPair]) -> HeaderDiff {
    let mut base_map: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for h in baseline {
        let key = h.name.to_ascii_lowercase();
        base_map
            .entry(key)
            .or_insert_with(|| (h.name.clone(), Vec::new()))
            .1
            .push(h.value.clone());
    }

    let mut cand_map: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for h in candidate {
        let key = h.name.to_ascii_lowercase();
        cand_map
            .entry(key)
            .or_insert_with(|| (h.name.clone(), Vec::new()))
            .1
            .push(h.value.clone());
    }

    let mut diff = HeaderDiff::default();

    for (k, (orig_name, base_vals)) in &base_map {
        let base_joined = base_vals.join(", ");
        match cand_map.get(k) {
            None => diff.removed.push(HeaderPair::new(orig_name, base_joined)),
            Some((_, cand_vals)) => {
                let cand_joined = cand_vals.join(", ");
                if base_joined != cand_joined {
                    diff.changed.push(HeaderChange {
                        name: orig_name.clone(),
                        before: base_joined,
                        after: cand_joined,
                    });
                }
            }
        }
    }

    for (k, (orig_name, cand_vals)) in &cand_map {
        if !base_map.contains_key(k) {
            diff.added
                .push(HeaderPair::new(orig_name, cand_vals.join(", ")));
        }
    }

    diff
}

fn diff_json(baseline: &Value, candidate: &Value) -> (JsonDiff, f64) {
    let mut out = JsonDiff::default();
    let mut total_leaves = 0usize;
    let mut matching_leaves = 0usize;
    walk_json(
        baseline,
        candidate,
        "",
        &mut out,
        &mut total_leaves,
        &mut matching_leaves,
    );

    let similarity = if total_leaves == 0 {
        1.0
    } else {
        (matching_leaves as f64 / total_leaves as f64).clamp(0.0, 1.0)
    };
    (out, similarity)
}

fn walk_json(
    a: &Value,
    b: &Value,
    path: &str,
    out: &mut JsonDiff,
    total: &mut usize,
    matching: &mut usize,
) {
    match (a, b) {
        (Value::Object(map_a), Value::Object(map_b)) => {
            if map_a.is_empty() && map_b.is_empty() {
                *total += 1;
                *matching += 1;
                return;
            }
            for (k, va) in map_a {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match map_b.get(k) {
                    None => {
                        out.removed.push(child_path);
                        *total += count_leaves(va);
                    }
                    Some(vb) => walk_json(va, vb, &child_path, out, total, matching),
                }
            }
            for (k, vb) in map_b {
                if !map_a.contains_key(k) {
                    let child_path = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    out.added.push(child_path);
                    *total += count_leaves(vb);
                }
            }
        }
        (Value::Array(arr_a), Value::Array(arr_b)) => {
            if arr_a.is_empty() && arr_b.is_empty() {
                *total += 1;
                *matching += 1;
                return;
            }
            let min_len = arr_a.len().min(arr_b.len());
            for i in 0..min_len {
                let child_path = format!("{path}[{i}]");
                walk_json(&arr_a[i], &arr_b[i], &child_path, out, total, matching);
            }
            for (i, va) in arr_a.iter().enumerate().skip(min_len) {
                out.removed.push(format!("{path}[{i}]"));
                *total += count_leaves(va);
            }
            for (i, vb) in arr_b.iter().enumerate().skip(min_len) {
                out.added.push(format!("{path}[{i}]"));
                *total += count_leaves(vb);
            }
        }
        _ => {
            *total += 1;
            if a == b {
                *matching += 1;
            } else {
                out.changed.push(JsonChange {
                    path: if path.is_empty() {
                        "$".to_string()
                    } else {
                        path.to_string()
                    },
                    before: a.clone(),
                    after: b.clone(),
                });
            }
        }
    }
}

fn count_leaves(v: &Value) -> usize {
    match v {
        Value::Object(m) if !m.is_empty() => m.values().map(count_leaves).sum(),
        Value::Array(a) if !a.is_empty() => a.iter().map(count_leaves).sum(),
        _ => 1,
    }
}

fn diff_text(baseline: &str, candidate: &str, max_lines: usize) -> (TextDiff, f64) {
    let base_lines: Vec<&str> = baseline.lines().collect();
    let cand_lines: Vec<&str> = candidate.lines().collect();

    if base_lines.is_empty() && cand_lines.is_empty() {
        return (TextDiff::default(), 1.0);
    }

    let max_len = base_lines.len().max(cand_lines.len());
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    let mut changed_lines = Vec::new();
    let mut matching_lines = 0usize;

    for i in 0..max_len {
        let b = base_lines.get(i).copied();
        let c = cand_lines.get(i).copied();
        if b == c {
            matching_lines += 1;
        } else {
            match (b, c) {
                (None, Some(_)) => added_lines += 1,
                (Some(_), None) => removed_lines += 1,
                (Some(_), Some(_)) => {
                    added_lines += 1;
                    removed_lines += 1;
                }
                (None, None) => {}
            }
            if changed_lines.len() < max_lines {
                changed_lines.push(TextDiffLine {
                    line_number: i + 1,
                    before: b.map(str::to_string),
                    after: c.map(str::to_string),
                });
            }
        }
    }

    let similarity = if max_len == 0 {
        1.0
    } else {
        (matching_lines as f64 / max_len as f64).clamp(0.0, 1.0)
    };

    (
        TextDiff {
            added_lines,
            removed_lines,
            changed_lines,
        },
        similarity,
    )
}
