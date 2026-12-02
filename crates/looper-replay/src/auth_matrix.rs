use crate::client::{apply_session_profile, ReplayClient};
use crate::diff::{diff_exchanges, ExchangeDiff, SemanticDiff};
use looper_core::{HttpExchange, Result, SessionProfile, Severity};
use serde::{Deserialize, Serialize};

/// Default similarity threshold above which a 2xx replay under another profile
/// is flagged as a potential authorization anomaly.
pub const DEFAULT_ANOMALY_SIMILARITY_THRESHOLD: f64 = 0.85;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthAnomaly {
    pub profile_name: String,
    pub severity: Severity,
    pub reason: String,
    pub similarity: f64,
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthMatrixEntry {
    pub profile_name: String,
    pub response: HttpExchange,
    pub diff: ExchangeDiff,
    pub anomaly: Option<AuthAnomaly>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthMatrixReport {
    pub baseline_url: String,
    pub baseline_method: String,
    pub baseline_status: Option<u16>,
    pub entries: Vec<AuthMatrixEntry>,
    pub anomalies: Vec<AuthAnomaly>,
}

/// Runs a baseline `HttpExchange` across a set of `SessionProfile`s and detects
/// potential authorization bypasses / IDOR / broken access control anomalies.
#[derive(Debug, Clone, Copy)]
pub struct AuthMatrixRunner {
    pub similarity_threshold: f64,
    pub differ: SemanticDiff,
}

impl Default for AuthMatrixRunner {
    fn default() -> Self {
        Self {
            similarity_threshold: DEFAULT_ANOMALY_SIMILARITY_THRESHOLD,
            differ: SemanticDiff::default(),
        }
    }
}

impl AuthMatrixRunner {
    pub fn new(similarity_threshold: f64) -> Self {
        Self {
            similarity_threshold,
            differ: SemanticDiff::default(),
        }
    }

    pub async fn run(
        &self,
        client: &ReplayClient,
        baseline: &HttpExchange,
        profiles: &[SessionProfile],
    ) -> Result<AuthMatrixReport> {
        let mut entries = Vec::with_capacity(profiles.len());
        let mut anomalies = Vec::new();

        for profile in profiles {
            let modified = apply_session_profile(baseline, profile);
            let response = client.replay_exchange(&modified).await?;
            let diff = self.differ.diff(baseline, &response);
            let anomaly = detect_anomaly(
                baseline,
                profile,
                &response,
                &diff,
                self.similarity_threshold,
            );
            if let Some(a) = &anomaly {
                anomalies.push(a.clone());
            }
            entries.push(AuthMatrixEntry {
                profile_name: profile.name.clone(),
                response,
                diff,
                anomaly,
            });
        }

        Ok(AuthMatrixReport {
            baseline_url: baseline.full_url(),
            baseline_method: baseline.method.clone(),
            baseline_status: baseline.status,
            entries,
            anomalies,
        })
    }
}

/// Convenience function using `AuthMatrixRunner::default()`.
pub async fn run_auth_matrix(
    client: &ReplayClient,
    baseline: &HttpExchange,
    profiles: &[SessionProfile],
) -> Result<AuthMatrixReport> {
    AuthMatrixRunner::default()
        .run(client, baseline, profiles)
        .await
}

fn detect_anomaly(
    baseline: &HttpExchange,
    profile: &SessionProfile,
    candidate: &HttpExchange,
    diff: &ExchangeDiff,
    threshold: f64,
) -> Option<AuthAnomaly> {
    let base_ok = baseline.status.map(is_2xx).unwrap_or(true);
    let cand_status = candidate.status?;
    if !base_ok || !is_2xx(cand_status) {
        return None;
    }

    if diff.similarity < threshold {
        return None;
    }

    let strips_auth = profile.remove_headers.iter().any(|h| {
        h.eq_ignore_ascii_case("authorization")
            || h.eq_ignore_ascii_case("cookie")
            || h.eq_ignore_ascii_case("x-api-key")
    }) && !profile.set_headers.keys().any(|k| {
        k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("cookie")
            || k.eq_ignore_ascii_case("x-api-key")
    });

    let name_lower = profile.name.to_ascii_lowercase();
    let looks_unauth = strips_auth
        || name_lower.contains("unauth")
        || name_lower.contains("anon")
        || name_lower.contains("guest")
        || name_lower.contains("public");

    let (severity, reason) = if looks_unauth {
        (
            Severity::High,
            format!(
                "Unauthenticated/stripped profile '{}' received HTTP {} with {:.0}% similarity to baseline",
                profile.name,
                cand_status,
                diff.similarity * 100.0
            ),
        )
    } else {
        (
            Severity::Medium,
            format!(
                "Profile '{}' received HTTP {} with {:.0}% similarity to baseline",
                profile.name,
                cand_status,
                diff.similarity * 100.0
            ),
        )
    };

    // Suppress unused import warning when diff_exchanges is re-exported cleanly
    let _ = diff_exchanges;

    Some(AuthAnomaly {
        profile_name: profile.name.clone(),
        severity,
        reason,
        similarity: diff.similarity,
        status: Some(cand_status),
    })
}

fn is_2xx(status: u16) -> bool {
    (200..300).contains(&status)
}
