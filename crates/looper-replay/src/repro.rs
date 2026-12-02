use crate::client::{apply_session_profile, ReplayClient};
use looper_core::{HttpExchange, SessionProfile};
use serde::{Deserialize, Serialize};

/// A single assertion evaluated against a replayed `HttpExchange`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReproAssertion {
    StatusEquals(u16),
    StatusNotEquals(u16),
    BodyContains(String),
    BodyNotContains(String),
    HeaderContains { name: String, value: String },
    MaxDurationMs(u64),
}

/// A single regression test case in a `ReproSuite`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproCase {
    pub name: String,
    pub request: HttpExchange,
    pub profile: Option<SessionProfile>,
    pub assertions: Vec<ReproAssertion>,
}

/// A named collection of `ReproCase`s for repro-as-code regression verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproSuite {
    pub name: String,
    pub cases: Vec<ReproCase>,
}

/// Details of a failed `ReproAssertion`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproAssertionFailure {
    pub assertion: ReproAssertion,
    pub message: String,
}

/// Result of executing a single `ReproCase`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproCaseResult {
    pub name: String,
    pub passed: bool,
    pub status: Option<u16>,
    pub duration_ms: u64,
    pub response: Option<HttpExchange>,
    pub error: Option<String>,
    pub failures: Vec<ReproAssertionFailure>,
}

/// Summary report for a full `ReproSuite` run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproSuiteReport {
    pub suite_name: String,
    pub results: Vec<ReproCaseResult>,
    pub passed: usize,
    pub failed: usize,
    pub all_passed: bool,
}

/// Execute all cases in a `ReproSuite` against `client` and evaluate their assertions.
pub async fn run_repro_suite(client: &ReplayClient, suite: &ReproSuite) -> ReproSuiteReport {
    let mut results = Vec::with_capacity(suite.cases.len());
    let mut passed = 0usize;
    let mut failed = 0usize;

    for case in &suite.cases {
        let req = match &case.profile {
            Some(profile) => apply_session_profile(&case.request, profile),
            None => case.request.clone(),
        };

        match client.replay_exchange(&req).await {
            Ok(response) => {
                let failures = evaluate_assertions(&response, &case.assertions);
                let case_passed = failures.is_empty();
                if case_passed {
                    passed += 1;
                } else {
                    failed += 1;
                }
                results.push(ReproCaseResult {
                    name: case.name.clone(),
                    passed: case_passed,
                    status: response.status,
                    duration_ms: response.duration_ms,
                    response: Some(response),
                    error: None,
                    failures,
                });
            }
            Err(err) => {
                failed += 1;
                results.push(ReproCaseResult {
                    name: case.name.clone(),
                    passed: false,
                    status: None,
                    duration_ms: 0,
                    response: None,
                    error: Some(err.to_string()),
                    failures: Vec::new(),
                });
            }
        }
    }

    ReproSuiteReport {
        suite_name: suite.name.clone(),
        results,
        passed,
        failed,
        all_passed: failed == 0,
    }
}

fn evaluate_assertions(
    response: &HttpExchange,
    assertions: &[ReproAssertion],
) -> Vec<ReproAssertionFailure> {
    let body_text = String::from_utf8_lossy(&response.res_body);
    let mut failures = Vec::new();

    for assertion in assertions {
        match assertion {
            ReproAssertion::StatusEquals(expected) => {
                if response.status != Some(*expected) {
                    failures.push(ReproAssertionFailure {
                        assertion: assertion.clone(),
                        message: format!("expected status {expected}, got {:?}", response.status),
                    });
                }
            }
            ReproAssertion::StatusNotEquals(unexpected) => {
                if response.status == Some(*unexpected) {
                    failures.push(ReproAssertionFailure {
                        assertion: assertion.clone(),
                        message: format!("expected status != {unexpected}, got {unexpected}"),
                    });
                }
            }
            ReproAssertion::BodyContains(needle) => {
                if !body_text.contains(needle.as_str()) {
                    failures.push(ReproAssertionFailure {
                        assertion: assertion.clone(),
                        message: format!("response body did not contain '{needle}'"),
                    });
                }
            }
            ReproAssertion::BodyNotContains(needle) => {
                if body_text.contains(needle.as_str()) {
                    failures.push(ReproAssertionFailure {
                        assertion: assertion.clone(),
                        message: format!("response body unexpectedly contained '{needle}'"),
                    });
                }
            }
            ReproAssertion::HeaderContains { name, value } => {
                let matched = response
                    .res_headers_all(name)
                    .iter()
                    .any(|v| v.contains(value.as_str()));
                if !matched {
                    failures.push(ReproAssertionFailure {
                        assertion: assertion.clone(),
                        message: format!("response header '{name}' did not contain '{value}'"),
                    });
                }
            }
            ReproAssertion::MaxDurationMs(max_ms) => {
                if response.duration_ms > *max_ms {
                    failures.push(ReproAssertionFailure {
                        assertion: assertion.clone(),
                        message: format!(
                            "response took {}ms, exceeding max {}ms",
                            response.duration_ms, max_ms
                        ),
                    });
                }
            }
        }
    }

    failures
}
