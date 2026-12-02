use looper_core::HeaderPair;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::oneshot;

/// Default safety timeout before an unresolved intercepted request is automatically forwarded.
pub const DEFAULT_BREAKPOINT_TIMEOUT: Duration = Duration::from_secs(30);

/// Rule describing which requests should pause for live inspection/modification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakpointRule {
    pub name: String,
    pub enabled: bool,
    pub host_pattern: String,
    pub path_prefix: Option<String>,
    pub method: Option<String>,
}

impl BreakpointRule {
    pub fn matches(&self, host: &str, path: &str, method: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let host_ok = if let Some(suffix) = self.host_pattern.strip_prefix("*.") {
            host.eq_ignore_ascii_case(suffix)
                || host
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
        } else if self.host_pattern == "*" {
            true
        } else {
            host.eq_ignore_ascii_case(&self.host_pattern)
        };
        if !host_ok {
            return false;
        }
        if let Some(prefix) = &self.path_prefix {
            if !path.starts_with(prefix) {
                return false;
            }
        }
        if let Some(expected_method) = &self.method {
            if !method.eq_ignore_ascii_case(expected_method) {
                return false;
            }
        }
        true
    }
}

/// Snapshot of a request currently paused at a breakpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingIntercept {
    pub id: u64,
    pub rule_name: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub req_headers: Vec<HeaderPair>,
    pub req_body: Vec<u8>,
    pub created_at_ms: i64,
}

/// Action to take for a paused request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InterceptDecision {
    Forward,
    Drop,
    Modify {
        set_headers: Vec<HeaderPair>,
        body: Option<Vec<u8>>,
    },
}

struct PendingEntry {
    info: PendingIntercept,
    tx: oneshot::Sender<InterceptDecision>,
}

pub(crate) struct BreakpointManager {
    rules: Arc<RwLock<Vec<BreakpointRule>>>,
    pending: Arc<RwLock<BTreeMap<u64, PendingEntry>>>,
    next_id: AtomicU64,
    timeout: Duration,
}

impl BreakpointManager {
    pub(crate) fn new(rules: Arc<RwLock<Vec<BreakpointRule>>>, timeout: Duration) -> Self {
        Self {
            rules,
            pending: Arc::new(RwLock::new(BTreeMap::new())),
            next_id: AtomicU64::new(1),
            timeout,
        }
    }

    pub(crate) fn rules(&self) -> Arc<RwLock<Vec<BreakpointRule>>> {
        Arc::clone(&self.rules)
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn match_rule(&self, host: &str, path: &str, method: &str) -> Option<String> {
        let rules = self.rules.read().ok()?;
        rules
            .iter()
            .find(|r| r.matches(host, path, method))
            .map(|r| r.name.clone())
    }

    pub(crate) fn register(
        &self,
        mut info: PendingIntercept,
    ) -> (u64, oneshot::Receiver<InterceptDecision>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        info.id = id;
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.pending.write() {
            map.insert(id, PendingEntry { info, tx });
        }
        (id, rx)
    }

    pub(crate) fn remove_pending(&self, id: u64) {
        if let Ok(mut map) = self.pending.write() {
            map.remove(&id);
        }
    }

    pub(crate) fn list_pending(&self) -> Vec<PendingIntercept> {
        self.pending
            .read()
            .map(|map| map.values().map(|e| e.info.clone()).collect())
            .unwrap_or_default()
    }

    pub(crate) fn resolve_pending(&self, id: u64, decision: InterceptDecision) -> bool {
        let entry = self
            .pending
            .write()
            .ok()
            .and_then(|mut map| map.remove(&id));
        match entry {
            Some(entry) => entry.tx.send(decision).is_ok(),
            None => false,
        }
    }
}
