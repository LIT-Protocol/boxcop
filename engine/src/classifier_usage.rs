//! Aggregate local-model attempt counters only: no content, hashes, categories, or errors.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub const QWEN_BACKEND: &str = "qwen3.5-4b-workflow-v2";
pub const BACKENDS: &[&str] = &[QWEN_BACKEND];
pub const OUTCOMES: &[&str] = &["ready", "uncertain", "unsupported", "unavailable", "error"];
pub const COUNTERS: &[&str] = &[
    "attempts",
    "ready",
    "uncertain",
    "unsupported",
    "unavailable",
    "error",
];

pub type UsageMap = BTreeMap<String, BTreeMap<String, i64>>;

pub fn empty_counts() -> UsageMap {
    let mut backends = BTreeMap::new();
    for &backend in BACKENDS {
        let mut row = BTreeMap::new();
        for &counter in COUNTERS {
            row.insert(counter.to_string(), 0);
        }
        backends.insert(backend.to_string(), row);
    }
    backends
}

pub trait UsageBackend: Send + Sync {
    fn load_classifier_usage(&self) -> Result<UsageMap, String>;
    fn record_classifier_usage(&self, backend: &str, counter: &str) -> Result<(), String>;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageSnapshot {
    pub persistence_ok: bool,
    pub backends: UsageMap,
}

struct UsageState {
    counts: UsageMap,
    persistence_ok: bool,
}

pub struct ClassifierUsage {
    store: Option<Arc<dyn UsageBackend>>,
    state: Mutex<UsageState>,
}

impl Default for ClassifierUsage {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ClassifierUsage {
    pub fn new(store: Option<Arc<dyn UsageBackend>>) -> Self {
        let mut counts = empty_counts();
        let mut persistence_ok = store.is_some();
        if let Some(ref s) = store {
            match s.load_classifier_usage() {
                Ok(loaded) => counts = loaded,
                Err(_) => persistence_ok = false,
            }
        }
        Self {
            store,
            state: Mutex::new(UsageState {
                counts,
                persistence_ok,
            }),
        }
    }

    pub fn record(&self, backend: &str, counter: &str) -> Result<(), String> {
        if !BACKENDS.contains(&backend) || !COUNTERS.contains(&counter) {
            return Err("Invalid classifier usage counter".into());
        }
        let persist = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            *st.counts
                .entry(backend.to_string())
                .or_default()
                .entry(counter.to_string())
                .or_insert(0) += 1;
            st.persistence_ok
        };
        if persist {
            if let Some(ref s) = self.store {
                if s.record_classifier_usage(backend, counter).is_err() {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.persistence_ok = false;
                }
            }
        }
        Ok(())
    }

    pub fn snapshot(&self) -> UsageSnapshot {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        UsageSnapshot {
            persistence_ok: st.persistence_ok,
            backends: st.counts.clone(),
        }
    }
}
