//! Bounded LRU + TTL cache in front of deterministic regex content classification.

use crate::classify::classify;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub type MonotonicClock = Arc<dyn Fn() -> f64 + Send + Sync>;

fn default_clock() -> MonotonicClock {
    let origin = Instant::now();
    Arc::new(move || origin.elapsed().as_secs_f64())
}

struct CacheState {
    order: VecDeque<[u8; 32]>,
    entries: HashMap<[u8; 32], (f64, Vec<String>)>,
}

pub struct ContentClassifier {
    capacity: usize,
    ttl: f64,
    clock: MonotonicClock,
    cache: Mutex<CacheState>,
}

impl Default for ContentClassifier {
    fn default() -> Self {
        Self {
            capacity: 128,
            ttl: 60.0,
            clock: default_clock(),
            cache: Mutex::new(CacheState {
                order: VecDeque::new(),
                entries: HashMap::new(),
            }),
        }
    }
}

impl ContentClassifier {
    pub fn new(capacity: usize, ttl: f64, clock: Option<MonotonicClock>) -> Result<Self, String> {
        if capacity < 1 || ttl <= 0.0 || !ttl.is_finite() {
            return Err("Invalid classifier bounds".into());
        }
        Ok(Self {
            capacity,
            ttl,
            clock: clock.unwrap_or_else(default_clock),
            cache: Mutex::new(CacheState {
                order: VecDeque::new(),
                entries: HashMap::new(),
            }),
        })
    }

    pub fn labels(&self, text: &str) -> Vec<String> {
        // Always classify the complete submitted text. Large inputs aren't cached.
        if text.chars().count() > 4096 {
            return classify(text);
        }
        let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
        let now = (self.clock)();
        {
            let mut state = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((expires, labels)) = state.entries.get(&digest).cloned() {
                if expires > now {
                    if let Some(pos) = state.order.iter().position(|k| *k == digest) {
                        state.order.remove(pos);
                    }
                    state.order.push_back(digest);
                    return labels;
                }
            }
        }
        let labels = classify(text);
        {
            let mut state = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if state.entries.contains_key(&digest) {
                if let Some(pos) = state.order.iter().position(|k| *k == digest) {
                    state.order.remove(pos);
                }
            }
            state
                .entries
                .insert(digest, (now + self.ttl, labels.clone()));
            state.order.push_back(digest);
            while state.entries.len() > self.capacity {
                if let Some(oldest) = state.order.pop_front() {
                    state.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        labels
    }

    pub fn clear(&self) {
        let mut state = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        state.order.clear();
        state.entries.clear();
    }

    pub fn cache_len(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }
}
