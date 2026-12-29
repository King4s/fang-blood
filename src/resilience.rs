use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::verified_kernel::resilience_kernel;

/// Verified token-bucket rate limiter (`resilience_kernel`).
#[derive(Debug, Clone)]
pub struct TokenBucket {
    pub cap: u64,
    pub tokens: u64,
}

impl TokenBucket {
    pub fn new(cap: u64) -> Self {
        let safe_cap = cap.clamp(1, resilience_kernel::MAX_BUCKET_CAP);
        Self { cap: safe_cap, tokens: safe_cap }
    }

    pub fn refill(&mut self, added: u64) {
        let safe_add = added.min(resilience_kernel::MAX_BUCKET_CAP);
        self.tokens = resilience_kernel::bucket_refill(self.tokens, safe_add, self.cap);
    }

    pub fn try_take(&mut self, cost: u64) -> bool {
        if cost <= self.tokens {
            self.tokens = resilience_kernel::bucket_take(self.tokens, cost);
            true
        } else {
            false
        }
    }
}

/// Verified exponential backoff retry policy (`resilience_kernel::backoff_delay_ms`).
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub base_ms: u64,
    pub max_ms: u64,
    pub max_attempts: u64,
}

impl RetryPolicy {
    pub fn new(base_ms: u64, max_ms: u64, max_attempts: u64) -> Self {
        let safe_max = max_ms.clamp(1, resilience_kernel::MAX_BACKOFF_MS);
        let safe_base = base_ms.clamp(1, safe_max);
        Self {
            base_ms: safe_base,
            max_ms: safe_max,
            max_attempts: max_attempts.min(16),
        }
    }

    pub fn delay_for(&self, attempt: u64) -> u64 {
        let att = attempt.min(16);
        resilience_kernel::backoff_delay_ms(self.base_ms, att, self.max_ms)
    }
}

/// Verified 3-state circuit breaker (`Closed` -> `Open` -> `HalfOpen`).
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    pub state: u64,
    pub failures: u64,
    pub threshold: u64,
}

impl CircuitBreaker {
    pub fn new(threshold: u64) -> Self {
        Self {
            state: resilience_kernel::CB_CLOSED,
            failures: 0,
            threshold: threshold.clamp(1, 1000),
        }
    }

    pub fn state_name(&self) -> &'static str {
        match self.state {
            resilience_kernel::CB_OPEN => "open",
            resilience_kernel::CB_HALF_OPEN => "half_open",
            _ => "closed",
        }
    }

    pub fn allow_request(&self) -> bool {
        self.state != resilience_kernel::CB_OPEN
    }

    pub fn probe_half_open(&mut self) {
        if self.state == resilience_kernel::CB_OPEN {
            self.state = resilience_kernel::CB_HALF_OPEN;
        }
    }

    pub fn record_success(&mut self) {
        self.failures = 0;
        self.state = resilience_kernel::cb_next_state(self.state, self.failures, self.threshold, true);
    }

    pub fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.state = resilience_kernel::cb_next_state(self.state, self.failures, self.threshold, false);
    }
}

/// In-memory counter & latency histogram registry (`metrics` parity).
#[derive(Debug, Clone, Default)]
pub struct MetricsRegistry {
    counters: BTreeMap<String, u64>,
    histograms: BTreeMap<String, Vec<u64>>,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_counter(&mut self, name: &str, delta: u64) {
        let entry = self.counters.entry(name.to_string()).or_insert(0);
        *entry = entry.saturating_add(delta);
    }

    pub fn observe_histogram(&mut self, name: &str, value: u64) {
        self.histograms.entry(name.to_string()).or_default().push(value);
    }

    pub fn snapshot_json(&self) -> JsonValue {
        let counters: Vec<(String, JsonValue)> = self
            .counters
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Int(*v as i64)))
            .collect();
        let mut hists = Vec::new();
        for (name, vals) in &self.histograms {
            let mut sorted = vals.clone();
            sorted.sort();
            let count = sorted.len();
            let sum: u64 = sorted.iter().sum();
            let p50 = if count > 0 { sorted[count / 2] } else { 0 };
            let p95 = if count > 0 { sorted[((count - 1) * 95) / 100] } else { 0 };
            hists.push((
                name.clone(),
                JsonValue::obj(vec![
                    ("count", JsonValue::Int(count as i64)),
                    ("sum", JsonValue::Int(sum as i64)),
                    ("p50", JsonValue::Int(p50 as i64)),
                    ("p95", JsonValue::Int(p95 as i64)),
                ]),
            ));
        }
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("counters", JsonValue::Object(counters)),
            ("histograms", JsonValue::Object(hists)),
        ])
    }
}
