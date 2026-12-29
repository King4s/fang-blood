use std::collections::VecDeque;

use fang::json::JsonValue;

use crate::verified_kernel::fairq_kernel;

/// Deficit Round-Robin (DRR) fair packet scheduler governed by `fairq_kernel`.
#[derive(Debug, Clone)]
pub struct DrrScheduler {
    pub queues: Vec<VecDeque<(String, u64)>>,
    pub deficits: Vec<u64>,
    pub quantums: Vec<u64>,
    cursor: usize,
}

impl DrrScheduler {
    pub fn new(quantums: &[u64]) -> Result<Self, String> {
        if quantums.is_empty() || quantums.len() > fairq_kernel::MAX_QUEUES as usize {
            return Err("queue count must be 1..=64".into());
        }
        let qs: Vec<u64> = quantums.iter().map(|&q| q.clamp(1, fairq_kernel::MAX_QUANTUM)).collect();
        let n = qs.len();
        Ok(Self {
            queues: vec![VecDeque::new(); n],
            deficits: vec![0; n],
            quantums: qs,
            cursor: 0,
        })
    }

    pub fn enqueue(&mut self, qid: usize, id: impl Into<String>, pkt_len: u64) -> Result<(), String> {
        if qid >= self.queues.len() || pkt_len == 0 || pkt_len > fairq_kernel::MAX_QUANTUM {
            return Err("invalid queue id or packet length".into());
        }
        self.queues[qid].push_back((id.into(), pkt_len));
        Ok(())
    }

    pub fn next_packet(&mut self) -> Option<(usize, String, u64)> {
        let n = self.queues.len();
        if self.queues.iter().all(|q| q.is_empty()) {
            return None;
        }
        for _ in 0..(n * 8) {
            let idx = self.cursor % n;
            if let Some(pkt_len) = self.queues[idx].front().map(|(_, l)| *l) {
                if self.deficits[idx] < pkt_len && self.deficits[idx] <= fairq_kernel::MAX_QUANTUM {
                    self.deficits[idx] = fairq_kernel::drr_credit_add(self.deficits[idx], self.quantums[idx]);
                }
                if fairq_kernel::drr_can_send(self.deficits[idx], pkt_len) {
                    self.deficits[idx] = fairq_kernel::drr_after_send(self.deficits[idx], pkt_len);
                    let (id, len) = self.queues[idx].pop_front().unwrap();
                    self.cursor = (idx + 1) % n;
                    return Some((idx, id, len));
                }
            } else {
                self.deficits[idx] = 0;
            }
            self.cursor = (idx + 1) % n;
        }
        None
    }
}

/// Leaky-bucket traffic shaper governed by `fairq_kernel::leaky_level`.
#[derive(Debug, Clone)]
pub struct LeakyBucket {
    pub level: u64,
    pub cap: u64,
}

impl LeakyBucket {
    pub fn new(cap: u64) -> Self {
        Self { level: 0, cap: cap.min(fairq_kernel::MAX_QUANTUM) }
    }

    pub fn tick_and_push(&mut self, leaked: u64, incoming: u64) -> JsonValue {
        let inc = incoming.min(fairq_kernel::MAX_QUANTUM);
        let next = fairq_kernel::leaky_level(self.level.min(fairq_kernel::MAX_QUANTUM), leaked, inc, self.cap);
        let dropped = (self.level.saturating_sub(leaked) + inc).saturating_sub(next);
        self.level = next;
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("level", JsonValue::Int(next as i64)),
            ("dropped", JsonValue::Int(dropped as i64)),
        ])
    }
}
