use std::collections::{BTreeMap, BTreeSet};

use fang::cert::sha256_hex;
use fang::json::JsonValue;

use crate::verified_kernel::crdt_kernel;

/// Grow-only distributed counter governed by `crdt_kernel`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GCounter {
    pub slots: BTreeMap<u64, u64>,
}

impl GCounter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc(&mut self, node_id: u64, delta: u64) -> Result<(), String> {
        if !crdt_kernel::crdt_node_ok(node_id) {
            return Err("node_id exceeds MAX_CRDT_NODES".into());
        }
        let cur = self.slots.get(&node_id).copied().unwrap_or(0);
        if cur > crdt_kernel::MAX_CRDT_VAL || delta > 1_000_000 {
            return Err("GCounter increment exceeds crdt_kernel bounds".into());
        }
        self.slots.insert(node_id, crdt_kernel::gcounter_inc(cur, delta));
        Ok(())
    }

    pub fn value(&self) -> u64 {
        self.slots.values().copied().sum()
    }

    pub fn merge(&self, other: &Self) -> Self {
        let mut out = self.slots.clone();
        for (&k, &v) in &other.slots {
            let cur = out.get(&k).copied().unwrap_or(0);
            out.insert(k, crdt_kernel::gcounter_merge(cur, v));
        }
        Self { slots: out }
    }
}

/// Positive-Negative CRDT counter built from two `GCounter`s.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PnCounter {
    pub pos: GCounter,
    pub neg: GCounter,
}

impl PnCounter {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn inc(&mut self, node: u64, delta: u64) -> Result<(), String> {
        self.pos.inc(node, delta)
    }
    pub fn dec(&mut self, node: u64, delta: u64) -> Result<(), String> {
        self.neg.inc(node, delta)
    }
    pub fn value(&self) -> i128 {
        (self.pos.value() as i128) - (self.neg.value() as i128)
    }
    pub fn merge(&self, other: &Self) -> Self {
        Self {
            pos: self.pos.merge(&other.pos),
            neg: self.neg.merge(&other.neg),
        }
    }
}

/// Last-Write-Wins Register with deterministic `(timestamp, node_id)` tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwRegister {
    pub value: String,
    pub timestamp: u64,
    pub node_id: u64,
}

impl LwwRegister {
    pub fn new(value: impl Into<String>, timestamp: u64, node_id: u64) -> Self {
        Self { value: value.into(), timestamp, node_id }
    }

    pub fn merge(&self, other: &Self) -> Self {
        if crdt_kernel::lww_pick_b(self.timestamp, self.node_id, other.timestamp, other.node_id) {
            other.clone()
        } else {
            self.clone()
        }
    }
}

/// Observed-Remove Set (OR-Set) tracking unique `(node_id, seq)` dot tags.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OrSet {
    pub adds: BTreeMap<String, BTreeSet<(u64, u64)>>,
    pub tombs: BTreeSet<(u64, u64)>,
    next_seq: u64,
}

impl OrSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, elem: impl Into<String>, node_id: u64) {
        self.next_seq += 1;
        let tag = (node_id, self.next_seq);
        self.adds.entry(elem.into()).or_default().insert(tag);
    }

    pub fn remove(&mut self, elem: &str) {
        if let Some(tags) = self.adds.get(elem) {
            for &t in tags {
                self.tombs.insert(t);
            }
        }
    }

    pub fn contains(&self, elem: &str) -> bool {
        self.adds
            .get(elem)
            .map(|tags| tags.iter().any(|t| !self.tombs.contains(t)))
            .unwrap_or(false)
    }

    pub fn elements(&self) -> Vec<String> {
        self.adds
            .iter()
            .filter(|(_, tags)| tags.iter().any(|t| !self.tombs.contains(t)))
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn merge(&self, other: &Self) -> Self {
        let mut adds = self.adds.clone();
        for (k, tags) in &other.adds {
            adds.entry(k.clone()).or_default().extend(tags.iter().copied());
        }
        let mut tombs = self.tombs.clone();
        tombs.extend(other.tombs.iter().copied());
        Self { adds, tombs, next_seq: self.next_seq.max(other.next_seq) }
    }
}

/// Append-only SHA-256 hash-chained EventLog for deterministic Event Sourcing.
#[derive(Debug, Clone, Default)]
pub struct EventLog {
    pub events: Vec<(u64, String, String)>, // (seq, payload, prev_or_cur_hash)
}

impl EventLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, payload: impl Into<String>) -> String {
        let p = payload.into();
        let seq = (self.events.len() + 1) as u64;
        let prev = self.events.last().map(|e| e.2.as_str()).unwrap_or("GENESIS");
        let hash = sha256_hex(format!("{}|{}|{}", seq, prev, p).as_bytes());
        self.events.push((seq, p, hash.clone()));
        hash
    }

    pub fn verify_chain(&self) -> bool {
        let mut prev = "GENESIS";
        for (idx, (seq, payload, hash)) in self.events.iter().enumerate() {
            if *seq != (idx + 1) as u64 {
                return false;
            }
            let expected = sha256_hex(format!("{}|{}|{}", seq, prev, payload).as_bytes());
            if &expected != hash {
                return false;
            }
            prev = hash.as_str();
        }
        true
    }
}

/// Verifies algebraic CRDT semilattice laws (commutativity, associativity, idempotency).
pub fn verify_crdt_laws() -> JsonValue {
    let mut a = GCounter::new();
    let mut b = GCounter::new();
    let mut c = GCounter::new();
    let _ = a.inc(0, 5);
    let _ = b.inc(1, 3);
    let _ = b.inc(0, 2);
    let _ = c.inc(2, 7);
    let gc_comm = a.merge(&b) == b.merge(&a);
    let gc_assoc = a.merge(&b).merge(&c) == a.merge(&b.merge(&c));
    let gc_idem = a.merge(&a) == a;

    let mut p1 = PnCounter::new();
    let mut p2 = PnCounter::new();
    let _ = p1.inc(0, 10);
    let _ = p1.dec(0, 4);
    let _ = p2.inc(1, 3);
    let pn_comm = p1.merge(&p2) == p2.merge(&p1);
    let pn_idem = p1.merge(&p1) == p1;

    let l1 = LwwRegister::new("alpha", 10, 1);
    let l2 = LwwRegister::new("beta", 10, 2);
    let l3 = LwwRegister::new("gamma", 15, 0);
    let lww_comm = l1.merge(&l2) == l2.merge(&l1);
    let lww_assoc = l1.merge(&l2).merge(&l3) == l1.merge(&l2.merge(&l3));
    let lww_idem = l1.merge(&l1) == l1;

    let mut s1 = OrSet::new();
    let mut s2 = OrSet::new();
    s1.add("x", 0);
    s2.add("y", 1);
    s1.remove("x");
    let or_comm = s1.merge(&s2).elements() == s2.merge(&s1).elements();
    let or_idem = s1.merge(&s1).elements() == s1.elements();

    let all_ok = gc_comm && gc_assoc && gc_idem && pn_comm && pn_idem && lww_comm && lww_assoc && lww_idem && or_comm && or_idem;
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(all_ok)),
        ("gcounter_laws", JsonValue::Bool(gc_comm && gc_assoc && gc_idem)),
        ("pncounter_laws", JsonValue::Bool(pn_comm && pn_idem)),
        ("lww_laws", JsonValue::Bool(lww_comm && lww_assoc && lww_idem)),
        ("orset_laws", JsonValue::Bool(or_comm && or_idem)),
    ])
}
