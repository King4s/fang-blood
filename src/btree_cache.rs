use std::collections::{BTreeMap, VecDeque};

use crate::verified_kernel::btree_kernel;

/// Order-8 B+Tree-style split-bucket range index governed by `btree_kernel`.
#[derive(Debug, Clone)]
pub struct BPlusTree {
    order: usize,
    leaves: Vec<Vec<(i64, String)>>,
}

impl BPlusTree {
    pub fn new(order: usize) -> Self {
        Self {
            order: order.clamp(2, btree_kernel::MAX_BTREE_KEYS as usize),
            leaves: vec![Vec::new()],
        }
    }

    pub fn insert(&mut self, key: i64, val: impl Into<String>) {
        let val_s = val.into();
        let leaf_idx = self
            .leaves
            .iter()
            .position(|l| l.last().map(|(k, _)| key <= *k).unwrap_or(true))
            .unwrap_or(self.leaves.len() - 1);
        let leaf = &mut self.leaves[leaf_idx];
        match leaf.binary_search_by_key(&key, |(k, _)| *k) {
            Ok(i) => leaf[i].1 = val_s,
            Err(i) => leaf.insert(i, (key, val_s)),
        }
        if btree_kernel::btree_needs_split(leaf.len() as u64, self.order as u64) {
            let mid = btree_kernel::btree_split_mid(leaf.len() as u64) as usize;
            let right = leaf.split_off(mid);
            self.leaves.insert(leaf_idx + 1, right);
        }
    }

    pub fn get(&self, key: i64) -> Option<&str> {
        for leaf in &self.leaves {
            if let Ok(i) = leaf.binary_search_by_key(&key, |(k, _)| *k) {
                return Some(leaf[i].1.as_str());
            }
        }
        None
    }

    pub fn range_scan(&self, lo: i64, hi: i64) -> Vec<(i64, String)> {
        let mut out = Vec::new();
        for leaf in &self.leaves {
            for (k, v) in leaf {
                if *k >= lo && *k <= hi {
                    out.push((*k, v.clone()));
                }
            }
        }
        out
    }

    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }
}

/// Fixed-capacity LRU page cache governed by `btree_kernel::lru_evict_needed`.
#[derive(Debug, Clone)]
pub struct LruPageCache {
    cap: usize,
    map: BTreeMap<u64, String>,
    order: VecDeque<u64>,
    pub hits: u64,
    pub misses: u64,
}

impl LruPageCache {
    pub fn new(cap: usize) -> Self {
        Self { cap: cap.max(1), map: BTreeMap::new(), order: VecDeque::new(), hits: 0, misses: 0 }
    }

    pub fn get(&mut self, page_id: u64) -> Option<&str> {
        if self.map.contains_key(&page_id) {
            self.hits += 1;
            self.order.retain(|&id| id != page_id);
            self.order.push_back(page_id);
            self.map.get(&page_id).map(|s| s.as_str())
        } else {
            self.misses += 1;
            None
        }
    }

    pub fn put(&mut self, page_id: u64, data: impl Into<String>) {
        self.map.insert(page_id, data.into());
        self.order.retain(|&id| id != page_id);
        self.order.push_back(page_id);
        while btree_kernel::lru_evict_needed(self.map.len() as u64, self.cap as u64) {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}
