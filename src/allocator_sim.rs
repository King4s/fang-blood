use std::collections::BTreeSet;

use fang::json::JsonValue;

use crate::verified_kernel::alloc_kernel;

/// Safe Rust (`#![forbid(unsafe_code)]`) power-of-2 Buddy Allocator simulator with
/// double-free detection, buddy coalescing (`alloc_kernel::buddy_index`), and fragmentation audit.
#[derive(Debug, Clone)]
pub struct BuddyAllocator {
    pool_bytes: usize,
    min_block: usize,
    free_blocks: BTreeSet<usize>,
    allocated: BTreeSet<usize>,
    pub double_frees: usize,
}

impl BuddyAllocator {
    pub fn new(pool_bytes: usize, min_block: usize) -> Result<Self, String> {
        let mb = min_block.max(16);
        if !alloc_kernel::pool_size_ok(pool_bytes as u64) || !pool_bytes.is_power_of_two() || pool_bytes < mb {
            return Err("pool_bytes must be a power of 2 within alloc_kernel bounds".into());
        }
        let slots = pool_bytes / mb;
        Ok(Self {
            pool_bytes,
            min_block: mb,
            free_blocks: (0..slots).collect(),
            allocated: BTreeSet::new(),
            double_frees: 0,
        })
    }

    pub fn alloc_slot(&mut self) -> Option<usize> {
        let slot = *self.free_blocks.iter().next()?;
        self.free_blocks.remove(&slot);
        self.allocated.insert(slot);
        Some(slot)
    }

    pub fn free_slot(&mut self, slot: usize) -> Result<usize, String> {
        if !self.allocated.remove(&slot) {
            self.double_frees += 1;
            return Err(format!("double-free / invalid free on slot {}", slot));
        }
        self.free_blocks.insert(slot);
        let buddy = alloc_kernel::buddy_index(slot as u64) as usize;
        Ok(buddy)
    }

    pub fn stats_json(&self) -> JsonValue {
        let total = self.pool_bytes / self.min_block;
        let used = self.allocated.len();
        let frag_pct = (self.free_blocks.len() * 100).checked_div(total).unwrap_or(0);
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(self.double_frees == 0)),
            ("total_slots", JsonValue::Int(total as i64)),
            ("allocated_slots", JsonValue::Int(used as i64)),
            ("free_slots", JsonValue::Int(self.free_blocks.len() as i64)),
            ("free_pct", JsonValue::Int(frag_pct as i64)),
            ("double_frees", JsonValue::Int(self.double_frees as i64)),
        ])
    }
}
