use std::collections::BTreeMap;

use crate::verified_kernel::datastruct_kernel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotHandle {
    pub idx: u64,
    pub generation: u64,
}

#[derive(Debug, Clone)]
struct Slot<T> {
    generation: u64,
    value: Option<T>,
}

/// Generational `SlotMap` preventing ABA/stale-handle bugs via `datastruct_kernel`.
#[derive(Debug, Clone, Default)]
pub struct SlotMap<T> {
    slots: Vec<Slot<T>>,
    free: Vec<usize>,
}

impl<T> SlotMap<T> {
    pub fn new() -> Self {
        Self { slots: Vec::new(), free: Vec::new() }
    }

    pub fn insert(&mut self, value: T) -> Result<SlotHandle, String> {
        if let Some(idx) = self.free.pop() {
            let slot = &mut self.slots[idx];
            slot.value = Some(value);
            return Ok(SlotHandle { idx: idx as u64, generation: slot.generation });
        }
        if self.slots.len() as u64 >= datastruct_kernel::MAX_SLOTS {
            return Err("SlotMap capacity reached (datastruct_kernel)".into());
        }
        let idx = self.slots.len() as u64;
        self.slots.push(Slot { generation: 1, value: Some(value) });
        Ok(SlotHandle { idx, generation: 1 })
    }

    pub fn get(&self, handle: SlotHandle) -> Option<&T> {
        let slot = self.slots.get(handle.idx as usize)?;
        if datastruct_kernel::slot_handle_valid(
            handle.idx,
            self.slots.len() as u64,
            handle.generation,
            slot.generation,
            slot.value.is_some(),
        ) {
            slot.value.as_ref()
        } else {
            None
        }
    }

    pub fn remove(&mut self, handle: SlotHandle) -> Option<T> {
        let len = self.slots.len() as u64;
        let slot = self.slots.get_mut(handle.idx as usize)?;
        if !datastruct_kernel::slot_handle_valid(
            handle.idx,
            len,
            handle.generation,
            slot.generation,
            slot.value.is_some(),
        ) {
            return None;
        }
        let val = slot.value.take();
        if slot.generation < 1_000_000_000 {
            slot.generation = datastruct_kernel::slot_next_gen(slot.generation);
        }
        self.free.push(handle.idx as usize);
        val
    }
}

#[derive(Debug, Clone, Default)]
struct TrieNode {
    children: BTreeMap<char, TrieNode>,
    terminal: bool,
}

/// Depth-bounded prefix Trie (`datastruct_kernel::trie_depth_ok`).
#[derive(Debug, Clone, Default)]
pub struct PrefixTrie {
    root: TrieNode,
}

impl PrefixTrie {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, word: &str) -> Result<(), String> {
        let len = word.chars().count() as u64;
        if !datastruct_kernel::trie_depth_ok(len) {
            return Err("word exceeds trie_depth_ok limit".into());
        }
        let mut cur = &mut self.root;
        for ch in word.chars() {
            cur = cur.children.entry(ch).or_default();
        }
        cur.terminal = true;
        Ok(())
    }

    pub fn contains(&self, word: &str) -> bool {
        let mut cur = &self.root;
        for ch in word.chars() {
            match cur.children.get(&ch) {
                Some(next) => cur = next,
                None => return false,
            }
        }
        cur.terminal
    }

    pub fn autocomplete(&self, prefix: &str, limit: usize) -> Vec<String> {
        let mut cur = &self.root;
        for ch in prefix.chars() {
            match cur.children.get(&ch) {
                Some(next) => cur = next,
                None => return Vec::new(),
            }
        }
        let mut out = Vec::new();
        let mut buf = prefix.to_string();
        fn dfs(node: &TrieNode, buf: &mut String, out: &mut Vec<String>, limit: usize) {
            if out.len() >= limit {
                return;
            }
            if node.terminal {
                out.push(buf.clone());
            }
            for (&ch, child) in &node.children {
                if out.len() >= limit {
                    return;
                }
                buf.push(ch);
                dfs(child, buf, out, limit);
                buf.pop();
            }
        }
        dfs(cur, &mut buf, &mut out, limit);
        out
    }
}

/// Bitset Bloom filter with 3 independent hashes indexed via `datastruct_kernel::bloom_bit_index`.
#[derive(Debug, Clone)]
pub struct BloomFilter {
    bits: Vec<u64>,
    num_bits: u64,
}

impl BloomFilter {
    pub fn new(num_bits: u64) -> Self {
        let safe = num_bits.clamp(64, datastruct_kernel::MAX_BLOOM_BITS);
        let words = safe.div_ceil(64) as usize;
        Self { bits: vec![0u64; words], num_bits: safe }
    }

    fn hashes(item: &str) -> [u64; 3] {
        let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
        let mut h2: u64 = 0x9e37_79b9_7f4a_7c15;
        for &b in item.as_bytes() {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(0x0100_0000_01b3);
            h2 = h2.wrapping_mul(31).wrapping_add(b as u64);
        }
        let h3 = h1 ^ h2.rotate_left(17);
        [h1, h2, h3]
    }

    pub fn insert(&mut self, item: &str) {
        for h in Self::hashes(item) {
            let idx = datastruct_kernel::bloom_bit_index(h, self.num_bits) as usize;
            self.bits[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    pub fn might_contain(&self, item: &str) -> bool {
        for h in Self::hashes(item) {
            let idx = datastruct_kernel::bloom_bit_index(h, self.num_bits) as usize;
            if (self.bits[idx / 64] & (1u64 << (idx % 64))) == 0 {
                return false;
            }
        }
        true
    }
}
