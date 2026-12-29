use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::std_batteries::crc32_ieee;
use crate::verified_kernel::lsm_kernel;

/// In-memory LSM-tree storage engine with CRC32-framed WAL, tombstones, SSTable flushes & compaction.
#[derive(Debug, Clone)]
pub struct LsmStore {
    memtable_limit: usize,
    pub wal: Vec<u8>,
    pub memtable: BTreeMap<String, Option<String>>,
    pub sstables: Vec<BTreeMap<String, Option<String>>>,
}

impl LsmStore {
    pub fn new(memtable_limit: usize) -> Self {
        Self {
            memtable_limit: memtable_limit.clamp(1, lsm_kernel::MAX_MEMTABLE as usize),
            wal: Vec::new(),
            memtable: BTreeMap::new(),
            sstables: Vec::new(),
        }
    }

    fn append_wal(&mut self, op: u8, key: &str, val: &str) -> Result<(), String> {
        let mut payload = Vec::with_capacity(1 + 4 + key.len() + 4 + val.len());
        payload.push(op);
        payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
        payload.extend_from_slice(key.as_bytes());
        payload.extend_from_slice(&(val.len() as u32).to_le_bytes());
        payload.extend_from_slice(val.as_bytes());
        if !lsm_kernel::wal_frame_ok(payload.len() as u64) {
            return Err("WAL frame exceeds MAX_WAL_FRAME".into());
        }
        let crc = crc32_ieee(&payload);
        self.wal.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        self.wal.extend_from_slice(&crc.to_le_bytes());
        self.wal.extend_from_slice(&payload);
        Ok(())
    }

    pub fn put(&mut self, key: impl Into<String>, val: impl Into<String>) -> Result<(), String> {
        let k = key.into();
        let v = val.into();
        self.append_wal(1, &k, &v)?;
        self.memtable.insert(k, Some(v));
        if lsm_kernel::should_flush(self.memtable.len() as u64, self.memtable_limit as u64) {
            self.flush();
        }
        Ok(())
    }

    pub fn delete(&mut self, key: impl Into<String>) -> Result<(), String> {
        let k = key.into();
        self.append_wal(2, &k, "")?;
        self.memtable.insert(k, None);
        if lsm_kernel::should_flush(self.memtable.len() as u64, self.memtable_limit as u64) {
            self.flush();
        }
        Ok(())
    }

    pub fn flush(&mut self) {
        if !self.memtable.is_empty() {
            let sst = std::mem::take(&mut self.memtable);
            self.sstables.push(sst);
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        if let Some(entry) = self.memtable.get(key) {
            return entry.as_deref();
        }
        for sst in self.sstables.iter().rev() {
            if let Some(entry) = sst.get(key) {
                return entry.as_deref();
            }
        }
        None
    }

    pub fn compact(&mut self) -> Result<usize, String> {
        let total_in: usize = self.sstables.iter().map(|s| s.len()).sum();
        let mut merged: BTreeMap<String, Option<String>> = BTreeMap::new();
        for sst in self.sstables.drain(..) {
            for (k, v) in sst {
                merged.insert(k, v);
            }
        }
        merged.retain(|_, v| v.is_some());
        if !lsm_kernel::compaction_out_ok(merged.len() as u64, total_in as u64) {
            return Err("compaction violated monotonic bound".into());
        }
        let out_len = merged.len();
        if !merged.is_empty() {
            self.sstables.push(merged);
        }
        Ok(out_len)
    }

    /// Recovers state by verifying CRC32 checksums on every WAL frame.
    pub fn recover_from_wal(wal: &[u8]) -> Result<(Self, usize), String> {
        let mut store = Self::new(lsm_kernel::MAX_MEMTABLE as usize);
        let mut off = 0usize;
        let mut replayed = 0usize;
        while off + 8 <= wal.len() {
            let len = u32::from_le_bytes(wal[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
            let crc = u32::from_le_bytes(wal[off + 4..off + 8].try_into().unwrap_or([0; 4]));
            off += 8;
            if off + len > wal.len() || !lsm_kernel::wal_frame_ok(len as u64) {
                break;
            }
            let payload = &wal[off..off + len];
            off += len;
            if crc32_ieee(payload) != crc {
                return Err("WAL CRC32 mismatch (corrupted frame)".into());
            }
            let op = payload[0];
            let klen = u32::from_le_bytes(payload[1..5].try_into().unwrap_or([0; 4])) as usize;
            let k = String::from_utf8_lossy(&payload[5..5 + klen]).to_string();
            let vlen_off = 5 + klen;
            let vlen = u32::from_le_bytes(payload[vlen_off..vlen_off + 4].try_into().unwrap_or([0; 4])) as usize;
            let v = String::from_utf8_lossy(&payload[vlen_off + 4..vlen_off + 4 + vlen]).to_string();
            if op == 1 { store.memtable.insert(k, Some(v)); } else { store.memtable.insert(k, None); }
            replayed += 1;
        }
        Ok((store, replayed))
    }

    pub fn stats_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("memtable_entries", JsonValue::Int(self.memtable.len() as i64)),
            ("sstable_count", JsonValue::Int(self.sstables.len() as i64)),
            ("wal_bytes", JsonValue::Int(self.wal.len() as i64)),
        ])
    }
}
