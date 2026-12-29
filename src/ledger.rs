use std::fs;
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::verified_kernel::patch_planner;

#[derive(Debug, Clone)]
pub struct LedgerEntry {
    pub address: u64,
    pub size: u64,
    pub name: String,
    pub stage: u64,
    pub fg_path: String,
    pub cert_sha256: String,
}

#[derive(Debug, Clone)]
pub struct Ledger {
    pub binary_id: String,
    pub entries: Vec<LedgerEntry>,
}

pub fn stage_from_str(s: &str) -> Option<u64> {
    match s {
        "discovered" => Some(0),
        "extracted" => Some(1),
        "smt_proved" => Some(2),
        "parity_passed" => Some(3),
        "certified" => Some(4),
        _ => None,
    }
}

pub fn stage_to_str(rank: u64) -> &'static str {
    match patch_planner::ledger_stage_rank(rank.min(4)) {
        0 => "discovered",
        1 => "extracted",
        2 => "smt_proved",
        3 => "parity_passed",
        _ => "certified",
    }
}

impl Ledger {
    pub fn new(binary_id: &str) -> Self {
        Self {
            binary_id: binary_id.to_string(),
            entries: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read ledger '{}': {}", path.display(), e))?;
        let parsed = parse_json(&raw)?;
        let binary_id = parsed
            .get("binary_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut entries = Vec::new();
        if let Some(JsonValue::Array(arr)) = parsed.get("entries") {
            for e in arr {
                let addr_s = e.get("address").and_then(|v| v.as_str()).unwrap_or("0x0");
                let address = u64::from_str_radix(addr_s.trim_start_matches("0x"), 16).unwrap_or(0);
                let size = match e.get("size") { Some(JsonValue::Int(n)) if *n > 0 => *n as u64, _ => 1 };
                let name = e.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let stage_s = e.get("stage").and_then(|v| v.as_str()).unwrap_or("discovered");
                let stage = stage_from_str(stage_s).unwrap_or(0);
                let fg_path = e.get("fg_path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let cert_sha256 = e.get("cert_sha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
                entries.push(LedgerEntry { address, size, name, stage, fg_path, cert_sha256 });
            }
        }
        Ok(Self { binary_id, entries })
    }

    /// Inserts or monotonically promotes an entry; rejects overlapping distinct
    /// address ranges and stage regressions via the verified `patch_planner` kernel.
    pub fn upsert(&mut self, item: LedgerEntry) -> Result<(), String> {
        let new_end = item.address.saturating_add(item.size.saturating_sub(1));
        if let Some(existing) = self.entries.iter_mut().find(|e| e.address == item.address) {
            if !patch_planner::ledger_can_promote(existing.stage, item.stage) {
                return Err(format!(
                    "cannot demote {} from '{}' to '{}'",
                    existing.name,
                    stage_to_str(existing.stage),
                    stage_to_str(item.stage)
                ));
            }
            existing.size = item.size;
            if !item.name.is_empty() {
                existing.name = item.name;
            }
            existing.stage = item.stage;
            if !item.fg_path.is_empty() {
                existing.fg_path = item.fg_path;
            }
            if !item.cert_sha256.is_empty() {
                existing.cert_sha256 = item.cert_sha256;
            }
            return Ok(());
        }
        for e in &self.entries {
            let e_end = e.address.saturating_add(e.size.saturating_sub(1));
            if patch_planner::ranges_overlap(item.address, new_end, e.address, e_end) {
                return Err(format!(
                    "range 0x{:x}..=0x{:x} overlaps existing '{}' (0x{:x}..=0x{:x})",
                    item.address, new_end, e.name, e.address, e_end
                ));
            }
        }
        self.entries.push(item);
        self.entries.sort_by_key(|e| e.address);
        Ok(())
    }

    pub fn coverage_pct(&self, min_stage: u64) -> u64 {
        let total = (self.entries.len() as u64).min(1_000_000);
        let done = self.entries.iter().filter(|e| e.stage >= min_stage).count() as u64;
        patch_planner::ledger_coverage_pct(done.min(total), total)
    }

    pub fn to_json(&self) -> JsonValue {
        let certified_pct = self.coverage_pct(4);
        let proved_pct = self.coverage_pct(2);
        let rows: Vec<JsonValue> = self
            .entries
            .iter()
            .map(|e| {
                JsonValue::obj(vec![
                    ("address", JsonValue::Str(format!("0x{:x}", e.address))),
                    ("size", JsonValue::Int(e.size as i64)),
                    ("name", JsonValue::Str(e.name.clone())),
                    ("stage", JsonValue::Str(stage_to_str(e.stage).into())),
                    ("fg_path", JsonValue::Str(e.fg_path.clone())),
                    ("cert_sha256", JsonValue::Str(e.cert_sha256.clone())),
                ])
            })
            .collect();
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("schema", JsonValue::Str("fang-blood.ledger/v1".into())),
            ("binary_id", JsonValue::Str(self.binary_id.clone())),
            ("total_entries", JsonValue::Int(self.entries.len() as i64)),
            ("proved_coverage_pct", JsonValue::Int(proved_pct as i64)),
            ("certified_coverage_pct", JsonValue::Int(certified_pct as i64)),
            ("entries", JsonValue::Array(rows)),
        ])
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(path, self.to_json().to_json())
            .map_err(|e| format!("failed to write ledger '{}': {}", path.display(), e))
    }
}
