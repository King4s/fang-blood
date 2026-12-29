use std::collections::{BTreeMap, BTreeSet};

use fang::json::JsonValue;

use crate::verified_kernel::accounting_kernel;

#[derive(Debug, Clone)]
pub struct JournalLeg {
    pub account: String,
    pub debit_cents: i64,
    pub credit_cents: i64,
}

#[derive(Debug, Clone)]
pub struct JournalEntry {
    pub idempotency_key: String,
    pub memo: String,
    pub legs: Vec<JournalLeg>,
}

/// Double-entry accounting ledger enforcing `SUM(debits) == SUM(credits)` via `accounting_kernel`.
#[derive(Debug, Clone, Default)]
pub struct DoubleEntryLedger {
    seen_keys: BTreeSet<String>,
    pub entries: Vec<JournalEntry>,
    pub balances: BTreeMap<String, i64>,
}

impl DoubleEntryLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn post(&mut self, idempotency_key: &str, memo: &str, legs: Vec<JournalLeg>) -> Result<JsonValue, String> {
        if self.seen_keys.contains(idempotency_key) {
            return Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("duplicate", JsonValue::Bool(true)),
                ("idempotency_key", JsonValue::Str(idempotency_key.into())),
            ]));
        }
        if !accounting_kernel::posting_legs_ok(legs.len() as u64) {
            return Err("journal entry requires 2..=64 legs (accounting_kernel)".into());
        }
        let mut debit_sum = 0i64;
        let mut credit_sum = 0i64;
        for l in &legs {
            if l.debit_cents < 0 || l.credit_cents < 0 {
                return Err("debit/credit cents must be non-negative".into());
            }
            debit_sum = debit_sum.checked_add(l.debit_cents).ok_or("debit overflow")?;
            credit_sum = credit_sum.checked_add(l.credit_cents).ok_or("credit overflow")?;
        }
        if !accounting_kernel::ledger_balanced(debit_sum, credit_sum) {
            return Err(format!("unbalanced entry: debit={} != credit={}", debit_sum, credit_sum));
        }
        for l in &legs {
            let cur = self.balances.get(&l.account).copied().unwrap_or(0);
            let next = cur + l.debit_cents - l.credit_cents;
            self.balances.insert(l.account.clone(), next);
        }
        self.seen_keys.insert(idempotency_key.to_string());
        self.entries.push(JournalEntry {
            idempotency_key: idempotency_key.to_string(),
            memo: memo.to_string(),
            legs,
        });
        Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("duplicate", JsonValue::Bool(false)),
            ("balanced", JsonValue::Bool(true)),
            ("total_cents", JsonValue::Int(debit_sum)),
        ]))
    }

    pub fn trial_balance(&self) -> JsonValue {
        let mut total_dr = 0i64;
        let mut total_cr = 0i64;
        let mut accounts = Vec::new();
        for (acct, &bal) in &self.balances {
            if bal >= 0 { total_dr += bal; } else { total_cr += -bal; }
            accounts.push(JsonValue::obj(vec![
                ("account", JsonValue::Str(acct.clone())),
                ("net_cents", JsonValue::Int(bal)),
            ]));
        }
        let balanced = accounting_kernel::ledger_balanced(total_dr, total_cr);
        let net = accounting_kernel::net_balance(
            total_dr.clamp(-1_000_000_000, 1_000_000_000),
            total_cr.clamp(-1_000_000_000, 1_000_000_000),
        );
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(balanced)),
            ("balanced", JsonValue::Bool(balanced)),
            ("debit_total_cents", JsonValue::Int(total_dr)),
            ("credit_total_cents", JsonValue::Int(total_cr)),
            ("net_cents", JsonValue::Int(net)),
            ("accounts", JsonValue::Array(accounts)),
        ])
    }
}
