use fang::json::JsonValue;

use crate::verified_kernel::decision_kernel;

#[derive(Debug, Clone)]
pub struct DecisionRule {
    pub lo: i64,
    pub hi: i64,
    pub output: i64,
    pub label: String,
}

/// DMN-style integer range decision table with overlap/gap verification and Fang codegen.
#[derive(Debug, Clone)]
pub struct DecisionTable {
    pub hit_policy: String, // "first-hit" | "unique" | "collect"
    pub default_output: i64,
    pub rules: Vec<DecisionRule>,
}

impl DecisionTable {
    pub fn evaluate(&self, x: i64) -> Vec<i64> {
        let mut hits = Vec::new();
        for r in &self.rules {
            if x >= r.lo && x <= r.hi {
                hits.push(r.output);
                if self.hit_policy == "first-hit" {
                    break;
                }
            }
        }
        if hits.is_empty() {
            vec![self.default_output]
        } else {
            hits
        }
    }

    pub fn audit_overlaps_and_gaps(&self, domain_lo: i64, domain_hi: i64) -> Result<JsonValue, String> {
        if !decision_kernel::dt_rule_count_ok(self.rules.len() as u64) {
            return Err("decision table exceeds MAX_DT_RULES (256)".into());
        }
        for r in &self.rules {
            if !decision_kernel::range_valid(r.lo, r.hi) {
                return Err(format!("invalid rule range {}..={}", r.lo, r.hi));
            }
        }
        let mut overlaps = Vec::new();
        for i in 0..self.rules.len() {
            for j in (i + 1)..self.rules.len() {
                let a = &self.rules[i];
                let b = &self.rules[j];
                if decision_kernel::ranges_overlap(a.lo, a.hi, b.lo, b.hi) {
                    overlaps.push(JsonValue::obj(vec![
                        ("rule_a", JsonValue::Str(a.label.clone())),
                        ("rule_b", JsonValue::Str(b.label.clone())),
                    ]));
                }
            }
        }
        let mut sorted: Vec<(i64, i64)> = self.rules.iter().map(|r| (r.lo, r.hi)).collect();
        sorted.sort_by_key(|x| x.0);
        let mut gaps = Vec::new();
        let mut cursor = domain_lo;
        for (lo, hi) in sorted {
            if lo > cursor {
                gaps.push(JsonValue::obj(vec![
                    ("lo", JsonValue::Int(cursor)),
                    ("hi", JsonValue::Int(lo - 1)),
                ]));
            }
            if hi >= cursor {
                cursor = hi.saturating_add(1);
            }
        }
        if cursor <= domain_hi {
            gaps.push(JsonValue::obj(vec![
                ("lo", JsonValue::Int(cursor)),
                ("hi", JsonValue::Int(domain_hi)),
            ]));
        }
        let unique_ok = self.hit_policy != "unique" || overlaps.is_empty();
        Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(unique_ok)),
            ("overlap_count", JsonValue::Int(overlaps.len() as i64)),
            ("gap_count", JsonValue::Int(gaps.len() as i64)),
            ("overlaps", JsonValue::Array(overlaps)),
            ("gaps", JsonValue::Array(gaps)),
        ]))
    }

    /// Emits a pure verifiable Fang `.fg` function implementing this decision table.
    pub fn compile_to_fang(&self, fn_name: &str) -> String {
        let mut code = format!(
            "#[pure]\n#[total]\n#[no_alloc]\n#[no_recursion]\npub fn {}(x: i64) -> i64 {{\n",
            fn_name
        );
        if self.rules.is_empty() {
            code.push_str(&format!("    {}\n}}\n", self.default_output));
            return code;
        }
        for (i, r) in self.rules.iter().enumerate() {
            let kw = if i == 0 { "    if" } else { " else if" };
            code.push_str(&format!("{} x >= {} && x <= {} {{ {} }}", kw, r.lo, r.hi, r.output));
        }
        code.push_str(&format!(" else {{ {} }}\n}}\n", self.default_output));
        code
    }
}
