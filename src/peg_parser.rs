use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::verified_kernel::peg_kernel;

#[derive(Debug, Clone)]
pub enum PegExpr {
    Lit(String),
    Any,
    Range(u8, u8),
    Seq(Vec<PegExpr>),
    Choice(Vec<PegExpr>),
    Star(Box<PegExpr>),
    Plus(Box<PegExpr>),
    Opt(Box<PegExpr>),
    Rule(String),
}

/// Packrat memoized PEG parser engine guarded by `peg_kernel`.
pub struct PegGrammar {
    pub rules: BTreeMap<String, PegExpr>,
}

impl PegGrammar {
    pub fn parse(&self, start_rule: &str, input: &str) -> Result<JsonValue, String> {
        if input.len() > peg_kernel::MAX_PEG_INPUT as usize {
            return Err("input exceeds MAX_PEG_INPUT (65536)".into());
        }
        let mut memo: BTreeMap<(String, usize), Option<usize>> = BTreeMap::new();
        let bytes = input.as_bytes();
        let res = self.eval_rule(start_rule, bytes, 0, 0, &mut memo)?;
        let matched = res == Some(bytes.len());
        Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("matched", JsonValue::Bool(matched)),
            ("consumed", JsonValue::Int(res.unwrap_or(0) as i64)),
            ("memo_entries", JsonValue::Int(memo.len() as i64)),
        ]))
    }

    fn eval_rule(
        &self,
        name: &str,
        bytes: &[u8],
        pos: usize,
        depth: u64,
        memo: &mut BTreeMap<(String, usize), Option<usize>>,
    ) -> Result<Option<usize>, String> {
        if !peg_kernel::peg_depth_ok(depth) || !peg_kernel::peg_pos_ok(pos as u64, bytes.len() as u64) {
            return Err("PEG depth or position exceeded peg_kernel bounds".into());
        }
        let key = (name.to_string(), pos);
        if let Some(&cached) = memo.get(&key) {
            return Ok(cached);
        }
        let expr = self.rules.get(name).ok_or_else(|| format!("unknown PEG rule '{}'", name))?;
        let out = self.eval_expr(expr, bytes, pos, depth + 1, memo)?;
        memo.insert(key, out);
        Ok(out)
    }

    fn eval_expr(
        &self,
        expr: &PegExpr,
        bytes: &[u8],
        pos: usize,
        depth: u64,
        memo: &mut BTreeMap<(String, usize), Option<usize>>,
    ) -> Result<Option<usize>, String> {
        if !peg_kernel::peg_depth_ok(depth) {
            return Err("PEG recursion depth exceeded".into());
        }
        match expr {
            PegExpr::Lit(s) => {
                let sb = s.as_bytes();
                if pos + sb.len() <= bytes.len() && &bytes[pos..pos + sb.len()] == sb {
                    Ok(Some(pos + sb.len()))
                } else {
                    Ok(None)
                }
            }
            PegExpr::Any => Ok((pos < bytes.len()).then_some(pos + 1)),
            PegExpr::Range(lo, hi) => Ok(bytes.get(pos).filter(|&&b| b >= *lo && b <= *hi).map(|_| pos + 1)),
            PegExpr::Seq(items) => {
                let mut cur = pos;
                for it in items {
                    match self.eval_expr(it, bytes, cur, depth + 1, memo)? {
                        Some(np) => cur = np,
                        None => return Ok(None),
                    }
                }
                Ok(Some(cur))
            }
            PegExpr::Choice(alts) => {
                for a in alts {
                    if let Some(np) = self.eval_expr(a, bytes, pos, depth + 1, memo)? {
                        return Ok(Some(np));
                    }
                }
                Ok(None)
            }
            PegExpr::Star(inner) => {
                let mut cur = pos;
                while let Some(np) = self.eval_expr(inner, bytes, cur, depth + 1, memo)? {
                    if np == cur { break; }
                    cur = np;
                }
                Ok(Some(cur))
            }
            PegExpr::Plus(inner) => {
                let Some(mut cur) = self.eval_expr(inner, bytes, pos, depth + 1, memo)? else {
                    return Ok(None);
                };
                while let Some(np) = self.eval_expr(inner, bytes, cur, depth + 1, memo)? {
                    if np == cur { break; }
                    cur = np;
                }
                Ok(Some(cur))
            }
            PegExpr::Opt(inner) => Ok(Some(self.eval_expr(inner, bytes, pos, depth + 1, memo)?.unwrap_or(pos))),
            PegExpr::Rule(r) => self.eval_rule(r, bytes, pos, depth + 1, memo),
        }
    }
}
