use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fang::json::JsonValue;

use crate::verified_kernel::automata_kernel;

#[derive(Debug, Clone)]
struct NfaState {
    eps: Vec<usize>,
    trans: Option<(Option<u8>, usize)>, // None = wildcard '.'
}

#[derive(Debug, Clone)]
struct Nfa {
    states: Vec<NfaState>,
    start: usize,
    accept: usize,
}

fn new_state(states: &mut Vec<NfaState>) -> usize {
    let id = states.len();
    states.push(NfaState { eps: Vec::new(), trans: None });
    id
}

fn compile_nfa(pattern: &str) -> Result<Nfa, String> {
    let mut states = Vec::new();
    let bytes = pattern.as_bytes();
    let mut pos = 0usize;

    fn parse_alt(bytes: &[u8], pos: &mut usize, st: &mut Vec<NfaState>) -> Result<(usize, usize), String> {
        let mut cur = parse_cat(bytes, pos, st)?;
        while *pos < bytes.len() && bytes[*pos] == b'|' {
            *pos += 1;
            let rhs = parse_cat(bytes, pos, st)?;
            let s = new_state(st);
            let e = new_state(st);
            st[s].eps.extend([cur.0, rhs.0]);
            st[cur.1].eps.push(e);
            st[rhs.1].eps.push(e);
            cur = (s, e);
        }
        Ok(cur)
    }

    fn parse_cat(bytes: &[u8], pos: &mut usize, st: &mut Vec<NfaState>) -> Result<(usize, usize), String> {
        let mut acc: Option<(usize, usize)> = None;
        while *pos < bytes.len() && bytes[*pos] != b'|' && bytes[*pos] != b')' {
            let atom = parse_quant(bytes, pos, st)?;
            acc = Some(match acc {
                None => atom,
                Some((s1, e1)) => {
                    st[e1].eps.push(atom.0);
                    (s1, atom.1)
                }
            });
        }
        Ok(acc.unwrap_or_else(|| {
            let s = new_state(st);
            (s, s)
        }))
    }

    fn parse_quant(bytes: &[u8], pos: &mut usize, st: &mut Vec<NfaState>) -> Result<(usize, usize), String> {
        let base = if bytes[*pos] == b'(' {
            *pos += 1;
            let inner = parse_alt(bytes, pos, st)?;
            if *pos >= bytes.len() || bytes[*pos] != b')' {
                return Err("unclosed '(' in regex".into());
            }
            *pos += 1;
            inner
        } else {
            let c = if bytes[*pos] == b'.' { None } else { Some(bytes[*pos]) };
            *pos += 1;
            let s = new_state(st);
            let e = new_state(st);
            st[s].trans = Some((c, e));
            (s, e)
        };
        if *pos < bytes.len() {
            match bytes[*pos] {
                b'*' => {
                    *pos += 1;
                    let s = new_state(st);
                    let e = new_state(st);
                    st[s].eps.extend([base.0, e]);
                    st[base.1].eps.extend([base.0, e]);
                    return Ok((s, e));
                }
                b'+' => {
                    *pos += 1;
                    let s = new_state(st);
                    let e = new_state(st);
                    st[s].eps.push(base.0);
                    st[base.1].eps.extend([base.0, e]);
                    return Ok((s, e));
                }
                b'?' => {
                    *pos += 1;
                    let s = new_state(st);
                    let e = new_state(st);
                    st[s].eps.extend([base.0, e]);
                    st[base.1].eps.push(e);
                    return Ok((s, e));
                }
                _ => {}
            }
        }
        Ok(base)
    }

    let (start, accept) = parse_alt(bytes, &mut pos, &mut states)?;
    Ok(Nfa { states, start, accept })
}

fn eps_closure(nfa: &Nfa, seeds: &[usize]) -> BTreeSet<usize> {
    let mut set = BTreeSet::new();
    let mut stack: Vec<usize> = seeds.to_vec();
    while let Some(s) = stack.pop() {
        if set.insert(s) {
            for &nxt in &nfa.states[s].eps {
                stack.push(nxt);
            }
        }
    }
    set
}

/// Linear-time `O(n)` deterministic finite automaton (immune to ReDoS) guarded by `automata_kernel`.
#[derive(Debug, Clone)]
pub struct Dfa {
    trans: Vec<BTreeMap<u8, usize>>,
    wildcard: Vec<Option<usize>>,
    accept: Vec<bool>,
}

impl Dfa {
    pub fn compile(pattern: &str) -> Result<Self, String> {
        let nfa = compile_nfa(pattern)?;
        let start_set = eps_closure(&nfa, &[nfa.start]);
        let mut id_map: BTreeMap<Vec<usize>, usize> = BTreeMap::new();
        let mut queue = VecDeque::new();
        let start_key: Vec<usize> = start_set.iter().copied().collect();
        id_map.insert(start_key.clone(), 0);
        queue.push_back(start_key);

        let mut trans: Vec<BTreeMap<u8, usize>> = Vec::new();
        let mut wildcard: Vec<Option<usize>> = Vec::new();
        let mut accept: Vec<bool> = Vec::new();

        while let Some(cur_set) = queue.pop_front() {
            let is_acc = cur_set.contains(&nfa.accept);
            accept.push(is_acc);
            let mut exact: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
            let mut wild_targets: Vec<usize> = Vec::new();
            for &s in &cur_set {
                if let Some((ch_opt, tgt)) = nfa.states[s].trans {
                    match ch_opt {
                        Some(b) => exact.entry(b).or_default().push(tgt),
                        None => wild_targets.push(tgt),
                    }
                }
            }
            let mut row = BTreeMap::new();
            for (b, mut tgts) in exact {
                tgts.extend_from_slice(&wild_targets);
                let next_key: Vec<usize> = eps_closure(&nfa, &tgts).into_iter().collect();
                let next_id = if let Some(&existing) = id_map.get(&next_key) {
                    existing
                } else {
                    if id_map.len() >= automata_kernel::MAX_DFA_STATES as usize {
                        return Err("DFA exceeded MAX_DFA_STATES (512)".into());
                    }
                    let nid = id_map.len();
                    id_map.insert(next_key.clone(), nid);
                    queue.push_back(next_key);
                    nid
                };
                row.insert(b, next_id);
            }
            let wild_next = if !wild_targets.is_empty() {
                let next_key: Vec<usize> = eps_closure(&nfa, &wild_targets).into_iter().collect();
                let nid = if let Some(&existing) = id_map.get(&next_key) {
                    existing
                } else {
                    if id_map.len() >= automata_kernel::MAX_DFA_STATES as usize {
                        return Err("DFA exceeded MAX_DFA_STATES (512)".into());
                    }
                    let nid = id_map.len();
                    id_map.insert(next_key.clone(), nid);
                    queue.push_back(next_key);
                    nid
                };
                Some(nid)
            } else {
                None
            };
            trans.push(row);
            wildcard.push(wild_next);
        }
        Ok(Self { trans, wildcard, accept })
    }

    pub fn is_full_match(&self, input: &str) -> Result<bool, String> {
        let bytes = input.as_bytes();
        if !automata_kernel::dfa_step_budget_ok(bytes.len() as u64, bytes.len() as u64)
            || bytes.len() > automata_kernel::MAX_INPUT_LEN as usize
        {
            return Err("input exceeds MAX_INPUT_LEN (65536)".into());
        }
        let mut state = 0usize;
        for &b in bytes {
            if !automata_kernel::dfa_state_ok(state as u64, self.trans.len() as u64) {
                return Ok(false);
            }
            let next = self.trans[state].get(&b).copied().or(self.wildcard[state]);
            match next {
                Some(ns) => state = ns,
                None => return Ok(false),
            }
        }
        Ok(self.accept.get(state).copied().unwrap_or(false))
    }

    pub fn state_count(&self) -> usize {
        self.trans.len()
    }
}

/// Tokenizes `input` into whitespace-separated tokens matched against named DFA rules.
pub fn lex_with_rules(rules: &[(&str, &str)], input: &str) -> Result<JsonValue, String> {
    let mut compiled = Vec::new();
    for &(name, pat) in rules {
        compiled.push((name, Dfa::compile(pat)?));
    }
    let mut tokens = Vec::new();
    let total = input.len() as u64;
    let mut pos = 0usize;
    for chunk in input.split_whitespace() {
        let rel = input[pos..].find(chunk).unwrap_or(0);
        let start = pos + rel;
        let end = start + chunk.len();
        pos = end;
        let kind = compiled
            .iter()
            .find(|(_, dfa)| dfa.is_full_match(chunk).unwrap_or(false))
            .map(|(n, _)| *n)
            .unwrap_or("UNKNOWN");
        if automata_kernel::token_span_ok(start as u64, end as u64, total) {
            tokens.push(JsonValue::obj(vec![
                ("kind", JsonValue::Str(kind.into())),
                ("text", JsonValue::Str(chunk.into())),
                ("start", JsonValue::Int(start as i64)),
                ("end", JsonValue::Int(end as i64)),
            ]));
        }
    }
    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("token_count", JsonValue::Int(tokens.len() as i64)),
        ("tokens", JsonValue::Array(tokens)),
    ]))
}
