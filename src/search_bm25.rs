use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::verified_kernel::search_kernel;

#[derive(Debug, Clone)]
struct DocEntry {
    id: String,
    text: String,
    len: usize,
    tfs: BTreeMap<String, usize>,
}

/// Zero-dependency inverted-index BM25 full-text search engine guarded by `search_kernel`.
#[derive(Debug, Clone, Default)]
pub struct Bm25Index {
    docs: Vec<DocEntry>,
    postings: BTreeMap<String, Vec<usize>>,
    total_terms: usize,
}

fn tokenize(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in raw.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if search_kernel::term_len_ok(cur.len() as u64) {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    out
}

impl Bm25Index {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_doc(&mut self, id: impl Into<String>, text: impl Into<String>) {
        let text_s = text.into();
        let toks = tokenize(&text_s);
        let mut tfs: BTreeMap<String, usize> = BTreeMap::new();
        for t in &toks {
            *tfs.entry(t.clone()).or_insert(0) += 1;
        }
        let doc_idx = self.docs.len();
        for term in tfs.keys() {
            self.postings.entry(term.clone()).or_default().push(doc_idx);
        }
        self.total_terms += toks.len();
        self.docs.push(DocEntry {
            id: id.into(),
            text: text_s,
            len: toks.len(),
            tfs,
        });
    }

    pub fn index_directory(&mut self, root: &Path) {
        fn walk(idx: &mut Bm25Index, root: &Path, dir: &Path) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().to_string();
                if p.is_dir() {
                    if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".fang-cache" | ".fang-blood-cache") {
                        continue;
                    }
                    walk(idx, root, &p);
                } else {
                    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                    if matches!(ext, "rs" | "fg" | "fbg" | "md" | "toml") {
                        if let Ok(text) = fs::read_to_string(&p) {
                            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string().replace('\\', "/");
                            idx.add_doc(rel, text);
                        }
                    }
                }
            }
        }
        walk(self, root, root);
    }

    pub fn query(&self, raw_query: &str, top_k: usize) -> JsonValue {
        let k = search_kernel::clamp_top_k(top_k as u64) as usize;
        let q_terms: BTreeSet<String> = tokenize(raw_query).into_iter().collect();
        let n_docs = self.docs.len() as f64;
        let avg_dl = if self.docs.is_empty() { 1.0 } else { (self.total_terms as f64) / n_docs };
        let k1 = 1.5f64;
        let b = 0.75f64;

        let mut scores: BTreeMap<usize, f64> = BTreeMap::new();
        for term in &q_terms {
            let Some(post) = self.postings.get(term) else { continue };
            let df = post.len() as f64;
            let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln().max(0.0);
            for &doc_idx in post {
                let d = &self.docs[doc_idx];
                let tf = d.tfs.get(term).copied().unwrap_or(0) as f64;
                let _tf_bound = search_kernel::bm25_tf_scaled((tf as u64).min(10000));
                let denom = tf + k1 * (1.0 - b + b * ((d.len as f64) / avg_dl.max(1.0)));
                let contrib = idf * ((tf * (k1 + 1.0)) / denom.max(0.0001));
                *scores.entry(doc_idx).or_insert(0.0) += contrib;
            }
        }

        let mut ranked: Vec<(usize, f64)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(k);

        let first_q = q_terms.iter().next().cloned().unwrap_or_default();
        let hits: Vec<JsonValue> = ranked
            .into_iter()
            .map(|(doc_idx, score)| {
                let d = &self.docs[doc_idx];
                let snippet = d
                    .text
                    .lines()
                    .find(|l| !first_q.is_empty() && l.to_ascii_lowercase().contains(&first_q))
                    .unwrap_or_else(|| d.text.lines().next().unwrap_or(""))
                    .trim()
                    .chars()
                    .take(120)
                    .collect::<String>();
                JsonValue::obj(vec![
                    ("doc", JsonValue::Str(d.id.clone())),
                    ("score_x1000", JsonValue::Int((score * 1000.0).round() as i64)),
                    ("snippet", JsonValue::Str(snippet)),
                ])
            })
            .collect();

        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("docs_indexed", JsonValue::Int(self.docs.len() as i64)),
            ("query", JsonValue::Str(raw_query.into())),
            ("hit_count", JsonValue::Int(hits.len() as i64)),
            ("hits", JsonValue::Array(hits)),
        ])
    }
}
