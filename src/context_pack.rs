use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::code_nav::impact_analysis;
use crate::search_bm25::Bm25Index;

/// Packs the highest-signal workspace files (BM25 + reverse call-graph impact neighbors)
/// into a strict character/token budget (`~4 chars/token`).
pub fn pack_context(
    root: &Path,
    query: &str,
    target_fn: Option<&str>,
    token_budget: usize,
) -> Result<JsonValue, String> {
    let char_budget = token_budget.clamp(64, 100_000) * 4;
    let mut idx = Bm25Index::new();
    idx.index_directory(root);
    let search_res = idx.query(query, 24);

    let mut ordered: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if let Some(tf) = target_fn {
        if let Ok(imp) = impact_analysis(root, tf) {
            if let Some(JsonValue::Array(arr)) = imp.get("affected_files") {
                for f in arr {
                    if let Some(s) = f.as_str() {
                        if seen.insert(s.to_string()) {
                            ordered.push(s.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Some(JsonValue::Array(hits)) = search_res.get("hits") {
        for h in hits {
            if let Some(doc) = h.get("doc").and_then(|v| v.as_str()) {
                if seen.insert(doc.to_string()) {
                    ordered.push(doc.to_string());
                }
            }
        }
    }

    let mut packed = Vec::new();
    let mut used_chars = 0usize;
    for rel in ordered {
        if used_chars >= char_budget {
            break;
        }
        let full = root.join(&rel);
        let Ok(content) = fs::read_to_string(&full) else { continue };
        let remaining = char_budget - used_chars;
        let snippet: String = content.chars().take(remaining.min(1800)).collect();
        let len = snippet.len();
        used_chars += len;
        packed.push(JsonValue::obj(vec![
            ("file", JsonValue::Str(rel)),
            ("chars", JsonValue::Int(len as i64)),
            ("excerpt", JsonValue::Str(snippet)),
        ]));
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("token_budget", JsonValue::Int(token_budget as i64)),
        ("estimated_tokens_used", JsonValue::Int((used_chars / 4) as i64)),
        ("file_count", JsonValue::Int(packed.len() as i64)),
        ("files", JsonValue::Array(packed)),
    ]))
}
