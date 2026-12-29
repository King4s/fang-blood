use std::collections::BTreeSet;

use fang::json::JsonValue;

/// Verifies `backward`, `forward`, or `full` schema evolution compatibility between
/// two JSON Schema objects (detects removed required fields, type changes, newly required fields).
pub fn check_schema_evolution(old_schema: &JsonValue, new_schema: &JsonValue, mode: &str) -> JsonValue {
    let mut issues: Vec<JsonValue> = Vec::new();
    let req_set = |s: &JsonValue| -> BTreeSet<String> {
        match s.get("required") {
            Some(JsonValue::Array(arr)) => arr.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
            _ => BTreeSet::new(),
        }
    };
    let old_req = req_set(old_schema);
    let new_req = req_set(new_schema);
    let check_back = mode == "backward" || mode == "full";
    let check_fwd = mode == "forward" || mode == "full";

    if check_back {
        // Old data lacks newly required fields.
        for f in new_req.difference(&old_req) {
            issues.push(JsonValue::obj(vec![
                ("kind", JsonValue::Str("new_required_field".into())),
                ("field", JsonValue::Str(f.clone())),
            ]));
        }
    }
    if check_fwd {
        // Old readers expect removed required fields.
        for f in old_req.difference(&new_req) {
            issues.push(JsonValue::obj(vec![
                ("kind", JsonValue::Str("removed_required_field".into())),
                ("field", JsonValue::Str(f.clone())),
            ]));
        }
    }

    if let (Some(JsonValue::Object(old_props)), Some(JsonValue::Object(new_props))) =
        (old_schema.get("properties"), new_schema.get("properties"))
    {
        for (name, old_p) in old_props {
            if let Some((_, new_p)) = new_props.iter().find(|(k, _)| k == name) {
                let ot = old_p.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let nt = new_p.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if !ot.is_empty() && !nt.is_empty() && ot != nt {
                    issues.push(JsonValue::obj(vec![
                        ("kind", JsonValue::Str("type_changed".into())),
                        ("field", JsonValue::Str(name.clone())),
                        ("from", JsonValue::Str(ot.into())),
                        ("to", JsonValue::Str(nt.into())),
                    ]));
                }
                if check_back {
                    if let (Some(JsonValue::Int(om)), Some(JsonValue::Int(nm))) =
                        (old_p.get("minimum"), new_p.get("minimum"))
                    {
                        if nm > om {
                            issues.push(JsonValue::obj(vec![
                                ("kind", JsonValue::Str("minimum_tightened".into())),
                                ("field", JsonValue::Str(name.clone())),
                            ]));
                        }
                    }
                }
            } else if check_fwd {
                issues.push(JsonValue::obj(vec![
                    ("kind", JsonValue::Str("field_removed".into())),
                    ("field", JsonValue::Str(name.clone())),
                ]));
            }
        }
    }

    let ok = issues.is_empty();
    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("compatible", JsonValue::Bool(ok)),
        ("mode", JsonValue::Str(mode.into())),
        ("issue_count", JsonValue::Int(issues.len() as i64)),
        ("issues", JsonValue::Array(issues)),
    ])
}
