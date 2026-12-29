use std::collections::BTreeMap;

fn escape_value(raw: &str, mode: &str) -> String {
    match mode {
        "html" => raw
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;"),
        "json" => raw.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"),
        _ => raw.to_string(),
    }
}

/// Safe zero-dependency Mustache-lite renderer supporting `{{var}}`, `{{#if key}}...{{/if}}`,
/// and `{{#each list}}...{{/each}}` with optional `html`/`json` auto-escaping.
pub fn render_template(
    tpl: &str,
    vars: &BTreeMap<String, String>,
    lists: &BTreeMap<String, Vec<String>>,
    escape_mode: &str,
) -> String {
    let mut out = tpl.to_string();

    // Process `{{#if key}}...{{/if}}` blocks.
    while let Some(start) = out.find("{{#if ") {
        let Some(tag_end) = out[start..].find("}}").map(|i| start + i) else { break };
        let key = out[start + 6..tag_end].trim().to_string();
        let close_tag = "{{/if}}";
        let Some(end) = out[tag_end + 2..].find(close_tag).map(|i| tag_end + 2 + i) else { break };
        let body = out[tag_end + 2..end].to_string();
        let truthy = vars
            .get(&key)
            .map(|v| !v.is_empty() && v != "false" && v != "0")
            .unwrap_or(false);
        let replacement = if truthy { body } else { String::new() };
        out.replace_range(start..end + close_tag.len(), &replacement);
    }

    // Process `{{#each key}}...{{/each}}` blocks (`{{.}}` expands current item).
    while let Some(start) = out.find("{{#each ") {
        let Some(tag_end) = out[start..].find("}}").map(|i| start + i) else { break };
        let key = out[start + 8..tag_end].trim().to_string();
        let close_tag = "{{/each}}";
        let Some(end) = out[tag_end + 2..].find(close_tag).map(|i| tag_end + 2 + i) else { break };
        let body = out[tag_end + 2..end].to_string();
        let mut rendered = String::new();
        if let Some(items) = lists.get(&key) {
            for item in items {
                rendered.push_str(&body.replace("{{.}}", &escape_value(item, escape_mode)));
            }
        }
        out.replace_range(start..end + close_tag.len(), &rendered);
    }

    // Replace `{{var}}`.
    let mut final_out = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(open) = rest.find("{{") {
        final_out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        if let Some(close) = after.find("}}") {
            let key = after[..close].trim();
            if let Some(val) = vars.get(key) {
                final_out.push_str(&escape_value(val, escape_mode));
            }
            rest = &after[close + 2..];
        } else {
            final_out.push_str(&rest[open..]);
            rest = "";
        }
    }
    final_out.push_str(rest);
    final_out
}
