use fang::json::JsonValue;

/// Zero-dependency XML/HTML tag & attribute extractor returning structured JSON.
pub fn parse_xml_elements(raw: &str) -> JsonValue {
    let mut elements = Vec::new();
    let mut rest = raw;
    while let Some(open) = rest.find('<') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else {
            break;
        };
        let inside = after[..close].trim();
        rest = &after[close + 1..];
        if inside.is_empty() || inside.starts_with('/') || inside.starts_with('!') || inside.starts_with('?') {
            continue;
        }
        let self_closing = inside.ends_with('/');
        let clean = inside.trim_end_matches('/').trim();
        let mut parts = clean.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };
        let attr_str = clean[tag.len()..].trim();
        let mut attrs = Vec::new();
        let mut a_rest = attr_str;
        while let Some(eq) = a_rest.find('=') {
            let key = a_rest[..eq].trim().to_string();
            let after_eq = a_rest[eq + 1..].trim_start();
            if let Some(q) = after_eq.chars().next().filter(|&c| c == '"' || c == '\'') {
                let inner = &after_eq[1..];
                if let Some(end_q) = inner.find(q) {
                    attrs.push((key, JsonValue::Str(inner[..end_q].to_string())));
                    a_rest = &inner[end_q + 1..];
                    continue;
                }
            }
            break;
        }
        let text = if self_closing {
            String::new()
        } else {
            rest.split('<').next().unwrap_or("").trim().to_string()
        };
        elements.push(JsonValue::obj(vec![
            ("tag", JsonValue::Str(tag.to_string())),
            ("self_closing", JsonValue::Bool(self_closing)),
            ("attributes", JsonValue::Object(attrs)),
            ("text", JsonValue::Str(text)),
        ]));
    }

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("count", JsonValue::Int(elements.len() as i64)),
        ("elements", JsonValue::Array(elements)),
    ])
}

/// Renders a crisp self-contained dark-theme SVG bar chart for reports & CLI.
pub fn render_svg_bar_chart(title: &str, items: &[(String, f64)]) -> String {
    let w = 640usize;
    let row_h = 28usize;
    let h = 56 + items.len().max(1) * row_h;
    let max_val = items.iter().map(|(_, v)| *v).fold(1.0f64, f64::max);
    let label_w = 180.0f64;
    let bar_max_w = 380.0f64;

    let mut out = format!(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {} {}' width='100%' style='background:#0f172a;border-radius:10px;font-family:system-ui'>\n\
         <text x='16' y='28' fill='#f8fafc' font-size='14' font-weight='600'>{}</text>\n",
        w,
        h,
        title.replace('<', "&lt;").replace('>', "&gt;")
    );
    for (i, (label, val)) in items.iter().enumerate() {
        let y = 44 + i * row_h;
        let bw = ((*val / max_val) * bar_max_w).max(2.0);
        let esc = label.replace('<', "&lt;").replace('>', "&gt;");
        out.push_str(&format!(
            "<text x='16' y='{}' fill='#cbd5e1' font-size='11'>{}</text>\n\
             <rect x='{:.0}' y='{}' width='{:.1}' height='16' rx='4' fill='#38bdf8'/>\n\
             <text x='{:.1}' y='{}' fill='#94a3b8' font-size='11'>{:.0}</text>\n",
            y + 12,
            esc,
            label_w,
            y,
            bw,
            label_w + bw + 8.0,
            y + 12,
            val
        ));
    }
    out.push_str("</svg>");
    out
}
