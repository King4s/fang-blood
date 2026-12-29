use std::fs;
use std::path::Path;

use fang::json::JsonValue;

#[derive(Debug, Clone)]
pub struct DerivedStruct {
    pub name: String,
    pub derives: Vec<String>,
    pub fields: Vec<(String, String)>,
}

fn map_fang_type_to_rust(ty: &str) -> &str {
    match ty.trim() {
        "String" | "&str" => "String",
        "bool" => "bool",
        "i64" => "i64",
        "u64" => "u64",
        "i32" => "i32",
        "u32" => "u32",
        "f64" => "f64",
        other => other,
    }
}

pub fn parse_derived_structs(source: &str) -> Vec<DerivedStruct> {
    let mut out = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        let derive_raw = trimmed
            .strip_prefix("//@derive(")
            .or_else(|| trimmed.strip_prefix("@derive("))
            .and_then(|s| s.strip_suffix(')'));
        if let Some(d_str) = derive_raw {
            let derives: Vec<String> = d_str
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim().is_empty() {
                j += 1;
            }
            if j < lines.len() && lines[j].trim().contains("struct ") {
                let header = lines[j].trim();
                let name = header
                    .split("struct ")
                    .nth(1)
                    .unwrap_or("")
                    .split('{')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mut body = String::new();
                let mut k = j;
                while k < lines.len() {
                    body.push_str(lines[k]);
                    body.push('\n');
                    if lines[k].contains('}') {
                        break;
                    }
                    k += 1;
                }
                let inner = body
                    .split_once('{')
                    .and_then(|(_, r)| r.split_once('}'))
                    .map(|(mid, _)| mid)
                    .unwrap_or("");
                let mut fields = Vec::new();
                for part in inner.split(',') {
                    let pt = part.trim();
                    if pt.is_empty() || pt.starts_with("//") {
                        continue;
                    }
                    if let Some((fname, ftype)) = pt.split_once(':') {
                        let clean_name = fname
                            .trim()
                            .trim_start_matches("pub ")
                            .trim()
                            .to_string();
                        let clean_ty = map_fang_type_to_rust(ftype).to_string();
                        if !clean_name.is_empty() && !clean_ty.is_empty() {
                            fields.push((clean_name, clean_ty));
                        }
                    }
                }
                if !name.is_empty() {
                    out.push(DerivedStruct {
                        name,
                        derives,
                        fields,
                    });
                }
                i = k + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn emit_json_parser_helper() -> &'static str {
    "fn _fb_parse_json_obj(raw: &str) -> Result<Vec<(String, String)>, String> {\n\
    let s = raw.trim();\n\
    let inner = s.strip_prefix('{').and_then(|x| x.strip_suffix('}'))\n\
        .ok_or_else(|| \"expected JSON object\".to_string())?.trim();\n\
    let mut out: Vec<(String, String)> = Vec::new();\n\
    if inner.is_empty() { return Ok(out); }\n\
    let bytes = inner.as_bytes();\n\
    let mut i = 0usize;\n\
    while i < bytes.len() {\n\
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') { i += 1; }\n\
        if i >= bytes.len() { break; }\n\
        if bytes[i] != b'\"' { return Err(\"expected quoted JSON key\".to_string()); }\n\
        i += 1;\n\
        let mut key = String::new();\n\
        while i < bytes.len() && bytes[i] != b'\"' {\n\
            if bytes[i] == b'\\\\' && i + 1 < bytes.len() { i += 1; }\n\
            key.push(bytes[i] as char);\n\
            i += 1;\n\
        }\n\
        if i >= bytes.len() { return Err(\"unterminated JSON key\".to_string()); }\n\
        i += 1;\n\
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }\n\
        if i >= bytes.len() || bytes[i] != b':' { return Err(\"expected ':' after key\".to_string()); }\n\
        i += 1;\n\
        while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }\n\
        let val = if i < bytes.len() && bytes[i] == b'\"' {\n\
            i += 1;\n\
            let mut v = String::new();\n\
            while i < bytes.len() && bytes[i] != b'\"' {\n\
                if bytes[i] == b'\\\\' && i + 1 < bytes.len() {\n\
                    i += 1;\n\
                    v.push(match bytes[i] { b'n' => '\\n', b'r' => '\\r', b't' => '\\t', other => other as char });\n\
                } else {\n\
                    v.push(bytes[i] as char);\n\
                }\n\
                i += 1;\n\
            }\n\
            if i >= bytes.len() { return Err(\"unterminated JSON string\".to_string()); }\n\
            i += 1;\n\
            v\n\
        } else {\n\
            let start = i;\n\
            while i < bytes.len() && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() { i += 1; }\n\
            inner[start..i].to_string()\n\
        };\n\
        out.push((key, val));\n\
    }\n\
    Ok(out)\n\
}\n\n"
}

fn emit_struct_code(st: &DerivedStruct) -> String {
    let mut out = String::new();
    out.push_str(&format!("#[derive(Debug, Clone, PartialEq)]\npub struct {} {{\n", st.name));
    for (fname, ftype) in &st.fields {
        out.push_str(&format!("    pub {}: {},\n", fname, ftype));
    }
    out.push_str("}\n\n");

    let has = |k: &str| st.derives.iter().any(|d| d.eq_ignore_ascii_case(k));

    if has("Json") {
        out.push_str(&format!("impl {} {{\n", st.name));
        out.push_str("    pub fn to_json(&self) -> String {\n");
        out.push_str("        let mut parts: Vec<String> = Vec::new();\n");
        for (fname, ftype) in &st.fields {
            if ftype == "String" {
                out.push_str(&format!(
                    "        parts.push(format!(\"\\\"{0}\\\":\\\"{{}}\\\"\", self.{0}.replace('\\\\', \"\\\\\\\\\").replace('\"', \"\\\\\\\"\")));\n",
                    fname
                ));
            } else {
                out.push_str(&format!(
                    "        parts.push(format!(\"\\\"{0}\\\":{{}}\", self.{0}));\n",
                    fname
                ));
            }
        }
        out.push_str("        format!(\"{{{}}}\", parts.join(\",\"))\n");
        out.push_str("    }\n\n");
        out.push_str("    pub fn from_json(raw: &str) -> Result<Self, String> {\n");
        out.push_str("        let pairs = _fb_parse_json_obj(raw)?;\n");
        out.push_str("        let find = |k: &str| pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v.as_str());\n");
        out.push_str("        Ok(Self {\n");
        for (fname, ftype) in &st.fields {
            if ftype == "String" {
                out.push_str(&format!(
                    "            {0}: find(\"{0}\").ok_or_else(|| \"missing {0}\".to_string())?.to_string(),\n",
                    fname
                ));
            } else {
                out.push_str(&format!(
                    "            {0}: find(\"{0}\").ok_or_else(|| \"missing {0}\".to_string())?.parse::<{1}>().map_err(|_| \"invalid {0}\".to_string())?,\n",
                    fname, ftype
                ));
            }
        }
        out.push_str("        })\n    }\n}\n\n");
    }

    if has("Cli") {
        out.push_str(&format!("impl {} {{\n", st.name));
        out.push_str("    pub fn from_args(args: &[String]) -> Result<Self, String> {\n");
        for (fname, ftype) in &st.fields {
            out.push_str(&format!(
                "        let mut f_{0}: Option<{1}> = None;\n",
                fname, ftype
            ));
        }
        out.push_str("        let mut i = 0usize;\n");
        out.push_str("        while i + 1 < args.len() {\n");
        out.push_str("            let flag = args[i].as_str();\n");
        out.push_str("            let val = args[i + 1].as_str();\n");
        out.push_str("            match flag {\n");
        for (fname, ftype) in &st.fields {
            let flag_name = fname.replace('_', "-");
            if ftype == "String" {
                out.push_str(&format!(
                    "                \"--{}\" => {{ f_{} = Some(val.to_string()); i += 2; }}\n",
                    flag_name, fname
                ));
            } else {
                out.push_str(&format!(
                    "                \"--{0}\" => {{ f_{1} = Some(val.parse::<{2}>().map_err(|_| format!(\"invalid --{0}\"))?); i += 2; }}\n",
                    flag_name, fname, ftype
                ));
            }
        }
        out.push_str("                _ => { i += 1; }\n");
        out.push_str("            }\n");
        out.push_str("        }\n");
        out.push_str("        Ok(Self {\n");
        for (fname, _) in &st.fields {
            out.push_str(&format!(
                "            {0}: f_{0}.ok_or_else(|| \"missing --{1}\".to_string())?,\n",
                fname,
                fname.replace('_', "-")
            ));
        }
        out.push_str("        })\n    }\n}\n\n");
    }

    if has("KvRow") {
        out.push_str(&format!("impl {} {{\n", st.name));
        out.push_str("    pub fn to_kv_pairs(&self) -> Vec<(String, String)> {\n");
        out.push_str("        vec![\n");
        for (fname, _) in &st.fields {
            out.push_str(&format!(
                "            (\"{0}\".to_string(), self.{0}.to_string()),\n",
                fname
            ));
        }
        out.push_str("        ]\n    }\n");
        out.push_str("    pub fn from_kv_pairs(pairs: &[(String, String)]) -> Result<Self, String> {\n");
        out.push_str("        let find = |k: &str| pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v.as_str());\n");
        out.push_str("        Ok(Self {\n");
        for (fname, ftype) in &st.fields {
            if ftype == "String" {
                out.push_str(&format!(
                    "            {0}: find(\"{0}\").ok_or_else(|| \"missing {0}\".to_string())?.to_string(),\n",
                    fname
                ));
            } else {
                out.push_str(&format!(
                    "            {0}: find(\"{0}\").ok_or_else(|| \"missing {0}\".to_string())?.parse::<{1}>().map_err(|_| \"invalid {0}\".to_string())?,\n",
                    fname, ftype
                ));
            }
        }
        out.push_str("        })\n    }\n}\n\n");
    }

    if has("HttpApi") {
        let lower = st.name.to_ascii_lowercase();
        out.push_str(&format!(
            "pub struct {name}LoopbackApi {{\n    store: Vec<{name}>,\n}}\n\n\
            impl {name}LoopbackApi {{\n\
                pub fn new() -> Self {{ Self {{ store: Vec::new() }} }}\n\
                pub fn get(&self, idx: usize) -> (u16, Option<&{name}>) {{\n\
                    match self.store.get(idx) {{ Some(item) => (200, Some(item)), None => (404, None) }}\n\
                }}\n\
                pub fn post(&mut self, item: {name}) -> (u16, String) {{\n\
                    self.store.push(item);\n\
                    (201, \"\\\"created\\\"\".to_string())\n\
                }}\n\
                pub fn delete(&mut self, idx: usize) -> (u16, bool) {{\n\
                    if idx < self.store.len() {{ self.store.remove(idx); (200, true) }} else {{ (404, false) }}\n\
                }}\n\
                pub fn list_count(&self) -> (u16, usize) {{\n\
                    (200, self.store.len())\n\
                }}\n\
                pub fn route_path() -> &'static str {{ \"/{lower}s\" }}\n\
            }}\n\n",
            name = st.name,
            lower = lower
        ));
    }

    out
}

fn sample_literal_for_type(ty: &str, name: &str) -> String {
    match ty {
        "String" => format!("\"{}\".to_string()", name),
        "bool" => "true".into(),
        "f64" => "1.5".into(),
        _ => "42".into(),
    }
}

pub fn generate_derives_file(entry: &Path, out_dir: &Path) -> Result<JsonValue, String> {
    let source = fs::read_to_string(entry)
        .map_err(|e| format!("failed to read '{}': {}", entry.display(), e))?;
    let structs = parse_derived_structs(&source);
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create '{}': {}", out_dir.display(), e))?;
    let stem = entry
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("module");

    let mut code = String::from(
        "#![forbid(unsafe_code)]\n// Generated by `fang-blood derive` (zero external crates)\n\n",
    );
    if structs
        .iter()
        .any(|st| st.derives.iter().any(|d| d.eq_ignore_ascii_case("Json")))
    {
        code.push_str(emit_json_parser_helper());
    }
    let mut names = Vec::new();
    for st in &structs {
        names.push(JsonValue::Str(st.name.clone()));
        code.push_str(&emit_struct_code(st));
    }

    if let Some(first) = structs.first() {
        let has = |k: &str| first.derives.iter().any(|d| d.eq_ignore_ascii_case(k));
        code.push_str("#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn generated_roundtrip_smoke() {\n");
        let field_inits: Vec<String> = first
            .fields
            .iter()
            .map(|(n, t)| format!("{}: {}", n, sample_literal_for_type(t, n)))
            .collect();
        code.push_str(&format!(
            "        let sample = {} {{ {} }};\n",
            first.name,
            field_inits.join(", ")
        ));
        if has("Json") {
            code.push_str(&format!(
                "        let encoded = sample.to_json();\n        let decoded = {}::from_json(&encoded).unwrap();\n        assert_eq!(decoded, sample);\n",
                first.name
            ));
        }
        if has("KvRow") {
            code.push_str(&format!(
                "        let kv = sample.to_kv_pairs();\n        assert_eq!({}::from_kv_pairs(&kv).unwrap(), sample);\n",
                first.name
            ));
        }
        if has("HttpApi") {
            code.push_str(&format!(
                "        let mut api = {}LoopbackApi::new();\n        assert_eq!(api.list_count(), (200, 0));\n        assert_eq!(api.post(sample.clone()).0, 201);\n        assert_eq!(api.get(0).1, Some(&sample));\n        assert_eq!(api.delete(0), (200, true));\n        assert_eq!(api.get(0), (404, None));\n",
                first.name
            ));
        }
        code.push_str("    }\n}\n");
    }

    let out_path = out_dir.join(format!("{}_derived.rs", stem));
    fs::write(&out_path, code).map_err(|e| format!("failed to write '{}': {}", out_path.display(), e))?;

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("structs_count", JsonValue::Int(structs.len() as i64)),
        ("structs", JsonValue::Array(names)),
        ("output_path", JsonValue::Str(out_path.display().to_string().replace('\\', "/"))),
    ]))
}
