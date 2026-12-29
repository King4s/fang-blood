use std::fs;
use std::path::Path;

use fang::json::JsonValue;

use crate::derive_gen::parse_derived_structs;
use crate::doc_auth::validate_json_schema;

/// Generates an OpenAPI 3.1.0 JSON specification from `//@derive(HttpApi)` structs
/// inside a Fang `.fg` file.
pub fn generate_openapi_from_file(fg_path: &Path) -> Result<JsonValue, String> {
    let src = fs::read_to_string(fg_path).map_err(|e| format!("failed reading '{}': {}", fg_path.display(), e))?;
    let structs = parse_derived_structs(&src);
    let mut schemas = Vec::new();
    let mut paths = Vec::new();

    for st in &structs {
        let mut props = Vec::new();
        let mut req = Vec::new();
        for (fname, fty) in &st.fields {
            let jty = match fty.as_str() {
                "i64" | "u64" | "i32" | "u32" => "integer",
                "bool" => "boolean",
                _ => "string",
            };
            props.push((fname.clone(), JsonValue::obj(vec![("type", JsonValue::Str(jty.into()))])));
            req.push(JsonValue::Str(fname.clone()));
        }
        schemas.push((
            st.name.clone(),
            JsonValue::obj(vec![
                ("type", JsonValue::Str("object".into())),
                ("required", JsonValue::Array(req)),
                ("properties", JsonValue::Object(props)),
            ]),
        ));
        let route = format!("/{}", st.name.to_ascii_lowercase());
        paths.push((
            route,
            JsonValue::obj(vec![
                ("get", JsonValue::obj(vec![("summary", JsonValue::Str(format!("List {}", st.name)))])),
                ("post", JsonValue::obj(vec![("summary", JsonValue::Str(format!("Create {}", st.name)))])),
            ]),
        ));
    }

    Ok(JsonValue::obj(vec![
        ("openapi", JsonValue::Str("3.1.0".into())),
        ("info", JsonValue::obj(vec![
            ("title", JsonValue::Str(fg_path.file_stem().and_then(|s| s.to_str()).unwrap_or("api").into())),
            ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
        ])),
        ("paths", JsonValue::Object(paths)),
        ("components", JsonValue::obj(vec![("schemas", JsonValue::Object(schemas))])),
    ]))
}

/// Validates an example JSON payload against a named schema inside a generated OpenAPI 3.1 document.
pub fn validate_openapi_example(spec: &JsonValue, schema_name: &str, example: &JsonValue) -> JsonValue {
    let Some(schema) = spec.get("components").and_then(|c| c.get("schemas")).and_then(|s| s.get(schema_name)) else {
        return JsonValue::obj(vec![("ok", JsonValue::Bool(false)), ("error", JsonValue::Str(format!("schema '{}' not found", schema_name)))]);
    };
    validate_json_schema(example, schema)
}
