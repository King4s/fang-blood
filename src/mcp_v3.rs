use std::path::Path;

use fang::json::JsonValue;

use crate::actor_sim::run_actor_scenario_file;
use crate::cert_bundle::{generate_cert_bundle, verify_cert_bundle};
use crate::dep_graph::run_contract_diff;
use crate::ledger::Ledger;
use crate::mutation_gate::run_mutation_gate;
use crate::re_bridge::{re_parity_pooled, ReConfig};
use crate::re_crate::generate_verified_crate;
use crate::re_session::PersistentRePool;
use crate::repair_loop::repair_file;
use crate::report_ui::generate_report;
use crate::spec_synth::{synthesize_spec_from_zword, synthesize_spec_offline};

fn tool_def(name: &str, desc: &str, props: Vec<(&str, JsonValue)>, req: &[&str]) -> JsonValue {
    JsonValue::obj(vec![
        ("name", JsonValue::Str(name.into())),
        ("description", JsonValue::Str(desc.into())),
        (
            "inputSchema",
            JsonValue::obj(vec![
                ("type", JsonValue::Str("object".into())),
                ("properties", JsonValue::obj(props)),
                ("required", JsonValue::Array(req.iter().map(|s| JsonValue::Str((*s).into())).collect())),
            ]),
        ),
    ])
}

fn str_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("string".into())), ("description", JsonValue::Str(desc.into()))])
}
fn bool_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str(desc.into()))])
}

pub fn tools_list_v3() -> Vec<JsonValue> {
    vec![
        tool_def(
            "fb_synthesize_spec",
            "Synthesize tight `ensures` contracts from Zword emulation or numeric samples and verify via Fang SMT.",
            vec![
                ("file", str_prop("Path to .fg file")),
                ("function", str_prop("Target Fang function name")),
                ("samples", str_prop("Optional CSV integer samples (offline mode)")),
                ("binary", str_prop("Binary path (Zword mode)")),
                ("address", str_prop("0x address (Zword mode)")),
                ("apply", bool_prop("Write synthesized contract into .fg")),
            ],
            &["file", "function"],
        ),
        tool_def(
            "fb_ledger",
            "Read status of a Reconstruction Obligation Ledger (coverage %, overlap-checked ranges).",
            vec![("path", str_prop("Path to ledger.json"))],
            &["path"],
        ),
        tool_def(
            "fb_actor_sim",
            "Run deterministic bounded ring-mailbox actor simulation governed by verified actor_router kernel.",
            vec![("scenario", str_prop("Actor scenario JSON path")), ("fg", str_prop("Optional .fg handler file"))],
            &["scenario"],
        ),
        tool_def(
            "fb_contract_diff",
            "Semantically compare public Fang contracts between old and new .fg files via SMT.",
            vec![("old_file", str_prop("Old .fg path")), ("new_file", str_prop("New .fg path")), ("fail_on_regression", bool_prop("Return error on regressions"))],
            &["old_file", "new_file"],
        ),
        tool_def(
            "fb_repair",
            "Automatically synthesize missing `requires`/`decreases` clauses via Fang SMT repair.",
            vec![("file", str_prop("Path to .fg file")), ("apply", bool_prop("Apply patched source"))],
            &["file"],
        ),
        tool_def(
            "fb_re_crate",
            "Extract multiple targets from a binary via Zword and compile a standalone verified Rust crate.",
            vec![("binary", str_prop("Binary path")), ("targets", str_prop("Comma-separated 0x addresses or names")), ("out_dir", str_prop("Output crate dir"))],
            &["binary", "targets", "out_dir"],
        ),
        tool_def(
            "fb_cert_bundle",
            "Generate or verify a tamper-evident workspace SHA-256 attestation bundle.",
            vec![("dir", str_prop("Workspace root dir")), ("out_path", str_prop("Bundle output JSON path")), ("verify_path", str_prop("Verify existing bundle JSON path"))],
            &[],
        ),
        tool_def(
            "fb_re_parity",
            "Verify parity between a binary function (via persistent Zword emulation) and lifted Fang .fg.",
            vec![
                ("binary", str_prop("Binary path")),
                ("target", str_prop("Fn name or 0x addr")),
                ("file", str_prop("Path to .fg")),
                ("function", str_prop("Fang function name")),
                ("cases", str_prop("Optional cases JSON path")),
                ("emulate", bool_prop("Run Zword differential emulation")),
                ("fuzz", JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str("Fuzz case count".into()))])),
            ],
            &["binary", "target", "file", "function"],
        ),
        tool_def(
            "fb_mutate",
            "Run contract mutation testing and Trojan Source scan on a Fang .fg file.",
            vec![("file", str_prop("Path to .fg file"))],
            &["file"],
        ),
        tool_def(
            "fb_report",
            "Generate a self-contained HTML verification & workspace report.",
            vec![("dir", str_prop("Workspace root dir")), ("out_path", str_prop("Optional output HTML path"))],
            &[],
        ),
    ]
}

pub fn try_dispatch_v3(
    pool: &mut PersistentRePool,
    re_cfg: &ReConfig,
    name: &str,
    args: &JsonValue,
) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_synthesize_spec" => Some((|| {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let fn_name = args.get("function").and_then(|v| v.as_str()).ok_or("missing function")?;
            let apply = args.get("apply").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(samples_csv) = args.get("samples").and_then(|v| v.as_str()) {
                let samples: Vec<i64> = samples_csv.split(',').filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().parse::<i64>().map_err(|_| format!("invalid sample '{}'", s)))
                    .collect::<Result<_, _>>()?;
                return Ok(synthesize_spec_offline(Path::new(file), fn_name, &samples, apply)?.1);
            }
            let bin = args.get("binary").and_then(|v| v.as_str()).ok_or("missing binary or samples")?;
            let addr = args.get("address").and_then(|v| v.as_str()).ok_or("missing address")?;
            Ok(synthesize_spec_from_zword(re_cfg, Path::new(bin), addr, Path::new(file), fn_name, apply)?.1)
        })()),
        "fb_ledger" => Some((|| {
            let path = args.get("path").and_then(|v| v.as_str()).ok_or("missing path")?;
            Ok(Ledger::load(Path::new(path))?.to_json())
        })()),
        "fb_actor_sim" => Some((|| {
            let scen = args.get("scenario").and_then(|v| v.as_str()).ok_or("missing scenario")?;
            let fg = args.get("fg").and_then(|v| v.as_str()).map(Path::new);
            Ok(run_actor_scenario_file(Path::new(scen), fg)?.1)
        })()),
        "fb_contract_diff" => Some((|| {
            let old = args.get("old_file").and_then(|v| v.as_str()).ok_or("missing old_file")?;
            let new = args.get("new_file").and_then(|v| v.as_str()).ok_or("missing new_file")?;
            let fail = args.get("fail_on_regression").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(run_contract_diff(Path::new(old), Path::new(new), fail)?.1)
        })()),
        "fb_repair" => Some((|| {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let apply = args.get("apply").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(repair_file(Path::new(file), apply)?.1)
        })()),
        "fb_re_crate" => Some((|| {
            let bin = args.get("binary").and_then(|v| v.as_str()).ok_or("missing binary")?;
            let targets_csv = args.get("targets").and_then(|v| v.as_str()).ok_or("missing targets")?;
            let out_dir = args.get("out_dir").and_then(|v| v.as_str()).ok_or("missing out_dir")?;
            let targets: Vec<String> = targets_csv.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            Ok(generate_verified_crate(pool, re_cfg, Path::new(bin), &targets, Path::new(out_dir))?.1)
        })()),
        "fb_cert_bundle" => Some((|| {
            if let Some(vp) = args.get("verify_path").and_then(|v| v.as_str()) {
                return Ok(verify_cert_bundle(Path::new(vp))?.1);
            }
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let out = args.get("out_path").and_then(|v| v.as_str()).ok_or("missing out_path or verify_path")?;
            Ok(generate_cert_bundle(Path::new(dir), Path::new(out))?.1)
        })()),
        "fb_re_parity" => Some((|| {
            let bin = args.get("binary").and_then(|v| v.as_str()).ok_or("missing binary")?;
            let target = args.get("target").and_then(|v| v.as_str()).ok_or("missing target")?;
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let fn_name = args.get("function").and_then(|v| v.as_str()).ok_or("missing function")?;
            let cases = args.get("cases").and_then(|v| v.as_str()).map(Path::new);
            let emulate = args.get("emulate").and_then(|v| v.as_bool()).unwrap_or(false);
            let fuzz = match args.get("fuzz") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 0 };
            Ok(re_parity_pooled(pool, re_cfg, Path::new(bin), target, Path::new(file), fn_name, cases, emulate, fuzz)?.1)
        })()),
        "fb_mutate" => Some((|| {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            Ok(run_mutation_gate(Path::new(file))?.1)
        })()),
        "fb_report" => Some((|| {
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let out = args.get("out_path").and_then(|v| v.as_str()).map(Path::new);
            Ok(generate_report(Path::new(dir), out)?.1)
        })()),
        _ => None,
    }
}
