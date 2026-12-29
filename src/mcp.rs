use std::io::{self, BufRead, Write};
use std::path::Path;

use fang::json::{parse_json, JsonValue};

use crate::builder::build_verified;
use crate::derive_gen::generate_derives_file;
use crate::effects_sandbox::run_scenario_file;
use crate::fbg_lang::run_fbg_file;
use crate::incremental::{check_file_json, run_incremental_tests, TestRunConfig};
use crate::model_check::{run_model_check, ModelCheckConfig};
use crate::re_bridge::{
    doctor, re_extract_pooled, re_inspect_pooled, re_rea_call_pooled, re_reconstruct_pooled,
    ReConfig,
};
use crate::re_session::PersistentRePool;
use crate::runner_bench::{bench_file, run_native};
use crate::workspace::run_workspace;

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
fn int_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str(desc.into()))])
}

pub fn tools_list() -> JsonValue {
    let mut items = vec![
        tool_def("fb_check", "Verify a Fang (.fg) file with optional proof cache.", vec![("file", str_prop("Path to .fg")), ("cache", bool_prop("Use cache"))], &["file"]),
        tool_def("fb_test_changed", "Run incremental Fang tests skipping unchanged passing tests.", vec![("file", str_prop("Path to .fg")), ("changed", bool_prop("Skip unchanged")), ("seed", str_prop("Replay seed")), ("cases", int_prop("Prop cases"))], &["file"]),
        tool_def("fb_model_check", "Bounded BFS model checker over Int/Struct/Enum/Array Fang states with deadlock, eventually & Mermaid graph output.", vec![("file", str_prop("Path to .fg")), ("init_fn", str_prop("Init fn")), ("step_fn", str_prop("Step fn")), ("invariant_fn", str_prop("Invariant fn")), ("actions", str_prop("CSV integer actions")), ("action_names", str_prop("Optional CSV labels for actions")), ("emit_mermaid", bool_prop("Emit stateDiagram-v2 Mermaid graph")), ("check_deadlocks", bool_prop("Detect stuck states")), ("eventually_fn", str_prop("Optional liveness goal predicate")), ("max_states", int_prop("Budget <= 100000")), ("max_depth", int_prop("Depth <= 64"))], &["file", "init_fn", "step_fn", "invariant_fn", "actions"]),
        tool_def("fb_provide_sim", "Run deterministic MemFs/MemKv/LoopbackHttp/TapeRng/race/timeout scenario.", vec![("scenario", str_prop("Scenario JSON path")), ("fg", str_prop("Optional .fg file"))], &["scenario"]),
        tool_def("fb_fbg_run", "Verify and execute a .fbg file with in-language service/layer/provide_test blocks.", vec![("file", str_prop("Path to .fbg"))], &["file"]),
        tool_def("fb_derive", "Generate zero-dep safe Rust from //@derive(Json,Cli,HttpApi,KvRow) structs.", vec![("file", str_prop("Path to .fg")), ("out_dir", str_prop("Output dir"))], &["file", "out_dir"]),
        tool_def("fb_workspace_test", "Run incremental verification & tests across a fang-blood.toml workspace.", vec![("dir", str_prop("Workspace root")), ("changed", bool_prop("Skip unchanged"))], &["dir"]),
        tool_def("fb_run", "SMT-verify, compile cached standalone native binary, and run a Fang program with main().", vec![("file", str_prop("Path to .fg")), ("release", bool_prop("Release build"))], &["file"]),
        tool_def("fb_bench", "Benchmark check, verify, and runtime of a Fang module.", vec![("file", str_prop("Path to .fg")), ("iters", int_prop("Iterations"))], &["file"]),
        tool_def("fb_build", "Verify, audit, certify (SHA-256), and export Fang bindings.", vec![("file", str_prop("Path to .fg")), ("target", str_prop("Target lang or 'all'")), ("out_dir", str_prop("Output dir"))], &["file", "target", "out_dir"]),
        tool_def("fb_re_inspect", "Import binary into shared Zword store (persistent session) and summarize.", vec![("binary", str_prop("Binary path"))], &["binary"]),
        tool_def("fb_re_extract", "Extract & lift function via persistent Zword session into verifiable Fang .fg.", vec![("binary", str_prop("Binary path")), ("target", str_prop("Fn name or 0x addr")), ("out_fg", str_prop("Optional output .fg"))], &["binary", "target"]),
        tool_def("fb_re_reconstruct", "One-shot pipeline: extract -> lift -> verify -> certify -> build Rust.", vec![("binary", str_prop("Binary path")), ("target", str_prop("Fn name or 0x addr")), ("out_dir", str_prop("Output dir"))], &["binary", "target", "out_dir"]),
        tool_def("fb_re_rea_call", "Call any REA+Zword MCP tool using a persistent REA session (keeps open_binary state).", vec![("tool", str_prop("REA tool name")), ("arguments", JsonValue::obj(vec![("type", JsonValue::Str("object".into()))]))], &["tool"]),
        tool_def("fb_doctor", "Check health of Fang kernel cert, rustc, Zword, shared store, REA, and session pool.", vec![], &[]),
    ];
    items.extend(crate::mcp_v3::tools_list_v3());
    items.extend(crate::mcp_v5::tools_list_v5());
    items.extend(crate::mcp_v6::tools_list_v6());
    items.extend(crate::mcp_v7::tools_list_v7());
    items.extend(crate::mcp_v8::tools_list_v8());
    items.extend(crate::mcp_v9::tools_list_v9());
    items.extend(crate::mcp_v10::tools_list_v10());
    items.extend(crate::mcp_v11::tools_list_v11());
    items.extend(crate::mcp_v12::tools_list_v12());
    items.extend(crate::mcp_discover::tools_list_v100());
    JsonValue::Array(items)
}

pub fn dispatch_tool_stateless(name: &str, args: &JsonValue) -> Result<JsonValue, String> {
    let mut pool = PersistentRePool::new();
    dispatch_tool(&mut pool, name, args)
}

fn dispatch_tool(pool: &mut PersistentRePool, name: &str, args: &JsonValue) -> Result<JsonValue, String> {
    let re_cfg = ReConfig::from_env();
    match name {
        "fb_check" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let cache = args.get("cache").and_then(|v| v.as_bool()).unwrap_or(true);
            Ok(check_file_json(Path::new(file), cache)?.1)
        }
        "fb_test_changed" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let mut cfg = TestRunConfig::for_file(Path::new(file));
            cfg.changed_only = args.get("changed").and_then(|v| v.as_bool()).unwrap_or(true);
            if let Some(s) = args.get("seed").and_then(|v| v.as_str()) {
                cfg.seed = s.parse::<u64>().map_err(|_| "invalid seed")?;
            }
            if let Some(JsonValue::Int(c)) = args.get("cases") {
                cfg.cases = (*c).max(1) as usize;
            }
            Ok(run_incremental_tests(Path::new(file), &cfg)?.1)
        }
        "fb_model_check" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let init_fn = args.get("init_fn").and_then(|v| v.as_str()).ok_or("missing init_fn")?.to_string();
            let step_fn = args.get("step_fn").and_then(|v| v.as_str()).ok_or("missing step_fn")?.to_string();
            let invariant_fn = args.get("invariant_fn").and_then(|v| v.as_str()).ok_or("missing invariant_fn")?.to_string();
            let actions_csv = args.get("actions").and_then(|v| v.as_str()).ok_or("missing actions")?;
            let actions: Vec<i128> = actions_csv.split(',').filter(|s| !s.trim().is_empty()).map(|s| s.trim().parse::<i128>().map_err(|_| format!("invalid action '{}'", s))).collect::<Result<_, _>>()?;
            let max_states = match args.get("max_states") { Some(JsonValue::Int(n)) if *n > 0 => *n as u64, _ => 10_000 };
            let max_depth = match args.get("max_depth") { Some(JsonValue::Int(n)) if *n >= 0 => *n as u64, _ => 16 };
            let check_deadlocks = args.get("check_deadlocks").and_then(|v| v.as_bool()).unwrap_or(false);
            let eventually_fn = args.get("eventually_fn").and_then(|v| v.as_str()).map(String::from);
            let action_names: Vec<String> = args
                .get("action_names")
                .and_then(|v| v.as_str())
                .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                .unwrap_or_default();
            let emit_mermaid = args.get("emit_mermaid").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(run_model_check(
                Path::new(file),
                &ModelCheckConfig {
                    init_fn,
                    step_fn,
                    invariant_fn,
                    actions,
                    max_states,
                    max_depth,
                    check_deadlocks,
                    terminal_fn: None,
                    eventually_fn,
                    action_names,
                    emit_mermaid,
                    extra_invariants: Vec::new(),
                    leads_to: None,
                    emit_html_path: None,
                },
            )?.1)
        }
        "fb_provide_sim" => {
            let scen = args.get("scenario").and_then(|v| v.as_str()).ok_or("missing scenario")?;
            let fg = args.get("fg").and_then(|v| v.as_str()).map(Path::new);
            Ok(run_scenario_file(Path::new(scen), fg)?.1)
        }
        "fb_fbg_run" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            Ok(run_fbg_file(Path::new(file))?.1)
        }
        "fb_derive" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let out_dir = args.get("out_dir").and_then(|v| v.as_str()).ok_or("missing out_dir")?;
            generate_derives_file(Path::new(file), Path::new(out_dir))
        }
        "fb_workspace_test" => {
            let dir = args.get("dir").and_then(|v| v.as_str()).ok_or("missing dir")?;
            let changed = args.get("changed").and_then(|v| v.as_bool()).unwrap_or(true);
            Ok(run_workspace(Path::new(dir), true, changed, 0x9E37_79B9_7F4A_7C15, 100)?.1)
        }
        "fb_run" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let release = args.get("release").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(run_native(Path::new(file), release)?.1)
        }
        "fb_bench" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let iters = match args.get("iters") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 50 };
            Ok(bench_file(Path::new(file), iters, None, None)?.1)
        }
        "fb_build" => {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let target = args.get("target").and_then(|v| v.as_str()).ok_or("missing target")?;
            let out_dir = args.get("out_dir").and_then(|v| v.as_str()).ok_or("missing out_dir")?;
            Ok(build_verified(Path::new(file), target, Path::new(out_dir))?.1)
        }
        "fb_re_inspect" => {
            let bin = args.get("binary").and_then(|v| v.as_str()).ok_or("missing binary")?;
            re_inspect_pooled(pool, &re_cfg, Path::new(bin))
        }
        "fb_re_extract" => {
            let bin = args.get("binary").and_then(|v| v.as_str()).ok_or("missing binary")?;
            let target = args.get("target").and_then(|v| v.as_str()).ok_or("missing target")?;
            let out_fg = args.get("out_fg").and_then(|v| v.as_str()).map(Path::new);
            re_extract_pooled(pool, &re_cfg, Path::new(bin), target, out_fg)
        }
        "fb_re_reconstruct" => {
            let bin = args.get("binary").and_then(|v| v.as_str()).ok_or("missing binary")?;
            let target = args.get("target").and_then(|v| v.as_str()).ok_or("missing target")?;
            let out_dir = args.get("out_dir").and_then(|v| v.as_str()).ok_or("missing out_dir")?;
            Ok(re_reconstruct_pooled(pool, &re_cfg, Path::new(bin), target, Path::new(out_dir))?.1)
        }
        "fb_re_rea_call" => {
            let tool = args.get("tool").and_then(|v| v.as_str()).ok_or("missing tool")?;
            let targs = args.get("arguments").cloned().unwrap_or_else(|| JsonValue::obj(vec![]));
            re_rea_call_pooled(pool, &re_cfg, tool, targs)
        }
        "fb_doctor" => Ok(doctor(&re_cfg)),
        other => match crate::mcp_v3::try_dispatch_v3(pool, &re_cfg, other, args) {
            Some(res) => res,
            None => match crate::mcp_v5::try_dispatch_v5(other, args) {
                Some(res) => res,
                None => match crate::mcp_v6::try_dispatch_v6(pool, &re_cfg, other, args) {
                    Some(res) => res,
                    None => match crate::mcp_v7::try_dispatch_v7(&re_cfg, other, args) {
                        Some(res) => res,
                        None => match crate::mcp_v8::try_dispatch_v8(other, args) {
                            Some(res) => res,
                            None => match crate::mcp_v9::try_dispatch_v9(other, args) {
                                Some(res) => res,
                                None => match crate::mcp_v10::try_dispatch_v10(other, args) {
                                    Some(res) => res,
                                    None => match crate::mcp_v11::try_dispatch_v11(other, args) {
                                        Some(res) => res,
                                        None => match crate::mcp_v12::try_dispatch_v12(other, args) {
                                            Some(res) => res,
                                            None => match crate::mcp_discover::try_dispatch_v100(other, args) {
                                                Some(res) => res,
                                                None => Err(format!("unknown tool '{}'", other)),
                                            },
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        },
    }
}

pub fn run_mcp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut pool = PersistentRePool::new();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = parse_json(trimmed) else {
            continue;
        };
        let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let Some(req_id) = msg.get("id").cloned() else {
            continue;
        };

        let result = match method {
            "initialize" => JsonValue::obj(vec![
                ("protocolVersion", JsonValue::Str("2024-11-05".into())),
                ("capabilities", JsonValue::obj(vec![("tools", JsonValue::obj(vec![]))])),
                ("serverInfo", JsonValue::obj(vec![("name", JsonValue::Str("fang-blood".into())), ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into()))])),
            ]),
            "tools/list" => JsonValue::obj(vec![("tools", tools_list())]),
            "tools/call" => {
                let params = msg.get("params").cloned().unwrap_or(JsonValue::Null);
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| JsonValue::obj(vec![]));
                match dispatch_tool(&mut pool, name, &args) {
                    Ok(payload) => JsonValue::obj(vec![
                        ("content", JsonValue::Array(vec![JsonValue::obj(vec![("type", JsonValue::Str("text".into())), ("text", JsonValue::Str(payload.to_json()))])])),
                        ("isError", JsonValue::Bool(false)),
                    ]),
                    Err(err_msg) => JsonValue::obj(vec![
                        ("content", JsonValue::Array(vec![JsonValue::obj(vec![("type", JsonValue::Str("text".into())), ("text", JsonValue::Str(err_msg))])])),
                        ("isError", JsonValue::Bool(true)),
                    ]),
                }
            }
            _ => {
                let resp = JsonValue::obj(vec![
                    ("jsonrpc", JsonValue::Str("2.0".into())),
                    ("id", req_id),
                    ("error", JsonValue::obj(vec![("code", JsonValue::Int(-32601)), ("message", JsonValue::Str(format!("method not found: {}", method)))])),
                ]);
                writeln!(out, "{}", resp.to_json()).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };

        let resp = JsonValue::obj(vec![("jsonrpc", JsonValue::Str("2.0".into())), ("id", req_id), ("result", result)]);
        writeln!(out, "{}", resp.to_json()).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}
