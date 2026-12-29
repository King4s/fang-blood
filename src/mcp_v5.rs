use std::path::Path;

use fang::json::JsonValue;

use crate::cache_mgmt::{cache_prune, cache_status, profile_file};
use crate::cli_v5::run_std_op;
use crate::code_nav::{lint_dead_and_fix, map_workspace, show_definitions};
use crate::pkg_guide::{guide_topic, pkg_command};
use crate::sql_engine::run_sql_script;
use crate::std_formats::{run_fd, run_grep, run_jq};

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

pub fn tools_list_v5() -> Vec<JsonValue> {
    vec![
        tool_def(
            "fb_map",
            "Search and list workspace Fang symbols (fn/struct/const) with glob filters and doc comments.",
            vec![("dir", str_prop("Workspace root")), ("glob", str_prop("File path glob")), ("sig", str_prop("Signature/name glob")), ("docs", bool_prop("Include doc comments"))],
            &[],
        ),
        tool_def(
            "fb_show",
            "Inspect definitions with optional doc comments, workspace callers, and @derive expansions.",
            vec![("names", str_prop("CSV symbol names")), ("dir", str_prop("Workspace root")), ("docs", bool_prop("Include docs")), ("callers", bool_prop("Include callers")), ("expanded", bool_prop("Include @derive expansion"))],
            &["names"],
        ),
        tool_def(
            "fb_lint",
            "Run Fang+Blood lint with optional --dead reachability analysis and --fix auto-formatting.",
            vec![("path", str_prop("File or directory")), ("dead", bool_prop("Check dead functions")), ("entry", str_prop("Optional entry root fn")), ("fix", bool_prop("Apply formatting fixes")), ("dry_run", bool_prop("Preview fixes only"))],
            &["path"],
        ),
        tool_def(
            "fb_sql",
            "Execute a SQL script against the zero-dep sql_kernel-verified MemSql engine.",
            vec![("script", str_prop("Semicolon-separated SQL statements"))],
            &["script"],
        ),
        tool_def(
            "fb_cache",
            "Inspect global cache usage or run LRU pruning governed by cache_pruner (85% target).",
            vec![("action", str_prop("status | prune")), ("max_mb", int_prop("Max cache MB for prune")), ("dry_run", bool_prop("Dry-run prune"))],
            &[],
        ),
        tool_def(
            "fb_profile",
            "Profile parse/typecheck, SMT verification, and runtime of a Fang .fg file.",
            vec![("file", str_prop("Path to .fg")), ("iters", int_prop("Runtime iterations")), ("compare", str_prop("Optional baseline JSON"))],
            &["file"],
        ),
        tool_def(
            "fb_guide",
            "Read offline fang-blood documentation guides by topic.",
            vec![("topic", str_prop("index|std|effects|testing|concurrency|sql|derive|model-check|re|perf|upgrading"))],
            &[],
        ),
        tool_def(
            "fb_pkg",
            "Manage offline fang-blood packages and SHA-256 lockfiles (search/info/add/remove/lock/why/init).",
            vec![("subcommand", str_prop("search|info|add|remove|lock|why|init")), ("arg", str_prop("Package name or search keyword")), ("dir", str_prop("Workspace root")), ("dry_run", bool_prop("Preview changes"))],
            &["subcommand"],
        ),
        tool_def(
            "fb_std",
            "Run built-in stdlib batteries (b64-enc/dec, hex-enc/dec, crc32, rle-roundtrip, regex, diff, fuzzy, csv, toml, url, semver, uuid).",
            vec![("op", str_prop("Operation name")), ("arg1", str_prop("First argument")), ("arg2", str_prop("Optional second argument"))],
            &["op"],
        ),
        tool_def(
            "fb_grep_jq",
            "Run built-in reference apps: grep (regex search), fd (glob finder), or jq (JSON query).",
            vec![("mode", str_prop("grep | fd | jq")), ("query", str_prop("Regex, glob, or JSON path")), ("path", str_prop("Directory or JSON file"))],
            &["mode", "query"],
        ),
    ]
}

pub fn try_dispatch_v5(name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_map" => Some({
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let glob = args.get("glob").and_then(|v| v.as_str());
            let sig = args.get("sig").and_then(|v| v.as_str());
            let docs = args.get("docs").and_then(|v| v.as_bool()).unwrap_or(false);
            map_workspace(Path::new(dir), glob, sig, docs)
        }),
        "fb_show" => Some((|| {
            let names_csv = args.get("names").and_then(|v| v.as_str()).ok_or("missing names")?;
            let names: Vec<String> = names_csv.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let docs = args.get("docs").and_then(|v| v.as_bool()).unwrap_or(false);
            let callers = args.get("callers").and_then(|v| v.as_bool()).unwrap_or(false);
            let expanded = args.get("expanded").and_then(|v| v.as_bool()).unwrap_or(false);
            show_definitions(Path::new(dir), &names, docs, callers, expanded)
        })()),
        "fb_lint" => Some((|| {
            let path = args.get("path").and_then(|v| v.as_str()).ok_or("missing path")?;
            let dead = args.get("dead").and_then(|v| v.as_bool()).unwrap_or(false);
            let entry = args.get("entry").and_then(|v| v.as_str());
            let fix = args.get("fix").and_then(|v| v.as_bool()).unwrap_or(false);
            let dry = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(lint_dead_and_fix(Path::new(path), dead, entry, fix, dry)?.1)
        })()),
        "fb_sql" => Some((|| {
            let script = args.get("script").and_then(|v| v.as_str()).ok_or("missing script")?;
            run_sql_script(script)
        })()),
        "fb_cache" => Some({
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("status");
            if action == "prune" {
                let max_mb = match args.get("max_mb") { Some(JsonValue::Int(n)) if *n >= 0 => Some(*n as u64), _ => None };
                let dry = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
                cache_prune(max_mb, dry)
            } else {
                Ok(cache_status())
            }
        }),
        "fb_profile" => Some((|| {
            let file = args.get("file").and_then(|v| v.as_str()).ok_or("missing file")?;
            let iters = match args.get("iters") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 20 };
            let cmp = args.get("compare").and_then(|v| v.as_str()).map(Path::new);
            Ok(profile_file(Path::new(file), iters, cmp)?.1)
        })()),
        "fb_guide" => Some(Ok(guide_topic(args.get("topic").and_then(|v| v.as_str())))),
        "fb_pkg" => Some((|| {
            let sub = args.get("subcommand").and_then(|v| v.as_str()).ok_or("missing subcommand")?;
            let arg = args.get("arg").and_then(|v| v.as_str());
            let dir = args.get("dir").and_then(|v| v.as_str()).unwrap_or(".");
            let dry = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
            pkg_command(Path::new(dir), sub, arg, dry)
        })()),
        "fb_std" => Some((|| {
            let op = args.get("op").and_then(|v| v.as_str()).ok_or("missing op")?;
            let mut op_args = Vec::new();
            if let Some(a1) = args.get("arg1").and_then(|v| v.as_str()) {
                op_args.push(a1.to_string());
            }
            if let Some(a2) = args.get("arg2").and_then(|v| v.as_str()) {
                op_args.push(a2.to_string());
            }
            run_std_op(op, &op_args)
        })()),
        "fb_grep_jq" => Some((|| {
            let mode = args.get("mode").and_then(|v| v.as_str()).ok_or("missing mode")?;
            let query = args.get("query").and_then(|v| v.as_str()).ok_or("missing query")?;
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            match mode {
                "grep" => run_grep(query, Path::new(path)),
                "fd" => run_fd(Some(query), Path::new(path)),
                "jq" => run_jq(query, Path::new(path)),
                other => Err(format!("unknown mode '{}'", other)),
            }
        })()),
        _ => None,
    }
}
