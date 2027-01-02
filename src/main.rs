#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;

use fang::json::{parse_json, JsonValue};
use fang_blood::builder::{build_emit, build_verified};
use fang_blood::code_nav::lint_dead_and_fix;
use fang_blood::concurrency::run_race_exec_demo;
use fang_blood::derive_gen::generate_derives_file;
use fang_blood::effects_sandbox::run_scenario_file;
use fang_blood::fbg_lang::run_fbg_file;
use fang_blood::fmt_lint::fmt_file;
use fang_blood::incremental::{check_file_json, TestRunConfig};
use fang_blood::lsp_ext::run_lsp_ext_server;
use fang_blood::mcp::run_mcp_stdio;
use fang_blood::model_check::{run_model_check, ModelCheckConfig};
use fang_blood::re_bridge::{
    doctor, re_extract, re_inspect, re_parity, re_rea_call, re_reconstruct_pooled, ReConfig,
};
use fang_blood::re_session::PersistentRePool;
use fang_blood::runner_bench::{bench_file, run_native_with_args};
use fang_blood::templates::scaffold_template;
use fang_blood::test_runner_ext::{
    decode_replay_token, parse_duration_ms, parse_seed_range, run_extended_tests, ExtendedTestConfig,
};
use fang_blood::workspace::{run_workspace, watch_workspace};

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn print_usage() {
    eprintln!(
        "fang-blood {} — Verified Fang + Blood + Zword + REA AI Tool\n\n\
        Commands:\n\
          check <file.fg> [--cache]\n\
          test <file.fg> [--changed] [--seed <u64>|--replay <u64>] [--cases <n>]\n\
          model-check <file.fg> --init <fn> --step <fn> --invariant <fn> --actions <csv> [--action-names <csv>] [--emit-graph] [--check-deadlocks] [--eventually <fn>] [--terminal <fn>]\n\
          sim <scenario.json> [--fg <file.fg>]\n\
          fbg run <file.fbg>\n\
          derive <file.fg> -o <dir>\n\
          race-exec <name:ms,...> [--timeout-ms <n>]\n\
          workspace check|test [dir] [--changed]\n\
          watch [dir] [--poll-ms <n>] [--max-ticks <n>]\n\
          run <file.fg> [--release]\n\
          bench <file.fg> [--iters <n>] [--baseline <f>] [--write-baseline <f>]\n\
          build <file.fg> --target rust|wasm|ts|js|c|python|go|schema|all -o <dir>\n\
          new <dir> [--name <name>] [--template cli|mcp|tui|web]\n\
          fmt <file.fg> [--check]\n\
          lint <file.fg>\n\
          lsp\n\
          inspect <binary>\n\
          extract <binary> <fn-or-addr> [-o <out.fg>]\n\
          reconstruct <binary> <fn-or-addr> -o <out_dir>\n\
          parity <binary> <fn-or-addr> <file.fg> <fang_fn> [--cases <f>] [--emulate] [--fuzz <n>]\n\
          rea <tool> [args-json]\n\
          doctor\n\
          repair <file.fg> [--apply]\n\
          contract-diff <old.fg> <new.fg> [--fail-on-regression]\n\
          dag [dir]\n\
          actor-sim <scenario.json> [--fg <file.fg>]\n\
          synthesize-spec <file.fg> <fn> --samples <csv> [--apply]\n\
          ledger init|upsert|status <ledger.json>\n\
          re-crate <binary> <addr1,addr2> -o <out_dir>\n\
          mutate <file.fg>\n\
          snapshot <snap.txt> --input <file> [--update]\n\
          cert-bundle <dir> -o <bundle.json> | --verify <bundle.json>\n\
          report [dir] [-o report.html]\n\
          map [dir] [--glob <g>] [--sig <g>] [--docs]\n\
          show <name...> [--dir <dir>] [--docs] [--callers] [--expanded]\n\
          sql \"<script>\" | --file <f.sql>\n\
          cache status | prune [--max-mb N] [--dry-run]\n\
          profile <file.fg> [--iters N] [--compare base.json]\n\
          guide [topic]\n\
          pkg search|info|add|remove|lock|why|init [arg] [--dir <dir>] [--dry-run]\n\
          rewrite [dir] [--apply]\n\
          std <op> [args...]\n\
          grep <regex> [dir] | fd [glob] [--dir <dir>] | jq <query> <file.json>\n\
          impact <fn> [dir] | archive lz77|tar-roundtrip|zip-roundtrip <text>\n\
          resilience bucket|backoff|cb <args...> | doc yaml|schema|md|jwt-sign|jwt-verify <args...>\n\
          dec add|sub|bps <a> <b> | time parse|add|diff|utf8 <args...>\n\
          ratchet [dir] [--baseline f] [--write-baseline f] | sarif [dir] [-o out.sarif]\n\
          eval \"fn(args)\" --fg <file.fg>\n\
          binfmt <file> | ds slotmap|trie|bloom <args...> | schedule cron-next|timeline <args...>\n\
          wire http|ws|proto|cbor <payload> | advise <file.fg> | liskov <old.fg> <new.fg>\n\
          re-diff <old_bin> <new_bin> [--zword] | cluster-sim [--nodes N] [--ticks N] [--partition-at T] [--heal-at T]\n\
          xml <raw-or-file> | chart <title> <k:v,...> | repl | release-check [dir]\n\
          crypto hmac|hkdf|pbkdf2|merkle <args...> | crdt laws|gcounter|lww <args...>\n\
          workflow <spec.json> [--mermaid] | yara <binary> [--strings] | policy eval|audit <p.json>\n\
          fuzz-corpus list|add|shrink <args...> | arch-map [dir] [-o arch.html]\n\
          search <q> | expr-solve <json> | timeseries <csv> | accounting [cents] | decision-table | bin-cfg <bin>\n\
          chaos-net | context-pack <q> | sbom [-o sbom.json]\n\
          geo hash|dist ... | graph | dsp <a> <b> | fairq | dfa-lex <txt> | schema-evo <o> <n>\n\
          flags [key] [bps] [uid] | template <tpl> <json> | redact <txt> | harness-gen <fg> <out>\n\
          lsm | btree | vm | tx-2pc | allocator | build-dag | merge3 | stream-win | petri | quota\n\
          aead | asn1 <hex> | net-pkt | huffman | isa-emu | bin-harden <bin> | peg | dedup | openapi <fg> | scoreboard\n\
          fbg build <f> [--emit rust|exe] -o <d> | fbg check-effects <f> | serve [--port P] [--db WAL] | sat <n> <cnf> | x25519 <sk> [pk] | discover <q>\n\
          update [check|apply] [--side both|fang|blood] [--offline] [--no-install] [--mark-blood-synced <tag>]\n\
          blood-v30 sealed|sigv4|bibtex|grammar-bounds|log-sim <args...>\n\
          mcp\n\\
        Global flags: --self-profile",
        env!("CARGO_PKG_VERSION")
    );
}

fn run() -> Result<bool, String> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let self_profile = raw_args.iter().any(|a| a == "--self-profile");
    let args: Vec<String> = raw_args
        .into_iter()
        .filter(|a| a != "--self-profile")
        .collect();
    let started = std::time::Instant::now();
    let res = run_inner(&args);
    if self_profile {
        eprintln!("self-profile: elapsed_ms={}", started.elapsed().as_millis());
    }
    res
}

fn run_inner(args: &[String]) -> Result<bool, String> {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return Ok(true);
    }
    if args[0] == "--version" {
        println!("fang-blood {}", env!("CARGO_PKG_VERSION"));
        return Ok(true);
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    let re_cfg = ReConfig::from_env();

    match cmd {
        "check" => {
            let file = rest.first().ok_or("usage: fang-blood check <file.fg> [--cache]")?;
            let (ok, json) = check_file_json(Path::new(file), has_flag(rest, "--cache"))?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "test" => {
            if has_flag(rest, "--last") {
                let dummy = TestRunConfig::for_file(Path::new("."));
                let ext = ExtendedTestConfig {
                    base: dummy,
                    filter_k: None,
                    list_target: None,
                    only_failed: false,
                    show_last: true,
                    slowest: None,
                    seed_range: None,
                    fuzz_ms: None,
                    trace_fn: None,
                };
                let (ok, json) = run_extended_tests(Path::new("."), &ext)?;
                println!("{}", json.to_json());
                return Ok(ok);
            }
            let file = rest.first().ok_or("usage: fang-blood test <file.fg> [--changed] [--list [fn]] [-k sub] [--failed] [--last] [--slowest N] [--seeds A:B] [--fuzz DUR] [--replay TOK] [--trace fn]")?;
            let mut cfg = TestRunConfig::for_file(Path::new(file));
            cfg.changed_only = has_flag(rest, "--changed");
            if let Some(s) = flag_val(rest, "--seed").or_else(|| flag_val(rest, "--replay")) {
                let (seed, cases) = decode_replay_token(&s).ok_or("invalid seed or fb1_ replay token")?;
                cfg.seed = seed;
                cfg.cases = cases;
            }
            if let Some(c) = flag_val(rest, "--cases") {
                cfg.cases = c.parse::<usize>().map_err(|_| "invalid cases")?.max(1);
            }
            let list_target = if has_flag(rest, "--list") {
                let next = flag_val(rest, "--list").filter(|s| !s.starts_with('-')).unwrap_or_default();
                Some(next)
            } else {
                None
            };
            let seed_range = match flag_val(rest, "--seeds") {
                Some(s) => Some(parse_seed_range(&s).ok_or("invalid --seeds A:B")?),
                None => None,
            };
            let fuzz_ms = match flag_val(rest, "--fuzz") {
                Some(s) => Some(parse_duration_ms(&s).ok_or("invalid --fuzz duration (e.g. 500ms, 2s)")?),
                None => None,
            };
            let ext = ExtendedTestConfig {
                base: cfg,
                filter_k: flag_val(rest, "-k"),
                list_target,
                only_failed: has_flag(rest, "--failed"),
                show_last: false,
                slowest: flag_val(rest, "--slowest").and_then(|s| s.parse::<usize>().ok()),
                seed_range,
                fuzz_ms,
                trace_fn: flag_val(rest, "--trace"),
            };
            let (ok, json) = run_extended_tests(Path::new(file), &ext)?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "model-check" => {
            let file = rest.first().ok_or("missing <file.fg>")?;
            let actions: Vec<i128> = flag_val(rest, "--actions").ok_or("missing --actions")?
                .split(',').filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().parse::<i128>().map_err(|_| format!("invalid action '{}'", s)))
                .collect::<Result<_, _>>()?;
            let (ok, json) = run_model_check(
                Path::new(file),
                &ModelCheckConfig {
                    init_fn: flag_val(rest, "--init").ok_or("missing --init")?,
                    step_fn: flag_val(rest, "--step").ok_or("missing --step")?,
                    invariant_fn: flag_val(rest, "--invariant").ok_or("missing --invariant")?,
                    actions,
                    max_states: flag_val(rest, "--max-states").and_then(|s| s.parse().ok()).unwrap_or(10_000),
                    max_depth: flag_val(rest, "--max-depth").and_then(|s| s.parse().ok()).unwrap_or(16),
                    check_deadlocks: has_flag(rest, "--check-deadlocks"),
                    terminal_fn: flag_val(rest, "--terminal"),
                    eventually_fn: flag_val(rest, "--eventually"),
                    action_names: flag_val(rest, "--action-names")
                        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                        .unwrap_or_default(),
                    emit_mermaid: has_flag(rest, "--emit-graph"),
                    extra_invariants: flag_val(rest, "--extra-invariants")
                        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
                        .unwrap_or_default(),
                    leads_to: flag_val(rest, "--leads-to")
                        .and_then(|s| s.split_once(':').map(|(p, q)| (p.trim().to_string(), q.trim().to_string()))),
                    emit_html_path: flag_val(rest, "--emit-html").map(std::path::PathBuf::from),
                },
            )?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "sim" => {
            let scen = rest.first().ok_or("missing <scenario.json>")?;
            let fg = flag_val(rest, "--fg");
            let (ok, json) = run_scenario_file(Path::new(scen), fg.as_deref().map(Path::new))?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "fbg" => {
            if matches!(rest.first().map(|s| s.as_str()), Some("build" | "check-effects")) {
                return fang_blood::cli_v13::try_run_v100("fbg", rest).unwrap();
            }
            let file = if rest.first().map(|s| s.as_str()) == Some("run") { rest.get(1) } else { rest.first() }
                .ok_or("usage: fang-blood fbg run <file.fbg>")?;
            let (ok, json) = run_fbg_file(Path::new(file))?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "derive" => {
            let file = rest.first().ok_or("usage: fang-blood derive <file.fg> -o <dir>")?;
            let out_dir = flag_val(rest, "-o").ok_or("missing -o <dir>")?;
            println!("{}", generate_derives_file(Path::new(file), Path::new(&out_dir))?.to_json());
            Ok(true)
        }
        "race-exec" => {
            let spec_csv = rest.first().ok_or("usage: fang-blood race-exec primary:40,replica:10 [--timeout-ms <n>]")?;
            let specs: Vec<(String, u64)> = spec_csv
                .split(',')
                .filter_map(|p| p.split_once(':'))
                .map(|(n, ms)| (n.trim().to_string(), ms.trim().parse::<u64>().unwrap_or(10)))
                .collect();
            let timeout = flag_val(rest, "--timeout-ms").and_then(|s| s.parse::<u64>().ok());
            let json = run_race_exec_demo(&specs, timeout);
            let ok = json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            println!("{}", json.to_json());
            Ok(ok)
        }
        "workspace" => {
            let sub = rest.first().map(|s| s.as_str()).unwrap_or("test");
            let dir = rest.get(1).filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let run_tests = sub != "check";
            let (ok, json) = run_workspace(Path::new(dir), run_tests, has_flag(rest, "--changed"), 0x9E37_79B9_7F4A_7C15, 100)?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "watch" => {
            let dir = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let poll_ms = flag_val(rest, "--poll-ms").and_then(|s| s.parse().ok()).unwrap_or(200);
            let max_ticks = flag_val(rest, "--max-ticks").and_then(|s| s.parse().ok()).unwrap_or(0);
            let json = if has_flag(rest, "--fbg") {
                fang_blood::repl_watch::watch_fbg_and_fg(Path::new(dir), poll_ms, max_ticks)?
            } else {
                watch_workspace(Path::new(dir), poll_ms, max_ticks)?
            };
            println!("{}", json.to_json());
            Ok(true)
        }
        "run" => {
            let file = rest.first().ok_or("usage: fang-blood run <file.fg> [--release] [-- args...]")?;
            let extra: Vec<String> = rest.iter().position(|a| a == "--").map(|i| rest[i + 1..].to_vec()).unwrap_or_default();
            let (ok, json) = run_native_with_args(Path::new(file), has_flag(rest, "--release"), &extra)?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "bench" => {
            let file = rest.first().ok_or("usage: fang-blood bench <file.fg>")?;
            let iters = flag_val(rest, "--iters").and_then(|s| s.parse().ok()).unwrap_or(50);
            let base = flag_val(rest, "--baseline");
            let wbase = flag_val(rest, "--write-baseline");
            let (ok, json) = bench_file(Path::new(file), iters, base.as_deref().map(Path::new), wbase.as_deref().map(Path::new))?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "build" => {
            let file = rest.first().ok_or("usage: fang-blood build <file.fg> (--target <lang> | --emit exe|staticlib|cdylib|wasm-opt) -o <dir>")?;
            let out_dir = flag_val(rest, "-o").ok_or("missing -o <dir>")?;
            let (ok, json) = if let Some(emit) = flag_val(rest, "--emit") {
                build_emit(Path::new(file), &emit, Path::new(&out_dir))?
            } else {
                let target = flag_val(rest, "--target").unwrap_or_else(|| "rust".into());
                build_verified(Path::new(file), &target, Path::new(&out_dir))?
            };
            println!("{}", json.to_json());
            Ok(ok)
        }
        "new" => {
            let dir = rest.first().ok_or("usage: fang-blood new <dir> [--name <name>] [--template cli|mcp|tui|web]")?;
            let name = flag_val(rest, "--name").unwrap_or_else(|| "app_core".into());
            let template = flag_val(rest, "--template").unwrap_or_else(|| "cli".into());
            println!("{}", scaffold_template(Path::new(dir), &name, &template)?.to_json());
            Ok(true)
        }
        "fmt" => {
            let file = rest.first().ok_or("usage: fang-blood fmt <file.fg> [--check]")?;
            let (ok, json) = fmt_file(Path::new(file), has_flag(rest, "--check"))?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "lint" => {
            let path = rest.first().filter(|s| !s.starts_with('-')).map(|s| s.as_str()).unwrap_or(".");
            let (ok, json) = lint_dead_and_fix(
                Path::new(path),
                has_flag(rest, "--dead"),
                flag_val(rest, "--entry").as_deref(),
                has_flag(rest, "--fix"),
                has_flag(rest, "--dry-run"),
            )?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "lsp" => {
            run_lsp_ext_server()?;
            Ok(true)
        }
        "inspect" => {
            let bin = rest.first().ok_or("usage: fang-blood inspect <binary>")?;
            println!("{}", re_inspect(&re_cfg, Path::new(bin))?.to_json());
            Ok(true)
        }
        "extract" => {
            let bin = rest.first().ok_or("usage: fang-blood extract <binary> <fn-or-addr> [-o <out.fg>]")?;
            let target = rest.get(1).ok_or("missing <fn-or-addr>")?;
            let out_fg = flag_val(rest, "-o");
            println!("{}", re_extract(&re_cfg, Path::new(bin), target, out_fg.as_deref().map(Path::new))?.to_json());
            Ok(true)
        }
        "reconstruct" => {
            let bin = rest.first().ok_or("usage: fang-blood reconstruct <binary> <fn-or-addr> -o <out_dir>")?;
            let target = rest.get(1).ok_or("missing <fn-or-addr>")?;
            let out_dir = flag_val(rest, "-o").ok_or("missing -o <out_dir>")?;
            let mut pool = PersistentRePool::new();
            let (ok, json) = re_reconstruct_pooled(&mut pool, &re_cfg, Path::new(bin), target, Path::new(&out_dir))?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "parity" => {
            if rest.len() < 4 {
                return Err("usage: fang-blood parity <binary> <fn-or-addr> <file.fg> <fang_fn> [--cases <f>] [--emulate] [--fuzz <n>]".into());
            }
            let cases = flag_val(rest, "--cases");
            let fuzz = flag_val(rest, "--fuzz").and_then(|s| s.parse().ok()).unwrap_or(0);
            let (ok, json) = re_parity(
                &re_cfg,
                Path::new(&rest[0]),
                &rest[1],
                Path::new(&rest[2]),
                &rest[3],
                cases.as_deref().map(Path::new),
                has_flag(rest, "--emulate"),
                fuzz,
            )?;
            println!("{}", json.to_json());
            Ok(ok)
        }
        "rea" => {
            let tool = rest.first().ok_or("usage: fang-blood rea <tool> [args-json]")?;
            let args_json = match rest.get(1) { Some(raw) => parse_json(raw)?, None => JsonValue::obj(vec![]) };
            println!("{}", re_rea_call(&re_cfg, tool, args_json)?.to_json());
            Ok(true)
        }
        "doctor" => {
            let json = doctor(&re_cfg);
            let ok = json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            println!("{}", json.to_json());
            Ok(ok)
        }
        "mcp" => {
            run_mcp_stdio()?;
            Ok(true)
        }
        other => match fang_blood::cli_v3::try_run_v3(other, rest, &re_cfg) {
            Some(res) => res,
            None => match fang_blood::cli_v5::try_run_v5(other, rest) {
                Some(res) => res,
                None => match fang_blood::cli_v6::try_run_v6(other, rest) {
                    Some(res) => res,
                    None => match fang_blood::cli_v7::try_run_v7(other, rest, &re_cfg) {
                        Some(res) => res,
                        None => match fang_blood::cli_v8::try_run_v8(other, rest) {
                            Some(res) => res,
                            None => match fang_blood::cli_v9::try_run_v9(other, rest) {
                                Some(res) => res,
                                None => match fang_blood::cli_v10::try_run_v10(other, rest) {
                                    Some(res) => res,
                                    None => match fang_blood::cli_v11::try_run_v11(other, rest) {
                                        Some(res) => res,
                                        None => match fang_blood::cli_v12::try_run_v12(other, rest) {
                                            Some(res) => res,
                                            None => match fang_blood::cli_v13::try_run_v100(other, rest) {
                                                Some(res) => res,
                                                None => Err(format!("unknown command '{}'", other)),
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

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(msg) => {
            eprintln!("error: {}", msg);
            ExitCode::from(2)
        }
    }
}
