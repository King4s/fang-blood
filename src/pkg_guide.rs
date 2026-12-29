use std::fs;
use std::path::Path;

use fang::cert::sha256_hex;
use fang::json::JsonValue;

pub struct PackageSpec {
    pub name: &'static str,
    pub version: &'static str,
    pub summary: &'static str,
    pub kernel: &'static str,
}

const CATALOG: &[PackageSpec] = &[
    PackageSpec { name: "sql", version: "0.5.0", summary: "In-memory SQL engine (CREATE/INSERT/SELECT/UPDATE/DELETE, aggregates, ? params)", kernel: "sql_kernel" },
    PackageSpec { name: "http", version: "0.5.0", summary: "Loopback HTTP router, typed service client, and @derive(HttpApi)", kernel: "blood_scheduler" },
    PackageSpec { name: "kv", version: "0.5.0", summary: "Deterministic key-value & row-query store (MemKv)", kernel: "blood_scheduler" },
    PackageSpec { name: "compress", version: "0.5.0", summary: "RLE compression, CRC32-IEEE, Base64, and Hex codecs", kernel: "codec_kernel" },
    PackageSpec { name: "regex", version: "0.5.0", summary: "Zero-dep NFA-free regex matcher (^, $, ., *, +, ?, [a-z])", kernel: "none" },
    PackageSpec { name: "diff", version: "0.5.0", summary: "Unified LCS line diff generator", kernel: "none" },
    PackageSpec { name: "csv", version: "0.5.0", summary: "RFC-4180 CSV parser & writer", kernel: "none" },
    PackageSpec { name: "toml", version: "0.5.0", summary: "Flat TOML config parser with sections & arrays", kernel: "none" },
    PackageSpec { name: "semver", version: "0.5.0", summary: "SemVer parser, comparator, and caret range solver", kernel: "codec_kernel" },
    PackageSpec { name: "verify", version: "0.5.0", summary: "Parent-pointer BFS model checker with deadlock, liveness & Mermaid export", kernel: "bfs_parent_kernel" },
    PackageSpec { name: "actor", version: "0.5.0", summary: "Deterministic bounded ring-mailbox actor simulator", kernel: "actor_router" },
    PackageSpec { name: "re-zword", version: "0.5.0", summary: "Persistent Zword+REA binary lifter, differential parity & re-crate builder", kernel: "ir_lifter_kernel" },
];

/// Offline built-in Blood-style guides (`fang-blood guide [topic]`).
pub fn guide_topic(topic: Option<&str>) -> JsonValue {
    let key = topic.unwrap_or("index").trim().to_ascii_lowercase();
    let content = match key.as_str() {
        "std" => "Stdlib batteries: `fang-blood std b64-enc|b64-dec|hex-enc|hex-dec|crc32|rle-roundtrip|regex|diff|fuzzy|csv|toml|url|semver|uuid`. Built-in apps: `grep`, `fd`, `jq`.",
        "effects" => "Effects & `.fbg`: Use `service`, `layer`, `provide_test { provide { MemFs, MemKv, MemSql, LoopbackHttp, FakeClock } { ... } }` with `let`, `table.*`, `sql.*`, `tape.pick(max)`, and `==`/`!=`/`>`/`<`.",
        "testing" => "Tests: `fang-blood test <file.fg> [--changed] [--list [fn]] [-k sub] [--failed] [--last] [--slowest N] [--seeds A:B] [--fuzz 500ms] [--replay fb1_...] [--trace fn]`.",
        "concurrency" => "Concurrency: `scoped_race` and `scoped_join` execute sibling tasks in `std::thread::scope` with cooperative `CancelToken` cancellation; `actor-sim` models ring mailboxes.",
        "sql" => "SQL: `MemSql` supports `CREATE TABLE`, `INSERT ... VALUES (...)` with `?` params, `SELECT` (`WHERE`, `AND`, `ORDER BY`, `LIMIT`, `COUNT(*)`, `SUM`, `MIN`, `MAX`), `UPDATE`, `DELETE` — proven safe by `sql_kernel`.",
        "derive" => "Derives: `//@derive(Json, Cli, KvRow, SqlRow, Eq, Show, Copy, HttpApi)` on structs and `//@derive(HttpApi)` on `service` blocks (`NameService`, `NameHttpApp`, `NameHttpClient`).",
        "model-check" => "Model check: `fang-blood model-check <file.fg> --init ... --step ... --invariant ... --actions 0,1 [--action-names a,b] [--emit-graph] [--check-deadlocks] [--eventually fn]`.",
        "re" => "Binary RE: `inspect`, `extract`, `reconstruct`, `re-crate`, `parity --emulate`, `ledger`, `synthesize-spec`, and persistent Zword/REA MCP session pooling.",
        "perf" => "Perf & cache: `fang-blood profile <file.fg> [--iters N] [--compare base.json]`, `bench`, `cache status`, and `cache prune [--max-mb N] [--dry-run]` (85% high-water LRU).",
        "upgrading" => "Upgrading: `fang-blood rewrite [dir] [--apply]`, `lint [dir] --dead [--entry fn] --fix [--dry-run]`, and `contract-diff old.fg new.fg --fail-on-regression`.",
        _ => "Topics: std, effects, testing, concurrency, sql, derive, model-check, re, perf, upgrading. Run `fang-blood guide <topic>`.",
    };
    let topics: Vec<JsonValue> = [
        "index", "std", "effects", "testing", "concurrency", "sql", "derive", "model-check", "re", "perf", "upgrading",
    ]
    .iter()
    .map(|t| JsonValue::Str((*t).into()))
    .collect();

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("topic", JsonValue::Str(key)),
        ("content", JsonValue::Str(content.into())),
        ("topics", JsonValue::Array(topics)),
    ])
}

fn manifest_deps(root: &Path) -> Vec<String> {
    let p = root.join("fang-blood.toml");
    let Ok(raw) = fs::read_to_string(p) else {
        return Vec::new();
    };
    let mut deps = Vec::new();
    let mut in_deps = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_deps = t == "[packages]" || t == "[dependencies]";
            continue;
        }
        if in_deps && !t.is_empty() && !t.starts_with('#') {
            if let Some((k, _)) = t.split_once('=') {
                deps.push(k.trim().to_string());
            }
        }
    }
    deps.sort();
    deps.dedup();
    deps
}

fn write_manifest_deps(root: &Path, deps: &[String]) -> Result<(), String> {
    let p = root.join("fang-blood.toml");
    let existing = fs::read_to_string(&p).unwrap_or_else(|_| "name = \"app\"\nmembers = [\".\"]\n".into());
    let mut kept = Vec::new();
    let mut in_deps = false;
    for line in existing.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_deps = t == "[packages]" || t == "[dependencies]";
            if in_deps {
                continue;
            }
        }
        if !in_deps {
            kept.push(line.to_string());
        }
    }
    if !deps.is_empty() {
        if !kept.last().map(|l| l.is_empty()).unwrap_or(true) {
            kept.push(String::new());
        }
        kept.push("[packages]".into());
        for d in deps {
            let ver = CATALOG
                .iter()
                .find(|c| c.name == d.as_str())
                .map(|c| c.version)
                .unwrap_or("0.5.0");
            kept.push(format!("{} = \"^{}\"", d, ver));
        }
    }
    fs::write(&p, format!("{}\n", kept.join("\n")))
        .map_err(|e| format!("failed to write '{}': {}", p.display(), e))
}

/// Offline package manager: `search`, `info`, `add`, `remove`, `lock`, `why`, `init`.
pub fn pkg_command(
    root: &Path,
    sub: &str,
    arg: Option<&str>,
    dry_run: bool,
) -> Result<JsonValue, String> {
    match sub {
        "search" => {
            let kw = arg.unwrap_or("").to_ascii_lowercase();
            let hits: Vec<JsonValue> = CATALOG
                .iter()
                .filter(|c| {
                    kw.is_empty()
                        || c.name.to_ascii_lowercase().contains(&kw)
                        || c.summary.to_ascii_lowercase().contains(&kw)
                })
                .map(|c| {
                    JsonValue::obj(vec![
                        ("name", JsonValue::Str(c.name.into())),
                        ("version", JsonValue::Str(c.version.into())),
                        ("summary", JsonValue::Str(c.summary.into())),
                        ("kernel", JsonValue::Str(c.kernel.into())),
                    ])
                })
                .collect();
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("count", JsonValue::Int(hits.len() as i64)),
                ("packages", JsonValue::Array(hits)),
            ]))
        }
        "info" => {
            let name = arg.ok_or("usage: fang-blood pkg info <name>")?;
            let spec = CATALOG
                .iter()
                .find(|c| c.name == name)
                .ok_or_else(|| format!("unknown package '{}'", name))?;
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("name", JsonValue::Str(spec.name.into())),
                ("version", JsonValue::Str(spec.version.into())),
                ("summary", JsonValue::Str(spec.summary.into())),
                ("kernel", JsonValue::Str(spec.kernel.into())),
                ("installed", JsonValue::Bool(manifest_deps(root).contains(&name.to_string()))),
            ]))
        }
        "add" => {
            let name = arg.ok_or("usage: fang-blood pkg add <name> [--dry-run]")?;
            let spec = CATALOG
                .iter()
                .find(|c| c.name == name)
                .ok_or_else(|| format!("unknown package '{}'", name))?;
            let mut deps = manifest_deps(root);
            let added = !deps.contains(&name.to_string());
            if added {
                deps.push(name.to_string());
                deps.sort();
            }
            if !dry_run && added {
                write_manifest_deps(root, &deps)?;
            }
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("package", JsonValue::Str(spec.name.into())),
                ("version", JsonValue::Str(spec.version.into())),
                ("added", JsonValue::Bool(added)),
                ("dry_run", JsonValue::Bool(dry_run)),
            ]))
        }
        "remove" => {
            let name = arg.ok_or("usage: fang-blood pkg remove <name>")?;
            let mut deps = manifest_deps(root);
            let before = deps.len();
            deps.retain(|d| d != name);
            let removed = deps.len() < before;
            if !dry_run && removed {
                write_manifest_deps(root, &deps)?;
            }
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("package", JsonValue::Str(name.into())),
                ("removed", JsonValue::Bool(removed)),
                ("dry_run", JsonValue::Bool(dry_run)),
            ]))
        }
        "lock" => {
            let deps = manifest_deps(root);
            let mut lock_body = String::from("# fang-blood.lock (SHA-256 deterministic lockfile)\n");
            for d in &deps {
                let ver = CATALOG
                    .iter()
                    .find(|c| c.name == d.as_str())
                    .map(|c| c.version)
                    .unwrap_or("0.5.0");
                let digest = sha256_hex(format!("{}@{}", d, ver).as_bytes());
                lock_body.push_str(&format!("{} = \"{}\"\n# sha256:{}\n", d, ver, digest));
            }
            let lock_path = root.join("fang-blood.lock");
            if !dry_run {
                fs::write(&lock_path, &lock_body)
                    .map_err(|e| format!("failed writing lockfile: {}", e))?;
            }
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("lockfile", JsonValue::Str(lock_path.display().to_string().replace('\\', "/"))),
                ("locked_count", JsonValue::Int(deps.len() as i64)),
                ("lock_sha256", JsonValue::Str(sha256_hex(lock_body.as_bytes()))),
            ]))
        }
        "why" => {
            let name = arg.ok_or("usage: fang-blood pkg why <name>")?;
            let deps = manifest_deps(root);
            let direct = deps.contains(&name.to_string());
            let spec = CATALOG.iter().find(|c| c.name == name);
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("package", JsonValue::Str(name.into())),
                ("direct_dependency", JsonValue::Bool(direct)),
                ("kernel", JsonValue::Str(spec.map(|s| s.kernel).unwrap_or("unknown").into())),
            ]))
        }
        "init" => {
            let p = root.join("fang-blood.toml");
            if !p.exists() && !dry_run {
                write_manifest_deps(root, &[])?;
            }
            Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("manifest", JsonValue::Str(p.display().to_string().replace('\\', "/"))),
            ]))
        }
        other => Err(format!("unknown pkg subcommand '{}'", other)),
    }
}
