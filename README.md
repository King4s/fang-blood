# fang-blood (`v0.8.0`)

Isolated **Fang-First Rust + Blood + Zword + REA** unified AI toolchain — **zero external Cargo crates** (`std` + sibling read-only `path = "../fang"`), `#![forbid(unsafe_code)]`, zero Clippy warnings (`-D warnings`).

## Quick Start

```sh
git clone https://github.com/King4s/fang
git clone https://github.com/King4s/fang-blood
cd fang-blood
cargo clippy --no-deps --all-targets -- -D warnings
cargo test
cargo build --release
```

## 26 Formally Verified Fang Kernels (`fang_core/*.fg` → `src/generated/*.rs`)

| Kernel | VCs | Purpose |
|---|---|---|
| `blood_scheduler.fg` | `29/29` | Virtual clock, race tie-breaking, model-check budget, MemFs quota, test skip gate |
| `ir_lifter_kernel.fg` | `18/18` | Shift masking, precedence, bitwidth masks, paren balance |
| `contract_oracle.fg` | `15/15` | Interval expansion, containment, range classification |
| `patch_planner.fg` | `16/16` | Range overlap detection, coverage %, monotonic stage promotion |
| `actor_router.fg` | `17/17` | Ring-buffer mailbox enqueue/dequeue, round-robin actor turns |
| `semver_graph.fg` | `10/10` | DAG Kahn step/cycle guards, transitive cache validity |
| `bfs_parent_kernel.fg` | `10/10` | Parent-pointer BFS trace step bounds & graph edge budget |
| `cache_policy.fg` | `10/10` | Prop-test cache-skip policy & parallel workspace worker bounds |
| `sql_kernel.fg` | `15/15` | SQL row/col caps, LIMIT clamping, and i64 comparison safety |
| `cache_pruner.fg` | `8/8` | 85% high-water LRU cache eviction target & saturating subtract |
| `codec_kernel.fg` | `17/17` | Base64 output length, SemVer cmp/caret rules, RLE run bounds |
| `impact_kernel.fg` | `10/10` | Reverse call-graph traversal budget & impact percentage |
| `archive_kernel.fg` | `9/9` | LZ77 sliding-window bounds & TAR 512-byte alignment |
| `resilience_kernel.fg` | `21/21` | Token bucket, exponential backoff loop, 3-state circuit breaker |
| `jwt_policy_kernel.fg` | `10/10` | JWT `exp`/`nbf` and clock-skew policy bounds |
| `decimal_kernel.fg` | `16/16` | Scaled fixed-point Decimal arithmetic & basis points |
| `binfmt_kernel.fg` | `8/8` | Binary slice bounds, section cap & packed entropy threshold |
| `datastruct_kernel.fg` | `12/12` | Generational `SlotMap` bounds, `PrefixTrie` depth & Bloom index |
| `schedule_kernel.fg` | `12/12` | 5-field cron validation & monotonic minute ticking |
| `wire_kernel.fg` | `3/3` | WebSocket payload limit, Protobuf wire types & varint steps |
| `contract_advisor_kernel.fg` | `5/5` | Contract strength score (0–100) & Liskov compatibility gate |
| `crypto_kernel.fg` | `9/9` | KDF iteration/length bounds, Merkle depth/parent & CT byte fold |
| `crdt_kernel.fg` | `6/6` | CRDT node bounds, GCounter merge/inc & LWW ordering |
| `workflow_kernel.fg` | `10/10` | Workflow step cap, bounded retries & LIFO compensation count |
| `scanner_kernel.fg` | `6/6` | Binary scan window bounds, rule cap & string length cap |
| `policy_kernel.fg` | `3/3` | Default-deny RBAC/ABAC deny-overrides & allow-overrides |

Total: **305/305 VCs proved**, `fang audit --strict --no-alloc --no-recursion` clean, SHA-256 certified.

## Shipped Releases

- **v0.2.0 (#1–#10):** `.fbg` `service`/`layer`/`provide_test`, `//@derive(Json,Cli,HttpApi,KvRow)`, real `std::thread::scope` `scoped_race`/`scoped_join`, `Struct`/`Enum`/`Array` `model-check`, workspace + global cache + `watch`, cached native `run` + `bench`, `MemKv`/`LoopbackHttp`/`TapeRng`, C→Fang lifter + Zword parity, session pool + `reconstruct`, enriched `lsp` + `fmt`/`lint` + templates.
- **v0.3.0 (#11–#20):** Multi-stmt C lifter, `synthesize-spec`, `ledger`, `actor-sim`, `dag` + `contract-diff`, auto `repair`, `re-crate`, `mutate` + `snapshot`, Merkle `cert-bundle`, HTML `report`, `SKILL.md`.
- **v0.4.0:** `bfs_parent_kernel` + `cache_policy`, prop-test cache-skip, parallel workspace, parent-pointer BFS + Mermaid `stateDiagram-v2`, `from_json` + `HttpApi` CRUD, richer `.fbg`, compound/ternary lifter, live LSP diagnostics & symbols, CWD-independent `doctor()`, Clippy CI gate.
- **v0.5.0:** `sql_kernel` + `cache_pruner` + `codec_kernel`, `map`/`show`/`lint --dead --fix`/`rewrite`, extended test runner (`--list`/`-k`/`--failed`/`--last`/`--slowest`/`--seeds`/`--fuzz`/`fb1_` replay/`--trace`), `MemSql`, `@derive(SqlRow/Eq/Show/Copy)` + `service HttpApi`, `cache prune` (85% LRU), `profile`, `guide`, `pkg` + lockfile, stdlib batteries, `grep`/`fd`/`jq`, `build --emit`, `run -- args`, `--self-profile`, `editors/`.
- **v0.6.0 (Next 10):** Full-body `show` + transitive `impact` (`impact_kernel`), `MemSql` v2 (`INNER JOIN`, `GROUP BY`/`HAVING`, `DISTINCT`, `BEGIN`/`COMMIT`/`ROLLBACK`), LZ77 + POSIX `tar` + stored `zip` (`archive_kernel`), `TokenBucket`/`RetryPolicy`/`CircuitBreaker`/`MetricsRegistry` (`resilience_kernel`), nested YAML + JSON Schema + Markdown AST + dev HS256 JWT (`jwt_policy_kernel`), temporal `leads_to` (`P ~> Q`) + multi-invariants + interactive HTML/SVG state graph, multi-branch `if/else if/else` + pure C `while` loop lifter with auto `decreases`, fixed-point `Decimal` (`decimal_kernel`) + RFC-3339 `DateTimeUtc` + safe UTF-8 slicing, CI `ratchet-diff` + SARIF v2.1.0, `eval` + atomic `fb_pipeline` MCP orchestrator (**45 MCP tools**).
- **v0.7.0 (Next 10):** Offline `binfmt` PE/ELF/Mach-O/WASM header + entropy inspector (`binfmt_kernel`), generational `SlotMap` + `PrefixTrie` + `BloomFilter` (`datastruct_kernel`), verified 5-field `CronExpr` + virtual `FakeClock` timeline (`schedule_kernel`), HTTP/1.1 + RFC-6455 WebSocket + Protobuf + CBOR wire codecs (`wire_kernel`), contract strength advisor + Liskov compatibility checker (`contract_advisor_kernel`), offline/Zword binary diff (`re-diff`), deterministic Raft-lite cluster simulator with partition/heal invariants (`cluster-sim`), zero-dep XML/HTML extractor + dark SVG bar charts (embedded in `report`), interactive `repl` + `watch --fbg`, all-in-one `release-check` + `bench_diff` (**55 MCP tools**).
- **v0.8.0 (Next 10):** Pure-Rust HMAC-SHA256 / HKDF-SHA256 / PBKDF2-HMAC-SHA256 / constant-time eq & `MerkleTree` inclusion proofs in `cert-bundle` (`crypto_kernel`), CRDTs (`GCounter`, `PnCounter`, `LwwRegister`, `OrSet`) + hash-chained `EventLog` + law verifier (`crdt_kernel`), workflow/saga runner with guards, bounded retries, LIFO compensation rollback & Mermaid (`workflow_kernel`), C→Fang lifter v4 (`for`-loops, `switch/case`, bitfields), offline binary strings + import detection + YARA-lite scanner (`scanner_kernel`), Policy-as-Code RBAC/ABAC engine with conflict audit & who-can-access (`policy_kernel`), `MemSql` v3 (`CREATE INDEX`, `ALTER TABLE ADD COLUMN`, `LEFT JOIN`, `EXPLAIN`, repeatable migrations), persistent `fuzz-corpus` + binary shrinking regression export, offline HTML+SVG `arch-map` explorer, `.fbg` v3 bounded channels, streaming pipelines & `mock_service` overrides (**65 MCP tools**).

## CLI Quick Reference

```sh
fang-blood doctor | lsp | mcp
fang-blood check|test|fmt|lint|mutate|repair <file.fg>
fang-blood contract-diff <old.fg> <new.fg> --fail-on-regression
fang-blood synthesize-spec <file.fg> <fn> --samples 0,1,42 [--apply]
fang-blood workspace test . --changed | dag . | cert-bundle . -o bundle.json | report . -o report.html
fang-blood fbg run examples/app_effects.fbg
fang-blood sim examples/batteries_full.blood.json --fg examples/lock_protocol.fg
fang-blood actor-sim examples/actor_ring.json
fang-blood model-check examples/struct_protocol.fg --init door_init --step door_step --invariant door_invariant --actions 0,1,2 --check-deadlocks --eventually door_eventually_unlocked
fang-blood ledger init|upsert|status ledger.json
fang-blood run examples/hello_native.fg | bench examples/lock_protocol.fg | derive examples/api_types.fg -o dist
fang-blood inspect /path/to/binary
fang-blood extract /path/to/binary 0x140001010 -o out.fg
fang-blood reconstruct /path/to/binary 0x140001010 -o dist/re
fang-blood re-crate /path/to/binary 0x140001010 -o dist/crate
fang-blood parity /path/to/binary 0x140001010 out.fg re_140001010 --emulate --fuzz 4
```

## MCP Server (`fang-blood mcp` — 65 tools)

`fb_check`, `fb_test_changed`, `fb_model_check`, `fb_provide_sim`, `fb_fbg_run`, `fb_derive`, `fb_workspace_test`, `fb_run`, `fb_bench`, `fb_build`, `fb_re_inspect`, `fb_re_extract`, `fb_re_reconstruct`, `fb_re_rea_call`, `fb_doctor`, `fb_synthesize_spec`, `fb_ledger`, `fb_actor_sim`, `fb_contract_diff`, `fb_repair`, `fb_re_crate`, `fb_cert_bundle`, `fb_re_parity`, `fb_mutate`, `fb_report`, `fb_map`, `fb_show`, `fb_lint`, `fb_sql`, `fb_cache`, `fb_profile`, `fb_guide`, `fb_pkg`, `fb_std`, `fb_grep_jq`, `fb_impact`, `fb_archive`, `fb_resilience`, `fb_doc_auth`, `fb_decimal_time`, `fb_ratchet`, `fb_sarif`, `fb_eval`, `fb_pipeline`, `fb_rewrite`, `fb_binfmt`, `fb_datastruct`, `fb_schedule`, `fb_wire`, `fb_contract_advisor`, `fb_re_diff`, `fb_cluster_sim`, `fb_xml_svg`, `fb_release_check`, `fb_bench_diff`, `fb_crypto`, `fb_merkle_proof`, `fb_crdt`, `fb_workflow`, `fb_yara`, `fb_policy`, `fb_sql_migrate`, `fb_fuzz_corpus`, `fb_arch_map`, `fb_lifter_v4`.
