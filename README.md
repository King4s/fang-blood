# fang-blood (`v1.0.0`)

Isolated **Fang-First Rust + Blood + Zword + REA** unified AI toolchain — **zero external Cargo crates** (`std` + sibling read-only `path = "../fang"`), `#![forbid(unsafe_code)]`, zero Clippy warnings (`-D warnings`).

## Relation to `anomalyco/blood` & What Fang Adds

`fang-blood` is an **independent clean-room companion and parity toolchain** inspired by [`anomalyco/blood`](https://github.com/anomalyco/blood) (MIT) — it is **not** a git fork of `anomalyco/blood`.

Built on top of [`King4s/fang`](https://github.com/King4s/fang), it adds:

- **Zero-dependency SMT formal verification:** 60 formally verified Fang kernels (`536/536` VCs proved), audited with `fang audit --strict --no-alloc --no-recursion`.
- **Tamper-evident proof certificates:** SHA-256 signed verification bundles for every kernel.
- **Zero `unsafe` & native Windows parity:** `#![forbid(unsafe_code)]` Rust host with full CLI, LSP, and 112-tool MCP server support on Windows and Linux.
- **C11 & WebAssembly FFI export:** `fang bindgen --lang c|js` produces static-linkable C11 headers/sources and WASM modules aligned with Blood's static `Ffi.archives` integration model.

We welcome collaboration with the Blood project and are open to **MIT / Apache-2.0 dual-licensing** for any components upstream may wish to adopt.

## Quick Start

```sh
git clone https://github.com/King4s/fang
git clone https://github.com/King4s/fang-blood
cd fang-blood
cargo clippy --no-deps --all-targets -- -D warnings
cargo test
cargo build --release
```

## 60 Formally Verified Fang Kernels (`fang_core/*.fg` → `src/generated/*.rs`)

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
| `search_kernel.fg` | `8/8` | BM25 term length, top-K clamp & scaled TF bound |
| `solver_kernel.fg` | `4/4` | Formula DAG cell cap & domain narrowing bounds |
| `timeseries_kernel.fg` | `16/16` | Window cap, percentile index `< n` & EMA step |
| `accounting_kernel.fg` | `5/5` | Double-entry leg cap, balance equality & net delta |
| `decision_kernel.fg` | `5/5` | Decision rule cap, range validity & overlap predicate |
| `geo_kernel.fg` | `6/6` | Micro-degree lat/lon bounds, geohash precision & bbox |
| `graph_kernel.fg` | `8/8` | Node/edge bounds & Dijkstra relaxation monotonicity |
| `dsp_kernel.fg` | `3/3` | FFT size bounds & matrix dimension compatibility |
| `fairq_kernel.fg` | `12/12` | DRR deficit credit/send bounds & leaky bucket cap |
| `automata_kernel.fg` | `6/6` | DFA state/step budget & token span bounds |
| `flags_kernel.fg` | `7/7` | BPS bucketing `< 10000` & kill-switch rollout gate |
| `lsm_kernel.fg`–`peg_kernel.fg` (16 kernels) | `84/84` | LSM/WAL, B+Tree, VM, 2PC, Buddy Alloc, Build DAG, Merge3, Stream Windows, Petri, Quota, AEAD, ASN.1, DNS/CIDR, Huffman, RV32I, PEG |
| `effect_kernel.fg`–`ed25519_kernel.fg` (5 kernels) | `47/47` | Algebraic effect leak/resume bounds, `.fbg` codegen DI gates, live HTTP/WAL limits, DPLL SAT budget, X25519 scalar clamping |
| `update_kernel.fg` | `12/12` | Dual-sided SemVer comparison, fast-forward/dirty pull guards, release scan bounds |
| `blood_v30_kernel.fg` | `8/8` | Blood `v0.0.29`+`v0.0.30` `@sealed`/impl visibility, `LogSim`, SigV4 expiry, `pkg/grammar` `ERR_LIMIT` bounds |

Total: **536/536 VCs proved**, `fang audit --strict --no-alloc --no-recursion` clean, SHA-256 certified.

## Shipped Releases

- **v0.2.0 (#1–#10):** `.fbg` `service`/`layer`/`provide_test`, `//@derive(Json,Cli,HttpApi,KvRow)`, real `std::thread::scope` `scoped_race`/`scoped_join`, `Struct`/`Enum`/`Array` `model-check`, workspace + global cache + `watch`, cached native `run` + `bench`, `MemKv`/`LoopbackHttp`/`TapeRng`, C→Fang lifter + Zword parity, session pool + `reconstruct`, enriched `lsp` + `fmt`/`lint` + templates.
- **v0.3.0 (#11–#20):** Multi-stmt C lifter, `synthesize-spec`, `ledger`, `actor-sim`, `dag` + `contract-diff`, auto `repair`, `re-crate`, `mutate` + `snapshot`, Merkle `cert-bundle`, HTML `report`, `SKILL.md`.
- **v0.4.0:** `bfs_parent_kernel` + `cache_policy`, prop-test cache-skip, parallel workspace, parent-pointer BFS + Mermaid `stateDiagram-v2`, `from_json` + `HttpApi` CRUD, richer `.fbg`, compound/ternary lifter, live LSP diagnostics & symbols, CWD-independent `doctor()`, Clippy CI gate.
- **v0.5.0:** `sql_kernel` + `cache_pruner` + `codec_kernel`, `map`/`show`/`lint --dead --fix`/`rewrite`, extended test runner (`--list`/`-k`/`--failed`/`--last`/`--slowest`/`--seeds`/`--fuzz`/`fb1_` replay/`--trace`), `MemSql`, `@derive(SqlRow/Eq/Show/Copy)` + `service HttpApi`, `cache prune` (85% LRU), `profile`, `guide`, `pkg` + lockfile, stdlib batteries, `grep`/`fd`/`jq`, `build --emit`, `run -- args`, `--self-profile`, `editors/`.
- **v0.6.0 (Next 10):** Full-body `show` + transitive `impact` (`impact_kernel`), `MemSql` v2 (`INNER JOIN`, `GROUP BY`/`HAVING`, `DISTINCT`, `BEGIN`/`COMMIT`/`ROLLBACK`), LZ77 + POSIX `tar` + stored `zip` (`archive_kernel`), `TokenBucket`/`RetryPolicy`/`CircuitBreaker`/`MetricsRegistry` (`resilience_kernel`), nested YAML + JSON Schema + Markdown AST + dev HS256 JWT (`jwt_policy_kernel`), temporal `leads_to` (`P ~> Q`) + multi-invariants + interactive HTML/SVG state graph, multi-branch `if/else if/else` + pure C `while` loop lifter with auto `decreases`, fixed-point `Decimal` (`decimal_kernel`) + RFC-3339 `DateTimeUtc` + safe UTF-8 slicing, CI `ratchet-diff` + SARIF v2.1.0, `eval` + atomic `fb_pipeline` MCP orchestrator (**45 MCP tools**).
- **v0.7.0 (Next 10):** Offline `binfmt` PE/ELF/Mach-O/WASM header + entropy inspector (`binfmt_kernel`), generational `SlotMap` + `PrefixTrie` + `BloomFilter` (`datastruct_kernel`), verified 5-field `CronExpr` + virtual `FakeClock` timeline (`schedule_kernel`), HTTP/1.1 + RFC-6455 WebSocket + Protobuf + CBOR wire codecs (`wire_kernel`), contract strength advisor + Liskov compatibility checker (`contract_advisor_kernel`), offline/Zword binary diff (`re-diff`), deterministic Raft-lite cluster simulator with partition/heal invariants (`cluster-sim`), zero-dep XML/HTML extractor + dark SVG bar charts (embedded in `report`), interactive `repl` + `watch --fbg`, all-in-one `release-check` + `bench_diff` (**55 MCP tools**).
- **v0.8.0 (Next 10):** Pure-Rust HMAC-SHA256 / HKDF-SHA256 / PBKDF2-HMAC-SHA256 / constant-time eq & `MerkleTree` inclusion proofs in `cert-bundle` (`crypto_kernel`), CRDTs (`GCounter`, `PnCounter`, `LwwRegister`, `OrSet`) + hash-chained `EventLog` + law verifier (`crdt_kernel`), workflow/saga runner with guards, bounded retries, LIFO compensation rollback & Mermaid (`workflow_kernel`), C→Fang lifter v4 (`for`-loops, `switch/case`, bitfields), offline binary strings + import detection + YARA-lite scanner (`scanner_kernel`), Policy-as-Code RBAC/ABAC engine with conflict audit & who-can-access (`policy_kernel`), `MemSql` v3 (`CREATE INDEX`, `ALTER TABLE ADD COLUMN`, `LEFT JOIN`, `EXPLAIN`, repeatable migrations), persistent `fuzz-corpus` + binary shrinking regression export, offline HTML+SVG `arch-map` explorer, `.fbg` v3 bounded channels, streaming pipelines & `mock_service` overrides (**65 MCP tools**).
- **v0.9.0 (#1–#10):** In-memory BM25 inverted-index search (`search_kernel`), formula DAG evaluator & bounded integer constraint solver (`solver_kernel`), timeseries SMA/EMA/P50-P99/z-score anomalies + SVG sparkline (`timeseries_kernel`), double-entry accounting ledger with Trial Balance & idempotency (`accounting_kernel`), DMN decision-table overlap/gap verifier + Fang codegen (`decision_kernel`), offline x86-64 prolog scanner + non-destructive in-memory patch simulator (`bin-cfg`), deterministic packet chaos simulator (`chaos-net`), AI context-budget packer (`context-pack`), CycloneDX v1.5 SBOM with kernel VC proofs (`sbom`), `.fbg` v4 `import`, `fuzz_prop` & `expect_err` (**75 MCP tools**).
- **v0.10.0 (#11–#20):** Geo-spatial Geohash/Haversine/PIP/SpatialIndex (`geo_kernel`), weighted graph Dijkstra/Kruskal MST/SCC/Edmonds-Karp max-flow (`graph_kernel`), Radix-2 FFT/IFFT, FIR filter, cosine similarity, matrix mul & Gaussian solve (`dsp_kernel`), DRR fair-queueing & leaky bucket (`fairq_kernel`), Thompson NFA→DFA linear-time `O(n)` regex & lexer (`automata_kernel`), JSON Schema evolution checker (`schema-evo`), deterministic SHA-256 feature-flag bucketing & A/B audit (`flags_kernel`), Mustache-lite auto-escaping template engine (`template`), deterministic secret/PII/Luhn-card redactor (`redact`), standalone Rust fuzz harness generator (`harness-gen`) (**85 MCP tools**).
- **v0.11.0 (#1–#10):** LSM-tree + CRC32 WAL (`lsm_kernel`), order-N B+Tree + LRU page cache (`btree_kernel`), statically verified bytecode VM (`vm_kernel`), 2PC atomic transaction coordinator (`tx2pc_kernel`), safe buddy allocator with double-free detection (`alloc_kernel`), content-addressed build DAG (`build_dag_kernel`), 3-way merge (`merge_kernel`), streaming windows + monotonic watermarks (`window_kernel`), Petri-net reachability/deadlock/P-invariant verifier (`petri_kernel`), multi-tenant soft/hard quota meter (`quota_kernel`) (**95 MCP tools**).
- **v0.12.0 (#11–#20):** RFC 8439 ChaCha20-Poly1305 AEAD (`aead_kernel`), ASN.1 DER TLV decoder (`asn1_kernel`), RFC 1035 DNS wire codec + CIDR LPM routing (`net_kernel`), canonical Huffman codec (`huffman_kernel`), offline RV32I RISC-V decoder & emulator (`isa_kernel`), PE/ELF binary hardening auditor (`bin-harden`), Packrat memoized PEG parser (`peg_kernel`), Jaro-Winkler/Damerau-Levenshtein/MinHash dedup (`dedup`), OpenAPI 3.1 generator (`openapi`), unified HTML+SVG platform scoreboard (`scoreboard`) (**105 MCP tools**).
- **v1.0.0 (Full Blood Parity on Windows):** Static algebraic effect checker + resumable `handle ... resume` (`effect_kernel`), `.fbg` → standalone native Rust & `.exe` compiler (`fbg build --emit rust|exe`, `fbg_codegen_kernel`), live `TcpListener` HTTP/1.1 server + disk-persistent CRC32-WAL SQL (`serve`, `http_server_kernel`), upgraded LSP (`hover`, `definition`, `codeAction`, `.fbg` diagnostics), pure-Rust DPLL SAT-solver + RBAC/ABAC policy consistency (`sat`, `sat_kernel`), C→Fang Lifter v5 + multi-function call-graph lifting, pure-Rust RFC 7748 X25519 + certificate attestation signing (`x25519`, `ed25519_kernel`), BM25 tool router & batch executor (`fb_discover`, `fb_batch`) (**110 MCP tools**).

## CLI Quick Reference

```sh
fang-blood doctor | lsp | mcp
fang-blood check|test|fmt|lint|mutate|repair <file.fg>
fang-blood contract-diff <old.fg> <new.fg> --fail-on-regression
fang-blood synthesize-spec <file.fg> <fn> --samples 0,1,42 [--apply]
fang-blood workspace test . --changed | dag . | cert-bundle . -o bundle.json | report . -o report.html
fang-blood fbg run examples/app_effects.fbg
fang-blood fbg check-effects examples/v10_blood_effects_app.fbg
fang-blood fbg build examples/v10_blood_effects_app.fbg --emit exe -o dist/fbg
fang-blood serve --port 0 --max-requests 1 [--db app.wal]
fang-blood sat 3 "1 2;-1 3;-2 -3"
fang-blood x25519 <priv_hex> [peer_pub_hex]
fang-blood discover "verify fang contracts"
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

## MCP Server (`fang-blood mcp` — 112 tools)

v0.1–v0.10 (85 tools) + v0.11 (`fb_lsm`, `fb_btree`, `fb_vm`, `fb_tx_2pc`, `fb_allocator`, `fb_build_dag`, `fb_merge3`, `fb_stream_win`, `fb_petri`, `fb_quota`) + v0.12 (`fb_aead`, `fb_asn1`, `fb_net_pkt`, `fb_huffman`, `fb_isa_emu`, `fb_bin_harden`, `fb_peg`, `fb_dedup`, `fb_openapi`, `fb_scoreboard`) + v1.0.0 (`fb_discover`, `fb_batch`, `fb_fbg_build`, `fb_sat_solve`, `fb_x25519_sign`) + dual-sided updater (`fb_update`) + Blood `v0.0.29`–`v0.0.30` parity (`fb_blood_v30`).

## Dual-Sided Updates (`fang-blood update`)

`fang-blood` checks and updates from **both sides** — Fang (`King4s/fang` + `King4s/fang-blood`) and upstream Blood (`anomalyco/blood`):

```sh
# Check both sides (Fang repos/release + anomalyco/blood releases)
fang-blood update check

# Fast-forward pull Fang/fang-blood & reinstall binary, and cache Blood parity report + README/SKILL.md
fang-blood update apply

# Check or apply one side only
fang-blood update check --side blood --since-blood v0.0.26
fang-blood update apply --side fang

# Mark an upstream Blood release synced in upstream-blood.json after porting
fang-blood update --mark-blood-synced v0.0.29
```

For automated daily notifications, [`.github/workflows/blood-upstream-sync.yml`](.github/workflows/blood-upstream-sync.yml) runs [`scripts/sync_blood_upstream.ps1`](scripts/sync_blood_upstream.ps1) at `07:00 UTC` and maintains a single `upstream-sync` GitHub issue.
