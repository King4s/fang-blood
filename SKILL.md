---
name: fang-blood
description: Unified Fang-First verified systems builder combining Blood-style effects, model checking, actor simulation, incremental workspace caching, native execution, and Zword+REA binary reconstruction.
---

# fang-blood (`v0.5.0`)

Zero-dependency Rust + Fang AI toolchain (35 MCP tools, `#![forbid(unsafe_code)]`, 11 formally verified Fang kernels, 165/165 VCs).

## End-to-End AI Workflow

1. **Discover & Guide:** `fb_guide`, `fb_pkg` (`search`/`add`/`lock`/`why`), `fb_map`, `fb_show` (`--docs`/`--callers`/`--expanded`), `fb_grep_jq` (`grep`/`fd`/`jq`).
2. **Inspect & Extract:** `fb_re_inspect` → `fb_re_extract` (persistent Zword session; pure C lift incl. compound assignments & ternaries or honest `contract_stub`).
3. **Synthesize Spec, Parity & Repair:** `fb_synthesize_spec` → `fb_re_parity` → `fb_repair`.
4. **Prove, SQL & Guard:** `fb_check`, `fb_test_changed` (`--list`/`-k`/`--failed`/`--last`/`--slowest`/`--seeds`/`--fuzz`/`fb1_` replay/`--trace`), `fb_lint` (`--dead`/`--fix`), `fb_sql` (`MemSql`), `fb_contract_diff`, `fb_mutate`, `fb_model_check` (parent-pointer BFS + Mermaid `stateDiagram-v2`), `fb_actor_sim`, `fb_provide_sim`, `fb_fbg_run`.
5. **Profile, Cache, Certify & Ship:** `fb_profile`, `fb_cache` (`status`/`prune` 85% LRU), `fb_std` (RLE, CRC32, Base64, Hex, regex, diff, fuzzy, CSV, TOML, URL, SemVer, UUID), `fb_ledger` → `fb_cert_bundle` → `fb_report` → `fb_build` (`--emit exe|staticlib|cdylib|wasm-opt`) / `fb_run` / `fb_re_crate`.

## Verified Fang Kernels (`fang_core/*.fg`)

- `blood_scheduler.fg` — virtual clock, race tie-breaking, model-check budget, MemFs quota, test skip gate
- `ir_lifter_kernel.fg` — shift masking, precedence, bitwidth masks, paren balance
- `contract_oracle.fg` — interval expansion, containment, range classification
- `patch_planner.fg` — address range overlap, coverage %, monotonic stage promotion
- `actor_router.fg` — ring-buffer mailbox enqueue/dequeue, round-robin actor turns
- `semver_graph.fg` — DAG Kahn step/cycle guards, transitive cache validity
- `bfs_parent_kernel.fg` — parent-pointer BFS trace step bounds & graph edge budget
- `cache_policy.fg` — prop-test cache-skip policy & parallel workspace worker bounds
- `sql_kernel.fg` — SQL row/column caps, LIMIT clamping, i64 comparison safety
- `cache_pruner.fg` — 85% high-water LRU cache eviction target & saturating subtract
- `codec_kernel.fg` — Base64 output length, SemVer cmp/caret rules, RLE run bounds
