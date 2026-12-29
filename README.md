# fang-blood (`v0.3.0`)

Isolated **Fang-First Rust + Blood + Zword + REA** unified AI toolchain — **zero external Cargo crates** (`std` + sibling read-only `path = "../fang"`), `#![forbid(unsafe_code)]`.

## Quick Start

```sh
git clone https://github.com/King4s/fang
git clone https://github.com/King4s/fang-blood
cd fang-blood
cargo test
cargo build --release
```

## 6 Formally Verified Fang Kernels (`fang_core/*.fg` → `src/generated/*.rs`)

| Kernel | VCs | Purpose |
|---|---|---|
| `blood_scheduler.fg` | `29/29` | Virtual clock, race tie-breaking, model-check budget, MemFs quota, test skip gate |
| `ir_lifter_kernel.fg` | `18/18` | Shift masking, precedence, bitwidth masks, paren balance |
| `contract_oracle.fg` | `15/15` | Interval expansion, containment, range classification |
| `patch_planner.fg` | `16/16` | Range overlap detection, coverage %, monotonic stage promotion |
| `actor_router.fg` | `17/17` | Ring-buffer mailbox enqueue/dequeue, round-robin actor turns |
| `semver_graph.fg` | `10/10` | DAG Kahn step/cycle guards, transitive cache validity |

Total: **105/105 VCs proved**, `fang audit --strict --no-alloc --no-recursion` clean, SHA-256 certified.

## 20 Shipped Upgrades

- **v0.2.0 (#1–#10):** `.fbg` `service`/`layer`/`provide_test`, `//@derive(Json,Cli,HttpApi,KvRow)`, real `std::thread::scope` `scoped_race`/`scoped_join`, `Struct`/`Enum`/`Array` `model-check` + deadlocks + `eventually`, `fang-blood.toml` workspace + global cache + `watch`, cached native `run` + `bench`, `MemKv`/`LoopbackHttp`/`TapeRng` batteries, C→Fang lifter + Zword `emulate_function` parity, persistent Zword/REA MCP session pool + `reconstruct`, enriched `lsp` + `fmt`/`lint` + `cli|mcp|tui|web` templates.
- **v0.3.0 (#11–#20, Fang-First):** Multi-statement C→Fang lifter (`re_lifter_expr.rs`), emulation-guided `synthesize-spec`, overlap-checked `ledger`, bounded-mailbox `actor-sim`, workspace `dag` + SMT `contract-diff`, auto `repair`, full `re-crate` standalone verified Rust crate generator, `mutate` + `snapshot` gate, tamper-evident Merkle `cert-bundle`, standalone HTML `report` dashboard + `SKILL.md` + **22-tool MCP server**.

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

## MCP Server (`fang-blood mcp` — 22 tools)

`fb_check`, `fb_test_changed`, `fb_model_check`, `fb_provide_sim`, `fb_fbg_run`, `fb_derive`, `fb_workspace_test`, `fb_run`, `fb_bench`, `fb_build`, `fb_re_inspect`, `fb_re_extract`, `fb_re_reconstruct`, `fb_re_rea_call`, `fb_doctor`, `fb_synthesize_spec`, `fb_ledger`, `fb_actor_sim`, `fb_contract_diff`, `fb_repair`, `fb_re_crate`, `fb_cert_bundle`.
