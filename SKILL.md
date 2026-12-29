---
name: fang-blood
description: Unified Fang-First verified systems builder combining Blood-style effects, model checking, actor simulation, incremental workspace caching, native execution, and Zword+REA binary reconstruction.
---

# fang-blood (`v0.3.0`)

Zero-dependency Rust + Fang AI toolchain (22 MCP tools, `#![forbid(unsafe_code)]`, 6 formally verified Fang kernels).

## End-to-End AI Workflow

1. **Inspect & Extract:** `fb_re_inspect` → `fb_re_extract` (uses persistent Zword session; lifts pure C or emits honest `contract_stub` with real `block_count`/`instruction_count`).
2. **Synthesize Spec & Repair:** `fb_synthesize_spec` (tight interval oracle from emulation or samples) → `fb_repair` (auto-synthesizes missing `requires`/`decreases`).
3. **Prove & Guard:** `fb_check`, `fb_test_changed`, `fb_contract_diff`, `fb_model_check` (Struct/Enum/Array + deadlocks + `eventually`), `fb_actor_sim` (bounded ring mailboxes), `fb_provide_sim` (`MemFs`/`MemKv`/`LoopbackHttp`/`TapeRng`/`race`/`timeout`), `fb_fbg_run`.
4. **Certify & Ship:** `fb_ledger` (overlap-free monotonic stage tracking) → `fb_cert_bundle` (Merkle SHA-256 attestation) → `fb_build` / `fb_run` / `fb_re_crate` (standalone zero-warning `#![forbid(unsafe_code)]` Rust crate).

## Verified Fang Kernels (`fang_core/*.fg`)

- `blood_scheduler.fg` — virtual clock, race tie-breaking, model-check budget, MemFs quota, test skip gate
- `ir_lifter_kernel.fg` — shift masking, precedence, bitwidth masks, paren balance
- `contract_oracle.fg` — interval expansion, containment, range classification
- `patch_planner.fg` — address range overlap, coverage %, monotonic stage promotion
- `actor_router.fg` — ring-buffer mailbox enqueue/dequeue, round-robin actor turns
- `semver_graph.fg` — DAG Kahn step/cycle guards, transitive cache validity
