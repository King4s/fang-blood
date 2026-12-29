---
name: fang-blood
description: Unified Fang-First verified systems builder combining Blood-style effects, model checking, actor simulation, incremental workspace caching, native execution, and Zword+REA binary reconstruction.
---

# fang-blood (`v0.4.0`)

Zero-dependency Rust + Fang AI toolchain (25 MCP tools, `#![forbid(unsafe_code)]`, 8 formally verified Fang kernels, 125/125 VCs).

## End-to-End AI Workflow

1. **Inspect & Extract:** `fb_re_inspect` → `fb_re_extract` (uses persistent Zword session; lifts pure C incl. compound assignments & ternaries or emits honest `contract_stub` with real `block_count`/`instruction_count`).
2. **Synthesize Spec, Parity & Repair:** `fb_synthesize_spec` (tight interval oracle from emulation or samples) → `fb_re_parity` (differential Zword emulation) → `fb_repair` (auto-synthesizes missing `requires`/`decreases`).
3. **Prove & Guard:** `fb_check`, `fb_test_changed` (prop-test cache-skip fast path), `fb_contract_diff`, `fb_mutate`, `fb_model_check` (parent-pointer BFS, deadlocks, `eventually`, Mermaid `stateDiagram-v2`), `fb_actor_sim`, `fb_provide_sim`, `fb_fbg_run` (`let`, parameterized layers, `table`, `tape.pick`).
4. **Certify & Ship:** `fb_ledger` → `fb_cert_bundle` (Merkle SHA-256 attestation) → `fb_report` (HTML dashboard) → `fb_build` / `fb_run` / `fb_re_crate`.

## Verified Fang Kernels (`fang_core/*.fg`)

- `blood_scheduler.fg` — virtual clock, race tie-breaking, model-check budget, MemFs quota, test skip gate
- `ir_lifter_kernel.fg` — shift masking, precedence, bitwidth masks, paren balance
- `contract_oracle.fg` — interval expansion, containment, range classification
- `patch_planner.fg` — address range overlap, coverage %, monotonic stage promotion
- `actor_router.fg` — ring-buffer mailbox enqueue/dequeue, round-robin actor turns
- `semver_graph.fg` — DAG Kahn step/cycle guards, transitive cache validity
- `bfs_parent_kernel.fg` — parent-pointer BFS trace step bounds & graph edge budget
- `cache_policy.fg` — prop-test cache-skip policy & parallel workspace worker bounds
