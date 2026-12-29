---
name: fang-blood
description: Unified Fang-First verified systems builder combining Blood-style effects, model checking, actor simulation, incremental workspace caching, native execution, and Zword+REA binary reconstruction.
---

# fang-blood (`v0.6.0`)

Zero-dependency Rust + Fang AI toolchain (45 MCP tools, `#![forbid(unsafe_code)]`, 16 formally verified Fang kernels, 231/231 VCs).

## End-to-End AI Workflow

1. **Discover, Impact & Guide:** `fb_guide`, `fb_pkg`, `fb_map`, `fb_show` (full body + `--docs`/`--callers`/`--expanded`), `fb_impact` (transitive reverse call-graph), `fb_grep_jq`.
2. **Atomic Pipeline:** `fb_pipeline` chains `check`, `repair`, `mutate`, `sql`, `eval`, `ratchet`, `cert_bundle`, `extract`, `parity` in a single MCP call.
3. **Verify, SQL & Guard:** `fb_check`, `fb_eval`, `fb_test_changed`, `fb_lint`, `fb_rewrite`, `fb_ratchet`, `fb_sarif` (SARIF v2.1.0), `fb_sql` (`INNER JOIN`, `GROUP BY`/`HAVING`, `DISTINCT`, `BEGIN`/`COMMIT`/`ROLLBACK`), `fb_model_check` (`P ~> Q` `leads_to`, multi-invariants, Mermaid + interactive HTML/SVG graph), `fb_actor_sim`, `fb_provide_sim`, `fb_fbg_run`.
4. **Batteries & Ship:** `fb_archive` (LZ77/TAR/ZIP), `fb_resilience` (TokenBucket/Backoff/CircuitBreaker), `fb_doc_auth` (YAML/JSON-Schema/MD/dev HS256 JWT), `fb_decimal_time` (fixed-point Decimal/RFC-3339/UTF-8), `fb_cache`, `fb_profile`, `fb_std`, `fb_build` / `fb_run` / `fb_re_crate`.

## Verified Fang Kernels (`fang_core/*.fg`)

16 kernels (`231/231` VCs): `blood_scheduler`, `ir_lifter_kernel`, `contract_oracle`, `patch_planner`, `actor_router`, `semver_graph`, `bfs_parent_kernel`, `cache_policy`, `sql_kernel`, `cache_pruner`, `codec_kernel`, `impact_kernel`, `archive_kernel`, `resilience_kernel`, `jwt_policy_kernel`, `decimal_kernel`.
