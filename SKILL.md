---
name: fang-blood
description: Unified Fang-First verified systems builder combining Blood-style effects, model checking, actor simulation, incremental workspace caching, native execution, and Zword+REA binary reconstruction.
---

# fang-blood (`v0.8.0`)

Zero-dependency Rust + Fang AI toolchain (65 MCP tools, `#![forbid(unsafe_code)]`, 26 formally verified Fang kernels, 305/305 VCs).

## End-to-End AI Workflow

1. **Discover, Impact & Guide:** `fb_guide`, `fb_pkg`, `fb_map`, `fb_show` (full body + `--docs`/`--callers`/`--expanded`), `fb_impact` (transitive reverse call-graph), `fb_grep_jq`.
2. **Atomic Pipeline:** `fb_pipeline` chains `check`, `repair`, `mutate`, `sql`, `eval`, `ratchet`, `cert_bundle`, `extract`, `parity` in a single MCP call.
3. **Verify, SQL & Guard:** `fb_check`, `fb_eval`, `fb_test_changed`, `fb_lint`, `fb_rewrite`, `fb_ratchet`, `fb_sarif` (SARIF v2.1.0), `fb_sql` (`INNER JOIN`, `GROUP BY`/`HAVING`, `DISTINCT`, `BEGIN`/`COMMIT`/`ROLLBACK`), `fb_model_check` (`P ~> Q` `leads_to`, multi-invariants, Mermaid + interactive HTML/SVG graph), `fb_actor_sim`, `fb_provide_sim`, `fb_fbg_run`.
4. **Batteries & Ship:** `fb_archive`, `fb_resilience`, `fb_doc_auth`, `fb_decimal_time`, `fb_binfmt`, `fb_datastruct`, `fb_schedule`, `fb_wire`, `fb_contract_advisor`, `fb_re_diff`, `fb_cluster_sim`, `fb_xml_svg`, `fb_crypto` (HMAC/HKDF/PBKDF2), `fb_merkle_proof`, `fb_crdt`, `fb_workflow` (sagas + Mermaid), `fb_yara` (strings/imports/YARA-lite), `fb_policy` (RBAC/ABAC), `fb_sql_migrate` (MemSql v3), `fb_fuzz_corpus` (auto-shrink), `fb_arch_map`, `fb_lifter_v4`, `fb_release_check`, `fb_bench_diff`, `fb_cache`, `fb_profile`, `fb_std`, `fb_build` / `fb_run` / `fb_re_crate`.

## Verified Fang Kernels (`fang_core/*.fg`)

26 kernels (`305/305` VCs): `blood_scheduler`, `ir_lifter_kernel`, `contract_oracle`, `patch_planner`, `actor_router`, `semver_graph`, `bfs_parent_kernel`, `cache_policy`, `sql_kernel`, `cache_pruner`, `codec_kernel`, `impact_kernel`, `archive_kernel`, `resilience_kernel`, `jwt_policy_kernel`, `decimal_kernel`, `binfmt_kernel`, `datastruct_kernel`, `schedule_kernel`, `wire_kernel`, `contract_advisor_kernel`, `crypto_kernel`, `crdt_kernel`, `workflow_kernel`, `scanner_kernel`, `policy_kernel`.
