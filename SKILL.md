---
name: fang-blood
description: Unified Fang-First verified systems builder combining Blood-style effects, model checking, actor simulation, incremental workspace caching, native execution, and Zword+REA binary reconstruction.
---

# fang-blood (`v1.0.0`)

Zero-dependency Rust + Fang AI toolchain (112 MCP tools, `#![forbid(unsafe_code)]`, 60 formally verified Fang kernels, 536/536 VCs).

## End-to-End AI Workflow

1. **Discover, Impact & Guide:** `fb_guide`, `fb_pkg`, `fb_map`, `fb_show` (full body + `--docs`/`--callers`/`--expanded`), `fb_impact` (transitive reverse call-graph), `fb_grep_jq`.
2. **Atomic Pipeline:** `fb_pipeline` chains `check`, `repair`, `mutate`, `sql`, `eval`, `ratchet`, `cert_bundle`, `extract`, `parity` in a single MCP call.
3. **Verify, SQL & Guard:** `fb_check`, `fb_eval`, `fb_test_changed`, `fb_lint`, `fb_rewrite`, `fb_ratchet`, `fb_sarif` (SARIF v2.1.0), `fb_sql` (`INNER JOIN`, `GROUP BY`/`HAVING`, `DISTINCT`, `BEGIN`/`COMMIT`/`ROLLBACK`), `fb_model_check` (`P ~> Q` `leads_to`, multi-invariants, Mermaid + interactive HTML/SVG graph), `fb_actor_sim`, `fb_provide_sim`, `fb_fbg_run`.
4. **v0.9 & v0.10 Batteries:** `fb_search` (BM25), `fb_expr_solve` (DAG + solver), `fb_timeseries` (SMA/EMA/P99/SVG), `fb_accounting` (double-entry), `fb_decision_table` (Fang codegen), `fb_bin_cfg` (prologs + patch sim), `fb_chaos_net`, `fb_context_pack`, `fb_sbom` (CycloneDX 1.5), `fb_fbg_v4`, `fb_geo`, `fb_graph` (Dijkstra/MST/SCC/MaxFlow), `fb_dsp` (FFT/FIR/Gaussian), `fb_fairq` (DRR/leaky bucket), `fb_dfa_lex` (ReDoS-free DFA), `fb_schema_evo`, `fb_flags`, `fb_template`, `fb_redact` (PII/keys/Luhn), `fb_harness_gen`.

5. **v0.11 & v0.12 Systems/Crypto/ISA:** `fb_lsm`, `fb_btree`, `fb_vm`, `fb_tx_2pc`, `fb_allocator`, `fb_build_dag`, `fb_merge3`, `fb_stream_win`, `fb_petri`, `fb_quota`, `fb_aead` (RFC 8439 ChaCha20-Poly1305), `fb_asn1`, `fb_net_pkt` (DNS/CIDR/LPM), `fb_huffman`, `fb_isa_emu` (RV32I), `fb_bin_harden`, `fb_peg`, `fb_dedup`, `fb_openapi`, `fb_scoreboard`.
6. **v1.0.0 Blood Parity on Windows (`v0.0.30` synced):** `fb_discover` (BM25 router over all 112 tools), `fb_batch` (multi-call round-trip), `fb_fbg_build` (effect-check + SMT + native `.exe`), `fb_sat_solve` (pure-Rust DPLL SAT), `fb_x25519_sign` (RFC 7748 X25519 + attestation), `fb_update` (dual-sided Fang + Blood updater), `fb_blood_v30` (`@sealed`/impl visibility, `LogSim`, AWS4-HMAC-SHA256 `s3.sigv4`, bounded `bibtex`, `pkg/grammar` `ERR_LIMIT`). CLI adds `fbg check-effects`, `fbg build --emit rust|exe`, `serve --port P --db WAL`, `sat`, `x25519`, `discover`, `update [check|apply] --side both|fang|blood`, `blood-v30`.

## Verified Fang Kernels (`fang_core/*.fg`)

60 kernels (`536/536` VCs), embedded via `src/embedded_kernels.rs` and SHA-256 certified.
