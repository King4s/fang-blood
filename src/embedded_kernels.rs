use fang::json::{parse_json, JsonValue};

/// All 60 formally verified Fang kernels embedded for CWD-independent certification checks.
pub const EMBEDDED_KERNELS: &[(&str, &[u8], &str)] = &[
    ("blood_scheduler", include_bytes!("../fang_core/blood_scheduler.fg"), include_str!("../fang_core/blood_scheduler.cert.json")),
    ("ir_lifter_kernel", include_bytes!("../fang_core/ir_lifter_kernel.fg"), include_str!("../fang_core/ir_lifter_kernel.cert.json")),
    ("contract_oracle", include_bytes!("../fang_core/contract_oracle.fg"), include_str!("../fang_core/contract_oracle.cert.json")),
    ("patch_planner", include_bytes!("../fang_core/patch_planner.fg"), include_str!("../fang_core/patch_planner.cert.json")),
    ("actor_router", include_bytes!("../fang_core/actor_router.fg"), include_str!("../fang_core/actor_router.cert.json")),
    ("semver_graph", include_bytes!("../fang_core/semver_graph.fg"), include_str!("../fang_core/semver_graph.cert.json")),
    ("bfs_parent_kernel", include_bytes!("../fang_core/bfs_parent_kernel.fg"), include_str!("../fang_core/bfs_parent_kernel.cert.json")),
    ("cache_policy", include_bytes!("../fang_core/cache_policy.fg"), include_str!("../fang_core/cache_policy.cert.json")),
    ("sql_kernel", include_bytes!("../fang_core/sql_kernel.fg"), include_str!("../fang_core/sql_kernel.cert.json")),
    ("cache_pruner", include_bytes!("../fang_core/cache_pruner.fg"), include_str!("../fang_core/cache_pruner.cert.json")),
    ("codec_kernel", include_bytes!("../fang_core/codec_kernel.fg"), include_str!("../fang_core/codec_kernel.cert.json")),
    ("impact_kernel", include_bytes!("../fang_core/impact_kernel.fg"), include_str!("../fang_core/impact_kernel.cert.json")),
    ("archive_kernel", include_bytes!("../fang_core/archive_kernel.fg"), include_str!("../fang_core/archive_kernel.cert.json")),
    ("resilience_kernel", include_bytes!("../fang_core/resilience_kernel.fg"), include_str!("../fang_core/resilience_kernel.cert.json")),
    ("jwt_policy_kernel", include_bytes!("../fang_core/jwt_policy_kernel.fg"), include_str!("../fang_core/jwt_policy_kernel.cert.json")),
    ("decimal_kernel", include_bytes!("../fang_core/decimal_kernel.fg"), include_str!("../fang_core/decimal_kernel.cert.json")),
    ("binfmt_kernel", include_bytes!("../fang_core/binfmt_kernel.fg"), include_str!("../fang_core/binfmt_kernel.cert.json")),
    ("datastruct_kernel", include_bytes!("../fang_core/datastruct_kernel.fg"), include_str!("../fang_core/datastruct_kernel.cert.json")),
    ("schedule_kernel", include_bytes!("../fang_core/schedule_kernel.fg"), include_str!("../fang_core/schedule_kernel.cert.json")),
    ("wire_kernel", include_bytes!("../fang_core/wire_kernel.fg"), include_str!("../fang_core/wire_kernel.cert.json")),
    ("contract_advisor_kernel", include_bytes!("../fang_core/contract_advisor_kernel.fg"), include_str!("../fang_core/contract_advisor_kernel.cert.json")),
    ("crypto_kernel", include_bytes!("../fang_core/crypto_kernel.fg"), include_str!("../fang_core/crypto_kernel.cert.json")),
    ("crdt_kernel", include_bytes!("../fang_core/crdt_kernel.fg"), include_str!("../fang_core/crdt_kernel.cert.json")),
    ("workflow_kernel", include_bytes!("../fang_core/workflow_kernel.fg"), include_str!("../fang_core/workflow_kernel.cert.json")),
    ("scanner_kernel", include_bytes!("../fang_core/scanner_kernel.fg"), include_str!("../fang_core/scanner_kernel.cert.json")),
    ("policy_kernel", include_bytes!("../fang_core/policy_kernel.fg"), include_str!("../fang_core/policy_kernel.cert.json")),
    ("search_kernel", include_bytes!("../fang_core/search_kernel.fg"), include_str!("../fang_core/search_kernel.cert.json")),
    ("solver_kernel", include_bytes!("../fang_core/solver_kernel.fg"), include_str!("../fang_core/solver_kernel.cert.json")),
    ("timeseries_kernel", include_bytes!("../fang_core/timeseries_kernel.fg"), include_str!("../fang_core/timeseries_kernel.cert.json")),
    ("accounting_kernel", include_bytes!("../fang_core/accounting_kernel.fg"), include_str!("../fang_core/accounting_kernel.cert.json")),
    ("decision_kernel", include_bytes!("../fang_core/decision_kernel.fg"), include_str!("../fang_core/decision_kernel.cert.json")),
    ("geo_kernel", include_bytes!("../fang_core/geo_kernel.fg"), include_str!("../fang_core/geo_kernel.cert.json")),
    ("graph_kernel", include_bytes!("../fang_core/graph_kernel.fg"), include_str!("../fang_core/graph_kernel.cert.json")),
    ("dsp_kernel", include_bytes!("../fang_core/dsp_kernel.fg"), include_str!("../fang_core/dsp_kernel.cert.json")),
    ("fairq_kernel", include_bytes!("../fang_core/fairq_kernel.fg"), include_str!("../fang_core/fairq_kernel.cert.json")),
    ("automata_kernel", include_bytes!("../fang_core/automata_kernel.fg"), include_str!("../fang_core/automata_kernel.cert.json")),
    ("flags_kernel", include_bytes!("../fang_core/flags_kernel.fg"), include_str!("../fang_core/flags_kernel.cert.json")),
    ("lsm_kernel", include_bytes!("../fang_core/lsm_kernel.fg"), include_str!("../fang_core/lsm_kernel.cert.json")),
    ("btree_kernel", include_bytes!("../fang_core/btree_kernel.fg"), include_str!("../fang_core/btree_kernel.cert.json")),
    ("vm_kernel", include_bytes!("../fang_core/vm_kernel.fg"), include_str!("../fang_core/vm_kernel.cert.json")),
    ("tx2pc_kernel", include_bytes!("../fang_core/tx2pc_kernel.fg"), include_str!("../fang_core/tx2pc_kernel.cert.json")),
    ("alloc_kernel", include_bytes!("../fang_core/alloc_kernel.fg"), include_str!("../fang_core/alloc_kernel.cert.json")),
    ("build_dag_kernel", include_bytes!("../fang_core/build_dag_kernel.fg"), include_str!("../fang_core/build_dag_kernel.cert.json")),
    ("merge_kernel", include_bytes!("../fang_core/merge_kernel.fg"), include_str!("../fang_core/merge_kernel.cert.json")),
    ("window_kernel", include_bytes!("../fang_core/window_kernel.fg"), include_str!("../fang_core/window_kernel.cert.json")),
    ("petri_kernel", include_bytes!("../fang_core/petri_kernel.fg"), include_str!("../fang_core/petri_kernel.cert.json")),
    ("quota_kernel", include_bytes!("../fang_core/quota_kernel.fg"), include_str!("../fang_core/quota_kernel.cert.json")),
    ("aead_kernel", include_bytes!("../fang_core/aead_kernel.fg"), include_str!("../fang_core/aead_kernel.cert.json")),
    ("asn1_kernel", include_bytes!("../fang_core/asn1_kernel.fg"), include_str!("../fang_core/asn1_kernel.cert.json")),
    ("net_kernel", include_bytes!("../fang_core/net_kernel.fg"), include_str!("../fang_core/net_kernel.cert.json")),
    ("huffman_kernel", include_bytes!("../fang_core/huffman_kernel.fg"), include_str!("../fang_core/huffman_kernel.cert.json")),
    ("isa_kernel", include_bytes!("../fang_core/isa_kernel.fg"), include_str!("../fang_core/isa_kernel.cert.json")),
    ("peg_kernel", include_bytes!("../fang_core/peg_kernel.fg"), include_str!("../fang_core/peg_kernel.cert.json")),
    ("effect_kernel", include_bytes!("../fang_core/effect_kernel.fg"), include_str!("../fang_core/effect_kernel.cert.json")),
    ("fbg_codegen_kernel", include_bytes!("../fang_core/fbg_codegen_kernel.fg"), include_str!("../fang_core/fbg_codegen_kernel.cert.json")),
    ("http_server_kernel", include_bytes!("../fang_core/http_server_kernel.fg"), include_str!("../fang_core/http_server_kernel.cert.json")),
    ("sat_kernel", include_bytes!("../fang_core/sat_kernel.fg"), include_str!("../fang_core/sat_kernel.cert.json")),
    ("ed25519_kernel", include_bytes!("../fang_core/ed25519_kernel.fg"), include_str!("../fang_core/ed25519_kernel.cert.json")),
    ("update_kernel", include_bytes!("../fang_core/update_kernel.fg"), include_str!("../fang_core/update_kernel.cert.json")),
    ("blood_v30_kernel", include_bytes!("../fang_core/blood_v30_kernel.fg"), include_str!("../fang_core/blood_v30_kernel.cert.json")),
];

/// Verifies all embedded Fang kernel certificates against embedded source bytes
/// without reading from the current working directory.
pub fn verify_embedded_kernels() -> (bool, usize, i64) {
    let mut all_valid = true;
    let mut total_vcs = 0i64;
    for (_name, fg_bytes, cert_raw) in EMBEDDED_KERNELS {
        let Ok(parsed) = parse_json(cert_raw) else {
            all_valid = false;
            continue;
        };
        let verified = parsed.get("verified").and_then(|v| v.as_bool()).unwrap_or(false);
        let failed = match parsed.get("failed_vcs") { Some(JsonValue::Int(n)) => *n, _ => -1 };
        let unknown = match parsed.get("unknown_vcs") { Some(JsonValue::Int(n)) => *n, _ => -1 };
        let proved = match parsed.get("proved_vcs") { Some(JsonValue::Int(n)) => *n, _ => 0 };
        let recorded_sha = parsed
            .get("files")
            .and_then(|v| match v {
                JsonValue::Array(arr) => arr.first(),
                _ => None,
            })
            .and_then(|f| f.get("sha256"))
            .and_then(|s| s.as_str());
        let actual_sha = fang::cert::sha256_hex(fg_bytes);
        if !verified || failed != 0 || unknown != 0 || proved <= 0 || recorded_sha != Some(actual_sha.as_str()) {
            all_valid = false;
        }
        total_vcs += proved;
    }
    (all_valid, EMBEDDED_KERNELS.len(), total_vcs)
}
