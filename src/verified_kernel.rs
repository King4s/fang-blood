#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/blood_scheduler.rs"]
pub mod raw;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/ir_lifter_kernel.rs"]
pub mod ir_lifter;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/contract_oracle.rs"]
pub mod contract_oracle;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/patch_planner.rs"]
pub mod patch_planner;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/actor_router.rs"]
pub mod actor_router;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/semver_graph.rs"]
pub mod semver_graph;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/bfs_parent_kernel.rs"]
pub mod bfs_parent;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/cache_policy.rs"]
pub mod cache_policy;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/sql_kernel.rs"]
pub mod sql_kernel;

#[allow(
    clippy::double_parens,
    clippy::manual_range_contains,
    clippy::assign_op_pattern,
    clippy::implicit_saturating_sub
)]
#[path = "generated/cache_pruner.rs"]
pub mod cache_pruner;

#[allow(
    clippy::double_parens,
    clippy::manual_range_contains,
    clippy::assign_op_pattern,
    clippy::manual_div_ceil
)]
#[path = "generated/codec_kernel.rs"]
pub mod codec_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/impact_kernel.rs"]
pub mod impact_kernel;

#[allow(
    clippy::double_parens,
    clippy::manual_range_contains,
    clippy::assign_op_pattern,
    clippy::manual_div_ceil
)]
#[path = "generated/archive_kernel.rs"]
pub mod archive_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/resilience_kernel.rs"]
pub mod resilience_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/jwt_policy_kernel.rs"]
pub mod jwt_policy_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/decimal_kernel.rs"]
pub mod decimal_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/binfmt_kernel.rs"]
pub mod binfmt_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/datastruct_kernel.rs"]
pub mod datastruct_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/schedule_kernel.rs"]
pub mod schedule_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/wire_kernel.rs"]
pub mod wire_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/contract_advisor_kernel.rs"]
pub mod contract_advisor_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/crypto_kernel.rs"]
pub mod crypto_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/crdt_kernel.rs"]
pub mod crdt_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/workflow_kernel.rs"]
pub mod workflow_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/scanner_kernel.rs"]
pub mod scanner_kernel;

#[allow(unused_variables, clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/policy_kernel.rs"]
pub mod policy_kernel;

#[allow(
    clippy::double_parens,
    clippy::manual_range_contains,
    clippy::assign_op_pattern,
    clippy::manual_clamp
)]
#[path = "generated/search_kernel.rs"]
pub mod search_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/solver_kernel.rs"]
pub mod solver_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/timeseries_kernel.rs"]
pub mod timeseries_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/accounting_kernel.rs"]
pub mod accounting_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/decision_kernel.rs"]
pub mod decision_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/geo_kernel.rs"]
pub mod geo_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/graph_kernel.rs"]
pub mod graph_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/dsp_kernel.rs"]
pub mod dsp_kernel;

#[allow(
    clippy::double_parens,
    clippy::manual_range_contains,
    clippy::assign_op_pattern,
    clippy::implicit_saturating_sub
)]
#[path = "generated/fairq_kernel.rs"]
pub mod fairq_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/automata_kernel.rs"]
pub mod automata_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/flags_kernel.rs"]
pub mod flags_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/lsm_kernel.rs"]
pub mod lsm_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/btree_kernel.rs"]
pub mod btree_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/vm_kernel.rs"]
pub mod vm_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/tx2pc_kernel.rs"]
pub mod tx2pc_kernel;

#[allow(
    clippy::double_parens,
    clippy::manual_range_contains,
    clippy::assign_op_pattern,
    clippy::manual_is_multiple_of
)]
#[path = "generated/alloc_kernel.rs"]
pub mod alloc_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/build_dag_kernel.rs"]
pub mod build_dag_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/merge_kernel.rs"]
pub mod merge_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern, clippy::implicit_saturating_sub)]
#[path = "generated/window_kernel.rs"]
pub mod window_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/petri_kernel.rs"]
pub mod petri_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/quota_kernel.rs"]
pub mod quota_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/aead_kernel.rs"]
pub mod aead_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/asn1_kernel.rs"]
pub mod asn1_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/net_kernel.rs"]
pub mod net_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern, clippy::manual_div_ceil)]
#[path = "generated/huffman_kernel.rs"]
pub mod huffman_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/isa_kernel.rs"]
pub mod isa_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/peg_kernel.rs"]
pub mod peg_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/effect_kernel.rs"]
pub mod effect_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/fbg_codegen_kernel.rs"]
pub mod fbg_codegen_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/http_server_kernel.rs"]
pub mod http_server_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/sat_kernel.rs"]
pub mod sat_kernel;

#[allow(
    clippy::double_parens,
    clippy::manual_range_contains,
    clippy::assign_op_pattern,
    clippy::manual_is_multiple_of
)]
#[path = "generated/ed25519_kernel.rs"]
pub mod ed25519_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/update_kernel.rs"]
pub mod update_kernel;

#[allow(clippy::double_parens, clippy::manual_range_contains, clippy::assign_op_pattern)]
#[path = "generated/blood_v30_kernel.rs"]
pub mod blood_v30_kernel;

pub use raw::{
    clock_advance, mc_can_explore, mc_next_depth, mc_record_visit, memfs_after_write,
    memfs_can_write, race_winner_index, race_with_timeout, test_can_skip, MAX_MEMFS_BYTES,
    MAX_MODEL_DEPTH, MAX_MODEL_STATES, MAX_VIRTUAL_TIME_MS,
};
