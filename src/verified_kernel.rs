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

pub use raw::{
    clock_advance, mc_can_explore, mc_next_depth, mc_record_visit, memfs_after_write,
    memfs_can_write, race_winner_index, race_with_timeout, test_can_skip, MAX_MEMFS_BYTES,
    MAX_MODEL_DEPTH, MAX_MODEL_STATES, MAX_VIRTUAL_TIME_MS,
};
