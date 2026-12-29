use std::collections::BTreeSet;

use fang::json::JsonValue;

use crate::allocator_sim::BuddyAllocator;
use crate::btree_cache::BPlusTree;
use crate::build_dag::{plan_build_dag, BuildAction};
use crate::bytecode_vm::{exec_bytecode, Op};
use crate::lsm_store::LsmStore;
use crate::merge3::merge_three_way;
use crate::petri_net::{PetriNet, PetriTransition};
use crate::quota_meter::QuotaManager;
use crate::stream_win::aggregate_windows;
use crate::tx_2pc::run_tx_2pc;

fn tool_def(name: &str, desc: &str, props: Vec<(&str, JsonValue)>, req: &[&str]) -> JsonValue {
    JsonValue::obj(vec![
        ("name", JsonValue::Str(name.into())),
        ("description", JsonValue::Str(desc.into())),
        (
            "inputSchema",
            JsonValue::obj(vec![
                ("type", JsonValue::Str("object".into())),
                ("properties", JsonValue::obj(props)),
                ("required", JsonValue::Array(req.iter().map(|s| JsonValue::Str((*s).into())).collect())),
            ]),
        ),
    ])
}
fn str_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("string".into())), ("description", JsonValue::Str(desc.into()))])
}
fn bool_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("boolean".into())), ("description", JsonValue::Str(desc.into()))])
}
fn int_prop(desc: &str) -> JsonValue {
    JsonValue::obj(vec![("type", JsonValue::Str("integer".into())), ("description", JsonValue::Str(desc.into()))])
}

pub fn tools_list_v11() -> Vec<JsonValue> {
    vec![
        tool_def("fb_lsm", "LSM-tree + CRC32 WAL write, flush, compact & recovery demo (lsm_kernel).", vec![("key", str_prop("Key")), ("val", str_prop("Value"))], &[]),
        tool_def("fb_btree", "Order-N B+Tree range scan + LRU page cache stats (btree_kernel).", vec![("lo", int_prop("Lower key")), ("hi", int_prop("Upper key"))], &[]),
        tool_def("fb_vm", "Statically verified bytecode VM with gas budget (vm_kernel).", vec![("a", int_prop("Operand A")), ("b", int_prop("Operand B"))], &[]),
        tool_def("fb_tx_2pc", "Two-Phase Commit coordinator with crash recovery & no-split invariant (tx2pc_kernel).", vec![("tx_id", str_prop("Tx ID")), ("votes_csv", str_prop("CSV yes/no")), ("crash", bool_prop("Simulate crash"))], &[]),
        tool_def("fb_allocator", "Safe buddy allocator simulator with double-free detection (alloc_kernel).", vec![("pool_bytes", int_prop("Power-of-2 pool bytes"))], &[]),
        tool_def("fb_build_dag", "Content-addressed build-DAG planner & critical path (build_dag_kernel).", vec![], &[]),
        tool_def("fb_merge3", "Deterministic 3-way text merge (merge_kernel).", vec![("base", str_prop("Base")), ("ours", str_prop("Ours")), ("theirs", str_prop("Theirs")), ("policy", str_prop("ours|theirs|fail"))], &["base", "ours", "theirs"]),
        tool_def("fb_stream_win", "Tumbling/session streaming window aggregator with watermarks (window_kernel).", vec![("kind", str_prop("tumbling|session")), ("win_size", int_prop("Window size"))], &[]),
        tool_def("fb_petri", "Bounded Petri-net reachability, deadlock & P-invariant verifier (petri_kernel).", vec![], &[]),
        tool_def("fb_quota", "Multi-tenant soft/hard quota enforcement & metering (quota_kernel).", vec![("tenant", str_prop("Tenant ID")), ("used", int_prop("Usage delta"))], &[]),
    ]
}

pub fn try_dispatch_v11(name: &str, args: &JsonValue) -> Option<Result<JsonValue, String>> {
    match name {
        "fb_lsm" => {
            let k = args.get("key").and_then(|v| v.as_str()).unwrap_or("k1");
            let v = args.get("val").and_then(|v| v.as_str()).unwrap_or("v1");
            let mut s = LsmStore::new(4);
            Some(s.put(k, v).map(|()| s.stats_json()))
        }
        "fb_btree" => {
            let lo = match args.get("lo") { Some(JsonValue::Int(n)) => *n, _ => 2 };
            let hi = match args.get("hi") { Some(JsonValue::Int(n)) => *n, _ => 6 };
            let mut bt = BPlusTree::new(4);
            for i in 1..=10 { bt.insert(i, format!("v{}", i)); }
            let rng = bt.range_scan(lo, hi);
            Some(Ok(JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("leaves", JsonValue::Int(bt.leaf_count() as i64)),
                ("range_count", JsonValue::Int(rng.len() as i64)),
            ])))
        }
        "fb_vm" => {
            let a = match args.get("a") { Some(JsonValue::Int(n)) => *n, _ => 6 };
            let b = match args.get("b") { Some(JsonValue::Int(n)) => *n, _ => 7 };
            Some(exec_bytecode(&[Op::Push(a), Op::Push(b), Op::Mul, Op::Halt], 100))
        }
        "fb_tx_2pc" => {
            let id = args.get("tx_id").and_then(|v| v.as_str()).unwrap_or("tx-1");
            let crash = args.get("crash").and_then(|v| v.as_bool()).unwrap_or(false);
            let votes: Vec<bool> = args.get("votes_csv").and_then(|v| v.as_str())
                .map(|s| s.split(',').map(|x| x.trim() == "yes" || x.trim() == "1").collect())
                .unwrap_or_else(|| vec![true, true]);
            Some(run_tx_2pc(id, &votes, crash))
        }
        "fb_allocator" => {
            let pool = match args.get("pool_bytes") { Some(JsonValue::Int(n)) if *n > 0 => *n as usize, _ => 256 };
            Some(BuddyAllocator::new(pool, 32).map(|a| a.stats_json()))
        }
        "fb_build_dag" => {
            let acts = vec![
                BuildAction { id: "parse".into(), deps: vec![], command: "parse".into(), duration_ms: 10 },
                BuildAction { id: "verify".into(), deps: vec!["parse".into()], command: "verify".into(), duration_ms: 25 },
            ];
            Some(plan_build_dag(&acts, &BTreeSet::new()))
        }
        "fb_merge3" => Some(match (
            args.get("base").and_then(|v| v.as_str()),
            args.get("ours").and_then(|v| v.as_str()),
            args.get("theirs").and_then(|v| v.as_str()),
        ) {
            (Some(b), Some(o), Some(t)) => merge_three_way(b, o, t, args.get("policy").and_then(|v| v.as_str()).unwrap_or("fail")),
            _ => Err("missing base, ours, or theirs".into()),
        }),
        "fb_stream_win" => {
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("tumbling");
            let sz = match args.get("win_size") { Some(JsonValue::Int(n)) if *n > 0 => *n as u64, _ => 60 };
            Some(aggregate_windows(&[(10, 5), (20, 7), (70, 3)], kind, sz, 10))
        }
        "fb_petri" => {
            let net = PetriNet {
                places: 2,
                initial: vec![1, 0],
                transitions: vec![
                    PetriTransition { name: "go".into(), inputs: vec![(0, 1)], outputs: vec![(1, 1)] },
                    PetriTransition { name: "back".into(), inputs: vec![(1, 1)], outputs: vec![(0, 1)] },
                ],
            };
            Some(net.analyze(32))
        }
        "fb_quota" => {
            let tenant = args.get("tenant").and_then(|v| v.as_str()).unwrap_or("acme");
            let used = match args.get("used") { Some(JsonValue::Int(n)) if *n >= 0 => *n as u64, _ => 50 };
            let mut qm = QuotaManager::default();
            qm.set_quota(tenant, 80, 100, 2);
            Some(qm.record_usage(tenant, used))
        }
        _ => None,
    }
}
