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

/// Dispatches v0.11.0 CLI subcommands (#1–#10).
pub fn try_run_v11(cmd: &str, rest: &[String]) -> Option<Result<bool, String>> {
    match cmd {
        "lsm" => {
            let mut store = LsmStore::new(4);
            let res = store.put("k1", "v1").and_then(|()| store.put("k2", "v2")).map(|()| {
                println!("{}", store.stats_json().to_json());
                true
            });
            Some(res)
        }
        "btree" => {
            let mut bt = BPlusTree::new(4);
            for i in 1..=10 { bt.insert(i, format!("v{}", i)); }
            let rng = bt.range_scan(3, 6);
            println!("{}", JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("leaves", JsonValue::Int(bt.leaf_count() as i64)),
                ("range_count", JsonValue::Int(rng.len() as i64)),
            ]).to_json());
            Some(Ok(true))
        }
        "vm" => {
            let code = [Op::Push(6), Op::Push(7), Op::Mul, Op::Halt];
            Some(exec_bytecode(&code, 100).map(|j| { println!("{}", j.to_json()); true }))
        }
        "tx-2pc" => {
            let crash = rest.iter().any(|a| a == "--crash");
            let votes: Vec<bool> = rest.first()
                .filter(|s| !s.starts_with('-'))
                .map(|s| s.split(',').map(|v| v.trim() == "yes" || v.trim() == "1" || v.trim() == "true").collect())
                .unwrap_or_else(|| vec![true, true, true]);
            Some(run_tx_2pc("tx-demo", &votes, crash).map(|j| { println!("{}", j.to_json()); true }))
        }
        "allocator" => Some(BuddyAllocator::new(256, 32).and_then(|mut a| {
            let s = a.alloc_slot().unwrap_or(0);
            let _ = a.free_slot(s)?;
            println!("{}", a.stats_json().to_json());
            Ok(true)
        })),
        "build-dag" => {
            let acts = vec![
                BuildAction { id: "parse".into(), deps: vec![], command: "parse".into(), duration_ms: 10 },
                BuildAction { id: "verify".into(), deps: vec!["parse".into()], command: "verify".into(), duration_ms: 25 },
                BuildAction { id: "emit".into(), deps: vec!["verify".into()], command: "emit".into(), duration_ms: 15 },
            ];
            Some(plan_build_dag(&acts, &BTreeSet::new()).map(|j| { println!("{}", j.to_json()); true }))
        }
        "merge3" => {
            let base = rest.first().map(|s| s.as_str()).unwrap_or("a\nb\nc");
            let ours = rest.get(1).map(|s| s.as_str()).unwrap_or("a\nb1\nc");
            let theirs = rest.get(2).map(|s| s.as_str()).unwrap_or("a\nb\nc2");
            let policy = rest.get(3).map(|s| s.as_str()).unwrap_or("fail");
            Some(merge_three_way(base, ours, theirs, policy).map(|j| {
                let ok = j.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                println!("{}", j.to_json());
                ok
            }))
        }
        "stream-win" => {
            let events = [(10, 5), (20, 7), (70, 3), (80, 9)];
            Some(aggregate_windows(&events, "tumbling", 60, 10).map(|j| { println!("{}", j.to_json()); true }))
        }
        "petri" => {
            let net = PetriNet {
                places: 2,
                initial: vec![1, 0],
                transitions: vec![
                    PetriTransition { name: "go".into(), inputs: vec![(0, 1)], outputs: vec![(1, 1)] },
                    PetriTransition { name: "back".into(), inputs: vec![(1, 1)], outputs: vec![(0, 1)] },
                ],
            };
            Some(net.analyze(32).map(|j| { println!("{}", j.to_json()); true }))
        }
        "quota" => {
            let used: u64 = rest.first().and_then(|s| s.parse().ok()).unwrap_or(50);
            let mut qm = QuotaManager::default();
            qm.set_quota("acme", 80, 100, 2);
            Some(qm.record_usage("acme", used).map(|j| { println!("{}", j.to_json()); true }))
        }
        _ => None,
    }
}
