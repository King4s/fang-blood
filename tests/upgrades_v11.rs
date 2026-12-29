use std::collections::BTreeSet;

use fang::json::JsonValue;
use fang_blood::allocator_sim::BuddyAllocator;
use fang_blood::btree_cache::{BPlusTree, LruPageCache};
use fang_blood::build_dag::{plan_build_dag, BuildAction};
use fang_blood::bytecode_vm::{exec_bytecode, verify_bytecode, Op};
use fang_blood::lsm_store::LsmStore;
use fang_blood::merge3::merge_three_way;
use fang_blood::petri_net::{PetriNet, PetriTransition};
use fang_blood::quota_meter::QuotaManager;
use fang_blood::stream_win::aggregate_windows;
use fang_blood::tx_2pc::run_tx_2pc;

#[test]
fn v11_lsm_wal_tombstones_compaction_and_recovery() {
    let mut s = LsmStore::new(2);
    s.put("a", "1").unwrap();
    s.put("b", "2").unwrap(); // triggers flush
    s.put("a", "9").unwrap();
    s.delete("b").unwrap();
    assert_eq!(s.get("a"), Some("9"));
    assert_eq!(s.get("b"), None);
    let wal_copy = s.wal.clone();
    s.flush();
    assert_eq!(s.compact().unwrap(), 1);

    let (rec, n) = LsmStore::recover_from_wal(&wal_copy).unwrap();
    assert_eq!(n, 4);
    assert_eq!(rec.get("a"), Some("9"));
    assert_eq!(rec.get("b"), None);
}

#[test]
fn v11_btree_split_range_and_lru_cache() {
    let mut bt = BPlusTree::new(4);
    for i in 1..=15 { bt.insert(i, format!("v{}", i)); }
    assert!(bt.leaf_count() >= 3);
    assert_eq!(bt.get(7), Some("v7"));
    assert_eq!(bt.range_scan(5, 8).len(), 4);

    let mut lru = LruPageCache::new(2);
    lru.put(1, "p1");
    lru.put(2, "p2");
    assert_eq!(lru.get(1), Some("p1"));
    lru.put(3, "p3"); // evicts 2
    assert_eq!(lru.get(2), None);
    assert_eq!(lru.get(1), Some("p1"));
}

#[test]
fn v11_bytecode_vm_verify_and_exec() {
    let prog = [Op::Push(6), Op::Push(7), Op::Mul, Op::Halt];
    let res = exec_bytecode(&prog, 100).unwrap();
    assert_eq!(res.get("result"), Some(&JsonValue::Int(42)));
    assert!(verify_bytecode(&[Op::Jmp(99)]).is_err());
    assert!(verify_bytecode(&[Op::Add]).is_err());
}

#[test]
fn v11_tx_2pc_and_buddy_allocator() {
    let c = run_tx_2pc("t1", &[true, true, true], true).unwrap();
    assert_eq!(c.get("decision").and_then(|v| v.as_str()), Some("COMMIT"));
    assert_eq!(c.get("no_split_decision").and_then(|v| v.as_bool()), Some(true));
    let a = run_tx_2pc("t2", &[true, false, true], false).unwrap();
    assert_eq!(a.get("decision").and_then(|v| v.as_str()), Some("ABORT"));

    let mut alloc = BuddyAllocator::new(256, 32).unwrap();
    let s0 = alloc.alloc_slot().unwrap();
    assert_eq!(alloc.free_slot(s0).unwrap(), 1);
    assert!(alloc.free_slot(s0).is_err()); // double-free caught
    assert_eq!(alloc.double_frees, 1);
}

#[test]
fn v11_build_dag_merge3_stream_win_petri_quota() {
    let acts = vec![
        BuildAction { id: "a".into(), deps: vec![], command: "a".into(), duration_ms: 10 },
        BuildAction { id: "b".into(), deps: vec!["a".into()], command: "b".into(), duration_ms: 20 },
        BuildAction { id: "c".into(), deps: vec!["b".into()], command: "c".into(), duration_ms: 15 },
    ];
    let plan = plan_build_dag(&acts, &BTreeSet::new()).unwrap();
    assert_eq!(plan.get("critical_path_ms"), Some(&JsonValue::Int(45)));

    let clean = merge_three_way("a\nb\nc", "a\nb1\nc", "a\nb\nc2", "fail").unwrap();
    assert_eq!(clean.get("ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(clean.get("merged").and_then(|v| v.as_str()), Some("a\nb1\nc2"));
    let conflict = merge_three_way("a", "b", "c", "fail").unwrap();
    assert_eq!(conflict.get("conflict_count"), Some(&JsonValue::Int(1)));

    let win = aggregate_windows(&[(10, 5), (20, 7), (70, 3)], "tumbling", 60, 0).unwrap();
    assert_eq!(win.get("window_count"), Some(&JsonValue::Int(2)));

    let net = PetriNet {
        places: 2,
        initial: vec![1, 0],
        transitions: vec![
            PetriTransition { name: "go".into(), inputs: vec![(0, 1)], outputs: vec![(1, 1)] },
            PetriTransition { name: "back".into(), inputs: vec![(1, 1)], outputs: vec![(0, 1)] },
        ],
    };
    let pa = net.analyze(16).unwrap();
    assert_eq!(pa.get("deadlocks_found"), Some(&JsonValue::Int(0)));
    assert_eq!(pa.get("token_sum_invariant_ok").and_then(|v| v.as_bool()), Some(true));

    let mut qm = QuotaManager::default();
    qm.set_quota("acme", 80, 100, 2);
    assert_eq!(qm.record_usage("acme", 90).unwrap().get("status").and_then(|v| v.as_str()), Some("soft_limit"));
    assert_eq!(qm.record_usage("acme", 20).unwrap().get("ok").and_then(|v| v.as_bool()), Some(false));
}
