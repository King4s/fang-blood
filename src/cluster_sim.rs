use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::batteries::TapeRng;
use crate::test_runner_ext::encode_replay_token;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Follower,
    Leader,
}

#[derive(Debug, Clone)]
struct RaftNode {
    id: usize,
    role: Role,
    term: u64,
    log: Vec<(u64, String)>,
    partition_group: u8,
}

/// Deterministic Raft-lite consensus simulator with network partitions, heals,
/// leader election, log replication, and safety invariant verification.
pub fn run_cluster_sim(
    nodes_count: usize,
    ticks: usize,
    seed: u64,
    partition_tick: Option<usize>,
    heal_tick: Option<usize>,
) -> JsonValue {
    let n = nodes_count.clamp(3, 9);
    let total_ticks = ticks.clamp(1, 200);
    let mut rng = TapeRng::from_seed(seed);
    let mut nodes: Vec<RaftNode> = (0..n)
        .map(|id| RaftNode {
            id,
            role: Role::Follower,
            term: 0,
            log: Vec::new(),
            partition_group: 0,
        })
        .collect();

    let mut term_leaders: BTreeMap<u64, usize> = BTreeMap::new();
    let mut safety_violations: Vec<String> = Vec::new();
    let mut elections = 0i64;
    let mut replicated_entries = 0i64;
    let mut partitioned = false;

    for tick in 0..total_ticks {
        if partition_tick == Some(tick) {
            partitioned = true;
            for (i, node) in nodes.iter_mut().enumerate() {
                node.partition_group = if i == 0 { 1 } else { 0 };
            }
        }
        if heal_tick == Some(tick) {
            partitioned = false;
            for node in &mut nodes {
                node.partition_group = 0;
            }
        }

        // Check majority group(s) and elect a leader if none exists in group 0.
        let maj = (n / 2) + 1;
        let mut group_counts: BTreeMap<u8, usize> = BTreeMap::new();
        for node in &nodes {
            *group_counts.entry(node.partition_group).or_insert(0) += 1;
        }

        for (&grp, &cnt) in &group_counts {
            if cnt < maj {
                // Minority partition steps down any stale leader.
                for node in nodes.iter_mut().filter(|x| x.partition_group == grp && x.role == Role::Leader) {
                    node.role = Role::Follower;
                }
                continue;
            }
            let has_leader = nodes.iter().any(|x| x.partition_group == grp && x.role == Role::Leader);
            if !has_leader {
                let members: Vec<usize> = nodes.iter().filter(|x| x.partition_group == grp).map(|x| x.id).collect();
                let pick = members[(rng.pick(members.len() as u64 - 1)) as usize];
                let max_term = nodes.iter().map(|x| x.term).max().unwrap_or(0) + 1;
                for m in &members {
                    nodes[*m].term = max_term;
                    nodes[*m].role = if *m == pick { Role::Leader } else { Role::Follower };
                }
                elections += 1;
            }
        }

        // Replicate one entry per tick from each majority leader to its reachable group.
        let leader_opt = nodes.iter().find(|x| x.role == Role::Leader).cloned();
        if let Some(leader) = leader_opt {
            let entry = (leader.term, format!("cmd_t{}_n{}", tick, leader.id));
            let lgrp = leader.partition_group;
            let lterm = leader.term;
            let mut llog = leader.log.clone();
            llog.push(entry);
            for node in nodes.iter_mut().filter(|x| x.partition_group == lgrp) {
                node.log = llog.clone();
                node.term = lterm;
            }
            replicated_entries += 1;
        }

        // Safety invariant 1: at most 1 leader per term across the entire cluster.
        for node in nodes.iter().filter(|x| x.role == Role::Leader) {
            if let Some(&prev) = term_leaders.get(&node.term) {
                if prev != node.id {
                    safety_violations.push(format!("two leaders ({}, {}) in term {}", prev, node.id, node.term));
                }
            } else {
                term_leaders.insert(node.term, node.id);
            }
        }
    }

    // Safety invariant 2: after heal, verify common log prefix consistency across leaders.
    if !partitioned {
        let min_len = nodes.iter().map(|x| x.log.len()).min().unwrap_or(0);
        for i in 0..min_len {
            let ref_entry = &nodes[0].log[i];
            for node in &nodes[1..] {
                if &node.log[i] != ref_entry {
                    safety_violations.push(format!("log mismatch at index {} on node {}", i, node.id));
                }
            }
        }
    }

    let final_leaders: Vec<JsonValue> = nodes
        .iter()
        .filter(|x| x.role == Role::Leader)
        .map(|x| JsonValue::Int(x.id as i64))
        .collect();
    let ok = safety_violations.is_empty();

    JsonValue::obj(vec![
        ("ok", JsonValue::Bool(ok)),
        ("nodes", JsonValue::Int(n as i64)),
        ("ticks", JsonValue::Int(total_ticks as i64)),
        ("elections", JsonValue::Int(elections)),
        ("replicated_entries", JsonValue::Int(replicated_entries)),
        ("final_leaders", JsonValue::Array(final_leaders)),
        ("replay_token", JsonValue::Str(encode_replay_token(seed, total_ticks))),
        ("safety_ok", JsonValue::Bool(ok)),
        ("violations", JsonValue::Array(safety_violations.into_iter().map(JsonValue::Str).collect())),
    ])
}
