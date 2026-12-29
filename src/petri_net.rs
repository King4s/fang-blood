use std::collections::{BTreeSet, VecDeque};

use fang::json::JsonValue;

use crate::verified_kernel::petri_kernel;

#[derive(Debug, Clone)]
pub struct PetriTransition {
    pub name: String,
    pub inputs: Vec<(usize, u64)>,
    pub outputs: Vec<(usize, u64)>,
}

/// Bounded Petri-net reachability, deadlock detection & P-invariant verifier (`petri_kernel`).
#[derive(Debug, Clone)]
pub struct PetriNet {
    pub places: usize,
    pub initial: Vec<u64>,
    pub transitions: Vec<PetriTransition>,
}

impl PetriNet {
    pub fn analyze(&self, max_states: usize) -> Result<JsonValue, String> {
        if self.places == 0 || self.places > petri_kernel::MAX_PLACES as usize || self.initial.len() != self.places {
            return Err("invalid Petri-net place count".into());
        }
        let budget = max_states.clamp(1, 2048);
        let init_sum: u64 = self.initial.iter().sum();
        let mut visited: BTreeSet<Vec<u64>> = BTreeSet::new();
        let mut queue: VecDeque<Vec<u64>> = VecDeque::new();
        visited.insert(self.initial.clone());
        queue.push_back(self.initial.clone());
        let mut deadlocks = 0usize;
        let mut invariant_ok = true;
        let mut mermaid = String::from("stateDiagram-v2\n");

        while let Some(marking) = queue.pop_front() {
            if marking.iter().sum::<u64>() != init_sum {
                invariant_ok = false;
            }
            let mut enabled_any = false;
            for tr in &self.transitions {
                let can_fire = tr.inputs.iter().all(|&(p, w)| p < self.places && petri_kernel::petri_enabled(marking[p], w));
                if !can_fire {
                    continue;
                }
                enabled_any = true;
                let mut next = marking.clone();
                for &(p, w) in &tr.inputs {
                    next[p] = petri_kernel::petri_consume(next[p].min(petri_kernel::MAX_TOKENS), w);
                }
                for &(p, w) in &tr.outputs {
                    if p < self.places && next[p] <= petri_kernel::MAX_TOKENS && w <= 10_000 {
                        next[p] = petri_kernel::petri_produce(next[p], w);
                    }
                }
                if visited.len() < budget && visited.insert(next.clone()) {
                    mermaid.push_str(&format!("  M{:?} --> M{:?} : {}\n", marking, next, tr.name));
                    queue.push_back(next);
                }
            }
            if !enabled_any {
                deadlocks += 1;
            }
        }

        Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("states_explored", JsonValue::Int(visited.len() as i64)),
            ("deadlocks_found", JsonValue::Int(deadlocks as i64)),
            ("token_sum_invariant_ok", JsonValue::Bool(invariant_ok)),
            ("mermaid", JsonValue::Str(mermaid)),
        ]))
    }
}
