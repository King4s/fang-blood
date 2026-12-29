use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};

use fang::json::JsonValue;

use crate::verified_kernel::graph_kernel;

/// Weighted directed/undirected graph engine guarded by `graph_kernel`.
#[derive(Debug, Clone)]
pub struct WeightedGraph {
    pub n: usize,
    pub adj: Vec<Vec<(usize, u64)>>,
}

impl WeightedGraph {
    pub fn new(n: usize) -> Result<Self, String> {
        if n > graph_kernel::MAX_NODES as usize {
            return Err("graph exceeds MAX_NODES (1024)".into());
        }
        Ok(Self { n, adj: vec![Vec::new(); n] })
    }

    pub fn add_edge(&mut self, u: usize, v: usize, w: u64) -> Result<(), String> {
        if !graph_kernel::node_id_ok(u as u64, self.n as u64)
            || !graph_kernel::node_id_ok(v as u64, self.n as u64)
            || !graph_kernel::edge_weight_ok(w)
        {
            return Err("edge out of graph_kernel bounds".into());
        }
        self.adj[u].push((v, w));
        Ok(())
    }

    /// Shortest path via Dijkstra using verified `graph_kernel::relax_dist`.
    pub fn dijkstra(&self, src: usize, dst: usize) -> Option<(u64, Vec<usize>)> {
        if src >= self.n || dst >= self.n {
            return None;
        }
        let inf = 2_000_000_000u64;
        let mut dist = vec![inf; self.n];
        let mut prev: Vec<Option<usize>> = vec![None; self.n];
        let mut heap = BinaryHeap::new();
        dist[src] = 0;
        heap.push(Reverse((0u64, src)));

        while let Some(Reverse((d, u))) = heap.pop() {
            if d > dist[u] {
                continue;
            }
            if u == dst {
                break;
            }
            for &(v, w) in &self.adj[u] {
                if d <= graph_kernel::MAX_WEIGHT && w <= graph_kernel::MAX_WEIGHT && dist[v] <= inf {
                    let nd = graph_kernel::relax_dist(d, w, dist[v]);
                    if nd < dist[v] {
                        dist[v] = nd;
                        prev[v] = Some(u);
                        heap.push(Reverse((nd, v)));
                    }
                }
            }
        }
        if dist[dst] >= inf {
            return None;
        }
        let mut path = Vec::new();
        let mut cur = Some(dst);
        while let Some(c) = cur {
            path.push(c);
            cur = prev[c];
        }
        path.reverse();
        Some((dist[dst], path))
    }

    /// Kruskal Minimum Spanning Tree (treating edges as undirected).
    pub fn kruskal_mst(&self) -> (u64, Vec<(usize, usize, u64)>) {
        let mut edges = Vec::new();
        for (u, nbrs) in self.adj.iter().enumerate() {
            for &(v, w) in nbrs {
                edges.push((w, u, v));
            }
        }
        edges.sort_unstable();
        let mut parent: Vec<usize> = (0..self.n).collect();
        fn find(p: &mut [usize], x: usize) -> usize {
            if p[x] != x { p[x] = find(p, p[x]); }
            p[x]
        }
        let mut total = 0u64;
        let mut picked = Vec::new();
        for (w, u, v) in edges {
            let ru = find(&mut parent, u);
            let rv = find(&mut parent, v);
            if ru != rv {
                parent[ru] = rv;
                total += w;
                picked.push((u, v, w));
            }
        }
        (total, picked)
    }

    /// Strongly connected components (Kosaraju iterative-clean variant).
    pub fn scc_count(&self) -> usize {
        fn dfs1(u: usize, adj: &[Vec<(usize, u64)>], vis: &mut [bool], order: &mut Vec<usize>) {
            vis[u] = true;
            for &(v, _) in &adj[u] {
                if !vis[v] { dfs1(v, adj, vis, order); }
            }
            order.push(u);
        }
        fn dfs2(u: usize, radj: &[Vec<usize>], vis: &mut [bool]) {
            vis[u] = true;
            for &v in &radj[u] {
                if !vis[v] { dfs2(v, radj, vis); }
            }
        }
        let mut vis = vec![false; self.n];
        let mut order = Vec::with_capacity(self.n);
        for i in 0..self.n {
            if !vis[i] { dfs1(i, &self.adj, &mut vis, &mut order); }
        }
        let mut radj = vec![Vec::new(); self.n];
        for (u, nbrs) in self.adj.iter().enumerate() {
            for &(v, _) in nbrs {
                radj[v].push(u);
            }
        }
        vis.fill(false);
        let mut count = 0usize;
        for u in order.into_iter().rev() {
            if !vis[u] {
                dfs2(u, &radj, &mut vis);
                count += 1;
            }
        }
        count
    }

    /// Edmonds-Karp max-flow from `src` to `sink`.
    pub fn max_flow(&self, src: usize, sink: usize) -> u64 {
        let mut cap = vec![vec![0i64; self.n]; self.n];
        for u in 0..self.n {
            for &(v, w) in &self.adj[u] {
                cap[u][v] += w as i64;
            }
        }
        let mut flow = 0i64;
        loop {
            let mut parent = vec![None; self.n];
            let mut q = VecDeque::new();
            q.push_back(src);
            parent[src] = Some(src);
            while let Some(u) = q.pop_front() {
                if u == sink { break; }
                for v in 0..self.n {
                    if parent[v].is_none() && cap[u][v] > 0 {
                        parent[v] = Some(u);
                        q.push_back(v);
                    }
                }
            }
            if parent[sink].is_none() {
                break;
            }
            let mut aug = i64::MAX;
            let mut v = sink;
            while v != src {
                let u = parent[v].unwrap();
                aug = aug.min(cap[u][v]);
                v = u;
            }
            v = sink;
            while v != src {
                let u = parent[v].unwrap();
                cap[u][v] -= aug;
                cap[v][u] += aug;
                v = u;
            }
            flow += aug;
        }
        flow as u64
    }

    pub fn to_mermaid_path(&self, path: &[usize]) -> String {
        let mut out = String::from("flowchart LR\n");
        for w in path.windows(2) {
            out.push_str(&format!("  N{} --> N{}\n", w[0], w[1]));
        }
        out
    }

    pub fn shortest_path_json(&self, src: usize, dst: usize) -> JsonValue {
        match self.dijkstra(src, dst) {
            Some((dist, path)) => JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("reachable", JsonValue::Bool(true)),
                ("distance", JsonValue::Int(dist as i64)),
                ("path", JsonValue::Array(path.iter().map(|&n| JsonValue::Int(n as i64)).collect())),
                ("mermaid", JsonValue::Str(self.to_mermaid_path(&path))),
            ]),
            None => JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("reachable", JsonValue::Bool(false))]),
        }
    }
}
