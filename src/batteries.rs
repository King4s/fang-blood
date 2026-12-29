use std::collections::BTreeMap;

/// Blood-style in-memory key-value & relational table store (zero external DB).
#[derive(Debug, Clone, Default)]
pub struct MemKv {
    kv: BTreeMap<String, String>,
    tables: BTreeMap<String, Vec<BTreeMap<String, String>>>,
    pub log: Vec<String>,
}

impl MemKv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&mut self, key: &str, value: &str) {
        self.kv.insert(key.to_string(), value.to_string());
        self.log.push(format!("kv.put {}", key));
    }

    pub fn get(&mut self, key: &str) -> Option<String> {
        self.log.push(format!("kv.get {}", key));
        self.kv.get(key).cloned()
    }

    pub fn delete(&mut self, key: &str) -> bool {
        let removed = self.kv.remove(key).is_some();
        self.log.push(format!("kv.delete {}", key));
        removed
    }

    pub fn insert_row(&mut self, table: &str, row: BTreeMap<String, String>) {
        self.tables.entry(table.to_string()).or_default().push(row);
        self.log.push(format!("table.insert {}", table));
    }

    pub fn query_eq(&mut self, table: &str, col: &str, value: &str) -> Vec<BTreeMap<String, String>> {
        self.log.push(format!("table.query_eq {}.{}={}", table, col, value));
        self.tables
            .get(table)
            .map(|rows| {
                rows.iter()
                    .filter(|r| r.get(col).map(|v| v == value).unwrap_or(false))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn query_gt_i64(&mut self, table: &str, col: &str, min_exclusive: i64) -> Vec<BTreeMap<String, String>> {
        self.log.push(format!("table.query_gt {}.{}", table, col));
        self.tables
            .get(table)
            .map(|rows| {
                rows.iter()
                    .filter(|r| {
                        r.get(col)
                            .and_then(|v| v.parse::<i64>().ok())
                            .map(|n| n > min_exclusive)
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct HttpRoute {
    method: String,
    pattern: String,
    status: u16,
    body_template: String,
}

/// Blood `http.Call.Loopback`-style in-process HTTP router/client (zero sockets).
#[derive(Debug, Clone, Default)]
pub struct LoopbackHttp {
    routes: Vec<HttpRoute>,
    pub log: Vec<String>,
}

impl LoopbackHttp {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn route(&mut self, method: &str, pattern: &str, status: u16, body_template: &str) {
        self.routes.push(HttpRoute {
            method: method.to_ascii_uppercase(),
            pattern: pattern.to_string(),
            status,
            body_template: body_template.to_string(),
        });
    }

    pub fn request(&mut self, method: &str, path: &str, body: &str) -> HttpResponse {
        let m = method.to_ascii_uppercase();
        self.log.push(format!("{} {}", m, path));
        for r in &self.routes {
            if r.method != m {
                continue;
            }
            if let Some(params) = match_route(&r.pattern, path) {
                let mut rendered = r.body_template.clone();
                for (k, v) in params {
                    rendered = rendered.replace(&format!("{{{}}}", k), &v);
                }
                rendered = rendered.replace("{body}", body);
                let mut headers = BTreeMap::new();
                headers.insert("x-fang-blood-loopback".into(), "true".into());
                return HttpResponse {
                    status: r.status,
                    body: rendered,
                    headers,
                };
            }
        }
        HttpResponse {
            status: 404,
            body: format!("no loopback route for {} {}", m, path),
            headers: BTreeMap::new(),
        }
    }
}

fn match_route(pattern: &str, path: &str) -> Option<BTreeMap<String, String>> {
    let p_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let a_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if p_segs.len() != a_segs.len() {
        return None;
    }
    let mut params = BTreeMap::new();
    for (p, a) in p_segs.iter().zip(a_segs.iter()) {
        if let Some(name) = p.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            params.insert(name.to_string(), (*a).to_string());
        } else if p != a {
            return None;
        }
    }
    Some(params)
}

/// Blood `std.Tape`-style deterministic PRNG with exact replay token.
#[derive(Debug, Clone)]
pub struct TapeRng {
    seed: u64,
    state: u64,
    draws: u64,
}

impl TapeRng {
    pub fn from_seed(seed: u64) -> Self {
        Self {
            seed,
            state: seed,
            draws: 0,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.draws = self.draws.wrapping_add(1);
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn pick(&mut self, max_inclusive: u64) -> u64 {
        if max_inclusive == 0 {
            self.draws = self.draws.wrapping_add(1);
            0
        } else {
            self.next_u64() % (max_inclusive + 1)
        }
    }

    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    pub fn replay_token(&self) -> String {
        format!("tape:{:016x}:{}", self.seed, self.draws)
    }
}
