use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fang::json::JsonValue;

/// Cooperative cancellation token shared across scoped sibling tasks.
#[derive(Debug, Clone)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub enum RaceOutcome<T> {
    Won {
        winner_name: String,
        winner_index: usize,
        value: T,
        cancelled: Vec<String>,
        elapsed_ms: u64,
    },
    TimedOut {
        cancelled: Vec<String>,
        elapsed_ms: u64,
    },
    Empty,
}

/// Real structured-concurrency race: runs every task in `std::thread::scope`,
/// returns the first finished result (or `TimedOut`), signals cooperative
/// cancellation to every sibling token, and waits for all tasks to exit
/// before returning.
pub fn scoped_race<T: Send>(
    tasks: Vec<(String, Box<dyn FnOnce(CancelToken) -> T + Send>)>,
    timeout: Option<Duration>,
) -> RaceOutcome<T> {
    if tasks.is_empty() {
        return RaceOutcome::Empty;
    }
    let started = Instant::now();
    let names: Vec<String> = tasks.iter().map(|(n, _)| n.clone()).collect();
    let tokens: Vec<CancelToken> = (0..tasks.len()).map(|_| CancelToken::new()).collect();
    let (tx, rx) = mpsc::channel::<(usize, T)>();

    let outcome = thread::scope(|scope| {
        for (idx, ((_name, work), tok)) in tasks.into_iter().zip(tokens.iter().cloned()).enumerate()
        {
            let tx_i = tx.clone();
            scope.spawn(move || {
                let val = work(tok);
                let _ = tx_i.send((idx, val));
            });
        }
        drop(tx);

        let received = match timeout {
            Some(dur) => rx.recv_timeout(dur).ok(),
            None => rx.recv().ok(),
        };

        for (idx, tok) in tokens.iter().enumerate() {
            if received.as_ref().map(|(w, _)| *w) != Some(idx) {
                tok.cancel();
            }
        }
        received
    });

    let elapsed_ms = started.elapsed().as_millis() as u64;
    match outcome {
        Some((winner_idx, value)) => {
            let winner_name = names.get(winner_idx).cloned().unwrap_or_default();
            let cancelled = names
                .into_iter()
                .enumerate()
                .filter(|(i, _)| *i != winner_idx)
                .map(|(_, n)| n)
                .collect();
            RaceOutcome::Won {
                winner_name,
                winner_index: winner_idx,
                value,
                cancelled,
                elapsed_ms,
            }
        }
        None => RaceOutcome::TimedOut {
            cancelled: names,
            elapsed_ms,
        },
    }
}

/// Real structured fan-out/fan-in: executes all closures in parallel OS threads
/// within `std::thread::scope` and returns results in original input order.
pub fn scoped_join<T: Send>(tasks: Vec<Box<dyn FnOnce() -> T + Send>>) -> Vec<T> {
    if tasks.is_empty() {
        return Vec::new();
    }
    thread::scope(|scope| {
        let handles: Vec<_> = tasks.into_iter().map(|work| scope.spawn(work)).collect();
        let mut results = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok(val) = h.join() {
                results.push(val);
            }
        }
        results
    })
}

/// Demo CLI helper running a real parallel scoped race with cooperative cancellation.
pub fn run_race_exec_demo(specs: &[(String, u64)], timeout_ms: Option<u64>) -> JsonValue {
    let tasks: Vec<(String, Box<dyn FnOnce(CancelToken) -> u64 + Send>)> = specs
        .iter()
        .map(|(name, sleep_ms)| {
            let dur_ms = *sleep_ms;
            let n = name.clone();
            let f: Box<dyn FnOnce(CancelToken) -> u64 + Send> = Box::new(move |tok: CancelToken| {
                let start = Instant::now();
                let target = Duration::from_millis(dur_ms);
                while start.elapsed() < target {
                    if tok.is_cancelled() {
                        break;
                    }
                    let rem = target.saturating_sub(start.elapsed());
                    thread::sleep(rem.min(Duration::from_millis(5)));
                }
                start.elapsed().as_millis() as u64
            });
            (n, f)
        })
        .collect();

    let timeout = timeout_ms.map(Duration::from_millis);
    match scoped_race(tasks, timeout) {
        RaceOutcome::Won {
            winner_name,
            winner_index,
            value,
            cancelled,
            elapsed_ms,
        } => JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("status", JsonValue::Str("won".into())),
            ("winner", JsonValue::Str(winner_name)),
            ("winner_index", JsonValue::Int(winner_index as i64)),
            ("winner_elapsed_ms", JsonValue::Int(value as i64)),
            ("total_elapsed_ms", JsonValue::Int(elapsed_ms as i64)),
            (
                "cancelled",
                JsonValue::Array(cancelled.into_iter().map(JsonValue::Str).collect()),
            ),
        ]),
        RaceOutcome::TimedOut {
            cancelled,
            elapsed_ms,
        } => JsonValue::obj(vec![
            ("ok", JsonValue::Bool(false)),
            ("status", JsonValue::Str("timed_out".into())),
            ("total_elapsed_ms", JsonValue::Int(elapsed_ms as i64)),
            (
                "cancelled",
                JsonValue::Array(cancelled.into_iter().map(JsonValue::Str).collect()),
            ),
        ]),
        RaceOutcome::Empty => JsonValue::obj(vec![
            ("ok", JsonValue::Bool(false)),
            ("status", JsonValue::Str("empty".into())),
        ]),
    }
}
