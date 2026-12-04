//! The second pass (PIPELINE.md, "Return demand"): the functions whose text the callers' demand,
//! the arguments of their virtual calls or the class flow change, processed again, while the
//! class flow is solved beside them.
//!
//! The demands and the virtual calls' arguments are known before the solve; the class flow's
//! values only after it. The functions with a demand are processed at once, on the other
//! threads, as if the flow gave them nothing (no class): that is their final text unless the
//! solve gives one of their values a class, and then they are processed once more with it.
//! Every text is a function of (function, demand, flow values) only, so the result is the same
//! as processing each function once after the solve, in any order and for any thread count.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};

use fd_discover::FuncId;

use crate::classflow::FlowSolution;
use crate::worker::Demand;

/// The work of the second pass and its state, behind one lock.
struct Queue {
    /// What is left to process: (function, demand), longest first.
    items: VecDeque<(FuncId, Demand)>,
    /// The flow is solved (its solution is in `Pass::solution`) and the items it adds are
    /// queued: once `items` is empty, nothing more comes.
    solved: bool,
    /// Functions processed without the flow before it was solved: checked once it is.
    speculative: Vec<(FuncId, Demand)>,
}

/// The second pass over the functions processed again.
pub(crate) struct Pass<'a> {
    queue: Mutex<Queue>,
    ready: Condvar,
    solution: std::sync::OnceLock<FlowSolution>,
    /// The first pass's thread time per function: the longest go first.
    durations: &'a [AtomicU64],
}

impl<'a> Pass<'a> {
    /// `known`: the functions with a demand or virtual calls' arguments (by id).
    pub(crate) fn new(mut known: Vec<(FuncId, Demand)>, durations: &'a [AtomicU64]) -> Pass<'a> {
        longest_first(&mut known, durations);
        Pass {
            queue: Mutex::new(Queue { items: known.into(), solved: false, speculative: Vec::new() }),
            ready: Condvar::new(),
            solution: std::sync::OnceLock::new(),
            durations,
        }
    }

    /// Runs the pass on `threads` threads of `pool`: `solve` on one of them, which returns the
    /// solution and the functions it alone sends to the second pass (with their demand), and
    /// `process(f, demand, flow)` for every function (`flow`: `None` before the solve, which
    /// stands for a solution without classes for `f`). A function `process` ran on before the
    /// solve whose flow values turn out not to be empty is processed again, after its first
    /// run. Returns the solution.
    pub(crate) fn run(
        self,
        pool: &rayon::ThreadPool,
        threads: usize,
        solve: impl FnOnce() -> (FlowSolution, Vec<(FuncId, Demand)>) + Send,
        process: &(dyn Fn(FuncId, Demand, Option<&FlowSolution>) + Sync),
    ) -> FlowSolution {
        let this = &self;
        pool.install(|| {
            rayon::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|_| this.work(process));
                }
                // On this thread: the solve (the spawned workers take the others; this one joins
                // them when it is done). The drop guard releases the waiting workers even if
                // `solve` unwinds, so they never deadlock waiting for the solution.
                struct SolvedGuard<'a> {
                    pass: &'a Pass<'a>,
                    done: bool,
                }
                impl Drop for SolvedGuard<'_> {
                    fn drop(&mut self) {
                        if !self.done {
                            self.pass.solved(FlowSolution::default(), Vec::new());
                        }
                    }
                }
                let mut guard = SolvedGuard { pass: this, done: false };
                let (solution, more) = solve();
                guard.done = true;
                this.solved(solution, more);
            })
        });
        let Pass { solution, .. } = self;
        solution.into_inner().unwrap_or_default()
    }

    /// Stores the solution and queues what it adds: the functions it alone sends, and those
    /// processed before it whose values it gives a class.
    fn solved(&self, solution: FlowSolution, more: Vec<(FuncId, Demand)>) {
        let solution = self.solution.get_or_init(|| solution);
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let speculative = std::mem::take(&mut queue.speculative);
        let mut added: Vec<(FuncId, Demand)> = more;
        added.extend(speculative.into_iter().filter(|&(f, _)| solution.of(f).next().is_some()));
        longest_first(&mut added, self.durations);
        queue.items.extend(added);
        queue.solved = true;
        drop(queue);
        self.ready.notify_all();
    }

    /// One thread's loop: the next function, until none is left.
    fn work(&self, process: &(dyn Fn(FuncId, Demand, Option<&FlowSolution>) + Sync)) {
        loop {
            let (f, demand, solved) = {
                let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if let Some((f, demand)) = queue.items.pop_front() {
                        break (f, demand, queue.solved);
                    }
                    if queue.solved {
                        return;
                    }
                    queue = self.ready.wait(queue).unwrap_or_else(|e| e.into_inner());
                }
            };
            if solved {
                process(f, demand, self.solution.get());
                continue;
            }
            process(f, demand, None);
            let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            if !queue.solved {
                queue.speculative.push((f, demand));
                continue;
            }
            drop(queue);
            // Solved while it ran: processed again here if the flow gives it a class.
            if let Some(solution) = self.solution.get().filter(|s| s.of(f).next().is_some()) {
                process(f, demand, Some(solution));
            }
        }
    }
}

/// Longest first by the first pass's time (ties by function), so that the slowest functions do
/// not end up together at the end.
fn longest_first(items: &mut [(FuncId, Demand)], durations: &[AtomicU64]) {
    items.sort_by_key(|&(f, _)| {
        let d = durations.get(f.index()).map_or(0, |d| d.load(Ordering::Relaxed));
        (std::cmp::Reverse(d), f)
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;

    use fd_discover::FuncId;

    use super::Pass;
    use crate::classflow::FlowSolution;
    use crate::worker::Demand;

    /// Every function ends with one run whose flow is the solution's for it, whatever the
    /// threads do: a run before the solve (`None`) is final only when the solution gives the
    /// function nothing; the functions the solve alone sends are run after it.
    #[test]
    fn last_run_of_every_function_sees_its_flow() {
        let n = 64u32;
        let durations: Vec<AtomicU64> = (0..n).map(|f| AtomicU64::new(u64::from(f % 7))).collect();
        // Functions 0..40 have a demand; the flow gives a class to every third function.
        let known: Vec<(FuncId, Demand)> =
            (0..40).map(|f| (FuncId::from_u32(f), Demand::default())).collect();
        let flowing: Vec<u32> = (0..n).filter(|f| f % 3 == 0).collect();
        for threads in [1, 2, 4] {
            for delay in [0u64, 2] {
                let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().expect("pool");
                let runs: Mutex<Vec<(u32, Option<bool>)>> = Mutex::new(Vec::new());
                let solve = || {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                    let solution = FlowSolution {
                        assignments: flowing.iter().map(|&f| (f, 1, 2)).collect(),
                        ..FlowSolution::default()
                    };
                    let more = flowing
                        .iter()
                        .filter(|&&f| f >= 40)
                        .map(|&f| (FuncId::from_u32(f), Demand::default()))
                        .collect();
                    (solution, more)
                };
                let process = |f: FuncId, _: Demand, flow: Option<&FlowSolution>| {
                    let has = flow.map(|s| s.of(f).next().is_some());
                    std::thread::sleep(std::time::Duration::from_micros(200));
                    runs.lock().unwrap().push((f.as_u32(), has));
                };
                let solution = Pass::new(known.clone(), &durations).run(&pool, threads, solve, &process);
                assert_eq!(solution.assignments.len(), flowing.len());
                let runs = runs.into_inner().unwrap();
                for f in 0..n {
                    let last = runs.iter().rev().find(|r| r.0 == f).map(|r| r.1);
                    let ok = if flowing.contains(&f) {
                        last == Some(Some(true))
                    } else if f < 40 {
                        // Before the solve (None) or after it without a class.
                        matches!(last, Some(None | Some(false)))
                    } else {
                        last.is_none()
                    };
                    assert!(ok, "function {f}: last run {last:?}, {threads} threads, delay {delay}");
                    // A function runs at most twice: once before the solve, once with its flow.
                    assert!(runs.iter().filter(|r| r.0 == f).count() <= 2);
                }
            }
        }
    }

    /// A panic in the solve reaches the caller (the threads waiting for the solution are
    /// released, nothing hangs).
    #[cfg(panic = "unwind")]
    #[test]
    fn a_panicking_solve_does_not_hang() {
        let durations: Vec<AtomicU64> = (0..8).map(|_| AtomicU64::new(0)).collect();
        let known: Vec<(FuncId, Demand)> = (0..8).map(|f| (FuncId::from_u32(f), Demand::default())).collect();
        let pool = rayon::ThreadPoolBuilder::new().num_threads(3).build().expect("pool");
        let solve = || -> (FlowSolution, Vec<(FuncId, Demand)>) { panic!("solve") };
        let process = |_: FuncId, _: Demand, _: Option<&FlowSolution>| {};
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Pass::new(known.clone(), &durations).run(&pool, 3, solve, &process)
        }));
        assert!(outcome.is_err());
    }
}
