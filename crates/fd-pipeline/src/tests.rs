//! Tests that need the crate's internals: panic isolation (a panic injected after lifting) and
//! the allocation count of a worker in steady state.

// The only unsafe code: a global allocator that counts the calls of the current thread and
// forwards everything to the system allocator.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use fd_core::Va;

use crate::worker::Work;
use crate::{MemorySink, Options, RunOptions, Session, State};

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

fn count() {
    // `try_with`: the thread-local may be gone while a thread shuts down.
    let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
}

// SAFETY: every method forwards its arguments unchanged to the system allocator, which upholds
// the `GlobalAlloc` contract; the counter is a const-initialised thread-local `Cell`, which
// does not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller's obligations are passed on as they are.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: the caller's obligations are passed on as they are.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The function entry at which the pipeline panics (0: none).
static PANIC_AT: AtomicU64 = AtomicU64::new(0);
/// Held by the tests that run functions on the calling thread, so that none sees another's
/// `PANIC_AT`.
static PANIC_LOCK: Mutex<()> = Mutex::new(());

/// Makes the simplifier's constant memory answer wrong bytes (a deliberate mutation).
static LIE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn maybe_lie(out: &mut [u8]) {
    if LIE.load(Ordering::Relaxed)
        && let Some(byte) = out.first_mut()
    {
        *byte ^= 1;
    }
}

pub(crate) fn maybe_panic(entry: Va) {
    if PANIC_AT.load(Ordering::Relaxed) == entry.0 {
        panic!("injected failure at {entry}");
    }
}

/// The function entry whose region tree is replaced by an empty one before its check (0: none,
/// `u64::MAX`: every function), and whether only a tree that un-threading changed is.
static DAMAGE_AT: AtomicU64 = AtomicU64::new(0);
static DAMAGE_UNTHREADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn maybe_damage(entry: Va, regions: &mut fd_structure::Regions, unthreaded: bool) {
    let at = DAMAGE_AT.load(Ordering::Relaxed);
    if (at == entry.0 || at == u64::MAX) && (unthreaded || !DAMAGE_UNTHREADED.load(Ordering::Relaxed)) {
        regions.clear();
    }
}

/// Whether every function is to report that un-threading lost its entry block (a stand-in for
/// a lost block, which the pass no longer produces).
static LOSE_ALL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn maybe_lose(
    _entry: Va,
    func: &fd_ir::Function,
    lost: Option<fd_ir::Block>,
) -> Option<fd_ir::Block> {
    if LOSE_ALL.load(Ordering::Relaxed) { Some(func.entry()) } else { lost }
}

/// What a test forces on the runs of one session (`Session::test`).
#[derive(Default)]
pub(crate) struct Hooks {
    /// The first pass presents no call inside a component (`Callees::presented`): the schedule
    /// in which every callee inside one is done only after its callers' first texts.
    pub late_callees: bool,
    /// The function whose text takes its likely facts back while one of its calls of a function
    /// with an unknown summary is not presented: as a guessed list that hides a computation the
    /// presented one shows would.
    pub hide_unpresented: Option<Va>,
}

pub(crate) fn hides_unpresented(session: &Session, entry: Va, guesses: &[crate::worker::Guess]) -> bool {
    session.test.hide_unpresented == Some(entry)
        && guesses.iter().any(|g| !g.5 && session.program().function_at(g.0).is_some())
}

fn fixture_session(jobs: usize) -> Option<Session> {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return None;
    }
    let path =
        fd_testkit::cc::compile_c(include_str!("../tests/fixture.c"), &["-O2"]).expect("compile the fixture");
    Some(crate::open(path, &Options { jobs, ..Options::default() }).expect("open the fixture"))
}

#[cfg(panic = "unwind")]
#[test]
fn a_panic_is_isolated_and_reported() {
    let Some(session) = fixture_session(2) else { return };
    let victim = session.select(crate::Selector::Name("classify")).expect("classify");
    let entry = session.program().function(victim).entry();
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            PANIC_AT.store(0, Ordering::Relaxed);
        }
    }
    let _reset = Reset;
    PANIC_AT.store(entry.0, Ordering::Relaxed);
    let mut sink = MemorySink::default();
    let stats = session.run(&RunOptions::default(), &mut sink).expect("run");
    assert_eq!(stats.internal_errors(), 1);
    assert_eq!(stats.states[State::Ok as usize], stats.functions - 1);
    let text = sink.texts().find(|&(id, _)| id == victim).map(|(_, t)| t).expect("classify's text");
    assert!(text.contains("state internal-error"), "{text}");
    assert!(text.contains("panic: injected failure at"), "{text}");
    // The others were not affected.
    let main = session.select(crate::Selector::Name("main")).expect("main");
    let main_text = sink.texts().find(|&(id, _)| id == main).map(|(_, t)| t).expect("main's text");
    assert!(main_text.contains("state ok"));
}

#[test]
fn a_worker_allocates_nothing_in_steady_state() {
    let Some(session) = fixture_session(1) else { return };
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut worker = session.new_worker();
    let view = session.view();
    let data = crate::data::DataCtx::new(&session, &view);
    let work =
        Work::Full { verify: None, text: Default::default(), demand: Default::default(), declarations: true };
    let pass = |worker: &mut crate::Worker| {
        for f in session.program().functions() {
            let output = worker.run(&session, f.id(), work, None, data, &mut |_| {});
            assert_eq!(output.state, State::Ok);
        }
    };
    pass(&mut worker);
    pass(&mut worker);
    let before = ALLOCATIONS.with(Cell::get);
    pass(&mut worker);
    let allocations = ALLOCATIONS.with(Cell::get) - before;
    // Every stage, the emitter included, reuses its buffers: a pass over functions the worker
    // has seen allocates nothing.
    let functions = session.program().num_functions();
    assert_eq!(allocations, 0, "{allocations} allocations in a steady-state pass over {functions} functions");
}

/// With `FD_CORPUS`: the steady-state allocations of a worker on real binaries (printed; the
/// bound is the one of the old IR printer, one per function).
#[test]
fn a_worker_allocates_little_on_the_corpus() {
    let dir = fd_testkit::skip_without_corpus!();
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for name in ["bin/sqlite-gcc-O2", "bin/sqlite-pe-O2.exe", "small/m-pe-O2.exe"] {
        let session = crate::open(dir.join(name), &Options { jobs: 1, ..Options::default() }).expect("open");
        let mut worker = session.new_worker();
        let view = session.view();
        let data = crate::data::DataCtx::new(&session, &view);
        let work = Work::Full {
            verify: None,
            text: Default::default(),
            demand: Default::default(),
            declarations: true,
        };
        let pass = |worker: &mut crate::Worker| {
            for f in session.program().functions() {
                worker.run(&session, f.id(), work, None, data, &mut |_| {});
            }
        };
        pass(&mut worker);
        let before = ALLOCATIONS.with(Cell::get);
        pass(&mut worker);
        let allocations = ALLOCATIONS.with(Cell::get) - before;
        let functions = session.program().num_functions() as u64;
        eprintln!("{name}: {allocations} allocations in a steady-state pass over {functions} functions");
        assert!(allocations <= functions, "{name}: {allocations} allocations for {functions} functions");
    }
}

/// Deliberate mutation of the constant memory (the first byte of every answer flipped): the
/// equivalence check of `--verify`, which reads the image's bytes again, catches every function
/// whose fold the mutation changed.
#[test]
fn a_wrong_fold_fails_verification() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let source = "__attribute__((weak)) const double scale = 0.5;\n\
                  __attribute__((weak)) const int table[4] = {10, 20, 30, 40};\n\
                  __attribute__((noinline)) double half(double x) { return x * scale; }\n\
                  __attribute__((noinline)) int third(void) { return table[2]; }\n\
                  int main(int argc, char **argv) { (void)argv; return (int)half(argc) + third(); }\n";
    let path = fd_testkit::cc::compile_c(source, &["-O2"]).expect("compile");
    let session = crate::open(path, &Options { jobs: 1, ..Options::default() }).expect("open");
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            LIE.store(false, Ordering::Relaxed);
        }
    }
    let _reset = Reset;
    let options = RunOptions {
        func: crate::FuncOptions { verify: Some(crate::VerifyOptions::default()), ..Default::default() },
        ..RunOptions::default()
    };
    let honest = session.run(&options, &mut MemorySink::default()).expect("run");
    assert_eq!(honest.verify_failures(), 0);
    assert!(honest.loads_folded >= 2);
    LIE.store(true, Ordering::Relaxed);
    let mut sink = MemorySink::default();
    let lying = session.run(&options, &mut sink).expect("run");
    for name in ["half", "third"] {
        let id = session.select(crate::Selector::Name(name)).expect(name);
        let text = sink.text(id).expect("text");
        assert!(text.contains("state verify-failed") && text.contains("verify(equiv)"), "{name}:\n{text}");
    }
    assert!(lying.verify_failures() >= 2);
}

/// A tree that fails its check is never printed. Every function's tree is damaged: each prints
/// flat, with an internal error and the header line saying so, and the flat text is what the
/// function does (the AST check of `--verify` passes on it).
#[test]
fn a_tree_that_fails_its_check_prints_flat() {
    let Some(session) = fixture_session(2) else { return };
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            DAMAGE_AT.store(0, Ordering::Relaxed);
        }
    }
    let _reset = Reset;
    DAMAGE_UNTHREADED.store(false, Ordering::Relaxed);
    DAMAGE_AT.store(u64::MAX, Ordering::Relaxed);
    let options = RunOptions {
        func: crate::FuncOptions { verify: Some(crate::VerifyOptions::default()), ..Default::default() },
        ..RunOptions::default()
    };
    let mut sink = MemorySink::default();
    let stats = session.run(&options, &mut sink).expect("run");
    let decompiled = session.program().functions().filter(|f| f.thunk_import().is_none()).count();
    assert_eq!(stats.internal_errors(), decompiled as u64);
    assert_eq!(stats.verify_failures(), 0);
    let id = session.select(crate::Selector::Name("classify")).expect("classify");
    let text = sink.text(id).expect("text");
    assert!(text.contains("state internal-error"), "{text}");
    assert!(text.contains("structure: the region tree failed its check: MissingBlock"), "{text}");
    assert!(text.contains("printed flat instead: the blocks in order, every jump a goto"), "{text}");
    assert!(!text.contains("verify("), "{text}");
    assert!(text.contains("goto L_"), "{text}");
}

/// When the tree un-threading produced fails its check, the function is structured again
/// without un-threading and prints that tree: the text of a `--no-unthread` run, under a header
/// that says what happened.
#[test]
fn a_failed_unthreaded_tree_is_structured_again_without_unthreading() {
    let dir = fd_testkit::skip_without_corpus!();
    let path = dir.join("bin/sqlite-gcc-O2");
    let session = crate::open(&path, &Options { jobs: 2, ..Options::default() }).expect("open");
    let plain =
        crate::open(&path, &Options { jobs: 2, no_unthread: true, ..Options::default() }).expect("open");
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            DAMAGE_AT.store(0, Ordering::Relaxed);
            DAMAGE_UNTHREADED.store(false, Ordering::Relaxed);
        }
    }
    let _reset = Reset;
    let mut expected = MemorySink::default();
    plain.run(&RunOptions::default(), &mut expected).expect("run");
    DAMAGE_UNTHREADED.store(true, Ordering::Relaxed);
    DAMAGE_AT.store(u64::MAX, Ordering::Relaxed);
    let mut sink = MemorySink::default();
    let stats = session.run(&RunOptions::default(), &mut sink).expect("run");
    assert!(stats.internal_errors() > 100, "{} internal errors", stats.internal_errors());
    let body = |text: &str| text.split_once("\n */\n").map(|(_, body)| body.to_owned()).unwrap_or_default();
    let mut retried = 0;
    for f in session.program().functions() {
        let (Some(text), Some(plain_text)) = (sink.text(f.id()), expected.text(f.id())) else { continue };
        if text.contains("structured again without un-threading") {
            retried += 1;
            assert!(text.contains("state internal-error"), "{text}");
            assert!(!text.contains("printed flat"), "{text}");
            assert_eq!(body(text), body(plain_text), "{text}");
        } else {
            assert_eq!(text, plain_text, "only the functions un-threading changed differ");
        }
    }
    assert_eq!(retried, stats.internal_errors());
}

/// When un-threading leaves a block the entry reached unreachable, the function is processed
/// again without un-threading: the text of a `--no-unthread` run, under a header that says
/// what happened (never the block under `// not reached from the entry:`).
#[test]
fn a_lost_block_is_structured_again_without_unthreading() {
    let dir = fd_testkit::skip_without_corpus!();
    let path = dir.join("bin/sqlite-gcc-O2");
    let session = crate::open(&path, &Options { jobs: 2, ..Options::default() }).expect("open");
    let plain =
        crate::open(&path, &Options { jobs: 2, no_unthread: true, ..Options::default() }).expect("open");
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            LOSE_ALL.store(false, Ordering::Relaxed);
        }
    }
    let _reset = Reset;
    let mut expected = MemorySink::default();
    plain.run(&RunOptions::default(), &mut expected).expect("run");
    LOSE_ALL.store(true, Ordering::Relaxed);
    let mut sink = MemorySink::default();
    let stats = session.run(&RunOptions::default(), &mut sink).expect("run");
    assert!(stats.internal_errors() > 100, "{} internal errors", stats.internal_errors());
    let body = |text: &str| text.split_once("\n */\n").map(|(_, body)| body.to_owned()).unwrap_or_default();
    let mut retried = 0;
    for f in session.program().functions() {
        let (Some(text), Some(plain_text)) = (sink.text(f.id()), expected.text(f.id())) else { continue };
        if text.contains("unthread: the entry no longer reaches block") {
            retried += 1;
            assert!(text.contains("structured again without un-threading"), "{text}");
            assert!(text.contains("state internal-error"), "{text}");
            assert_eq!(body(text), body(plain_text), "{text}");
        } else {
            assert_eq!(text, plain_text, "only the functions un-threading changed differ");
        }
    }
    assert_eq!(retried, stats.internal_errors());
}

/// Every file of a directory export, by path.
fn export_files(session: &Session, name: &str) -> std::collections::BTreeMap<String, Vec<u8>> {
    let dir = fd_testkit::cc::scratch_dir().join("fd-pipeline").join(name);
    let _ = std::fs::remove_dir_all(&dir);
    session.run(&RunOptions::default(), &mut crate::DirSink::new(&dir)).expect("export");
    let mut files = std::collections::BTreeMap::new();
    let mut todo = vec![dir.clone()];
    while let Some(at) = todo.pop() {
        for entry in std::fs::read_dir(&at).expect("read the export") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                todo.push(path);
            } else {
                let key = path.strip_prefix(&dir).expect("inside").to_string_lossy().into_owned();
                files.insert(key, std::fs::read(&path).expect("read a file"));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    files
}

/// The export is the same whatever the schedule (PIPELINE.md, "Determinism"), forced here: the
/// first pass printing `g` before or after `f` was done. A first text of `g` printed before
/// takes its likely facts back (forced too: a guessed list hiding a computation); the second
/// pass prints `g` again with `f` presented, and nothing of that first text stays: not its
/// state, not its warning in `diagnostics.tsv`.
#[test]
fn the_export_does_not_depend_on_which_callees_are_done() {
    if !fd_testkit::cc::cc_available() {
        eprintln!("skipped: no host cc");
        return;
    }
    let path = fd_testkit::cc::compile_c(include_str!("../tests/fixtures/late_callee.c"), &["-O2"])
        .expect("compile the fixture");
    // (The other tests' injected failures are global: none runs beside this one.)
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let session = |late_callees: bool| {
        let mut session = crate::open(&path, &Options { jobs: 1, ..Options::default() }).expect("open");
        let g = session.select(crate::Selector::Name("g")).expect("g");
        let entry = session.program().function(g).entry();
        session.test = Hooks { late_callees, hide_unpresented: Some(entry) };
        session
    };
    // One thread: the usual schedule is the same every time (`f` is processed first and is
    // not done when `g` is: compared with the forced one, where neither is).
    let usual = export_files(&session(false), "late-callees-usual");
    let late = export_files(&session(true), "late-callees-forced");
    let text = |files: &std::collections::BTreeMap<String, Vec<u8>>, name: &str| {
        let key = files.keys().find(|k| k.ends_with(&format!("_{name}.c"))).expect("a function file");
        String::from_utf8_lossy(&files[key]).into_owned()
    };
    // The forced withdrawal happened, and was printed over.
    assert!(text(&late, "g").contains("state ok"), "{}", text(&late, "g"));
    assert!(!text(&late, "g").contains("likely-withdrawn"), "{}", text(&late, "g"));
    let diagnostics = String::from_utf8_lossy(&late["diagnostics.tsv"]).into_owned();
    assert!(!diagnostics.contains("likely-withdrawn"), "{diagnostics}");
    assert_withdrawals_agree("late_callee", &late);
    assert_eq!(usual.keys().collect::<Vec<_>>(), late.keys().collect::<Vec<_>>());
    for (name, bytes) in &usual {
        assert!(
            late[name] == *bytes,
            "{name} differs:\n{}\n---\n{}",
            String::from_utf8_lossy(bytes),
            String::from_utf8_lossy(&late[name])
        );
    }
}

/// With `FD_CORPUS`: the export of a real program is the same in the forced schedule in which no
/// callee inside a component is done when the first pass prints its callers as in the usual
/// one: every file, the texts included (a first text the second pass does not print again
/// must be the presented one: `demand::presented_differs` decides it from the guess).
#[test]
fn the_corpus_export_does_not_depend_on_which_callees_are_done() {
    let dir = fd_testkit::skip_without_corpus!();
    let _guard = PANIC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for name in ["bin/sqlite-gcc-O2", "bin/sqlite-pe-O2.exe", "bin/lua-gcc-O2", "small/m-pe-O2.exe"] {
        let session = |late_callees: bool| {
            let mut session =
                crate::open(dir.join(name), &Options { jobs: 6, ..Options::default() }).expect("open");
            session.test.late_callees = late_callees;
            session
        };
        let tag = name.replace('/', "-");
        let usual = export_files(&session(false), &format!("{tag}-usual"));
        let late = export_files(&session(true), &format!("{tag}-late"));
        assert_eq!(usual.keys().collect::<Vec<_>>(), late.keys().collect::<Vec<_>>(), "{name}");
        let differing: Vec<&String> = usual.iter().filter(|(k, v)| late[*k] != **v).map(|(k, _)| k).collect();
        assert!(differing.is_empty(), "{name}: {} files differ: {differing:?}", differing.len());
        assert_withdrawals_agree(name, &usual);
    }
}

/// `diagnostics.tsv` has one `likely-withdrawn` warning for each function `index.tsv` lists in
/// the state `likely-withdrawn`, and none for a function in the state `ok`: a function's
/// diagnostics are those of the run that printed its text.
fn assert_withdrawals_agree(name: &str, files: &std::collections::BTreeMap<String, Vec<u8>>) {
    let index = String::from_utf8_lossy(&files["index.tsv"]).into_owned();
    let diagnostics = String::from_utf8_lossy(&files["diagnostics.tsv"]).into_owned();
    let mut warnings: std::collections::BTreeMap<&str, usize> = Default::default();
    for line in diagnostics.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.get(3) == Some(&"likely-withdrawn") {
            *warnings.entry(fields[0]).or_default() += 1;
        }
    }
    let mut withdrawn = 0;
    for line in index.lines().skip(1) {
        let fields: Vec<&str> = line.split('\t').collect();
        let (Some(&address), Some(&state)) = (fields.first(), fields.get(3)) else { continue };
        let count = warnings.get(address).copied().unwrap_or(0);
        match state {
            "likely-withdrawn" => {
                withdrawn += 1;
                assert_eq!(count, 1, "{name}: {address} is likely-withdrawn with {count} warnings");
            }
            "ok" => assert_eq!(count, 0, "{name}: {address} is ok with {count} likely-withdrawn warnings"),
            _ => {}
        }
    }
    eprintln!("{name}: {withdrawn} functions with likely facts withdrawn");
}
