//! How values MSVC passes and indexes print (`fixtures/expr_idioms.s`, a committed DLL built with
//! zig): a byte argument without the register's unknown upper bits where the callee reads the
//! byte only, floating-point constants as floating-point literals, a table whose first bytes
//! happen to be text as a global. EMIT.md sections 2 and 6, DATA.md section 2.

use fd_pipeline::{MemorySink, Options, RunOptions, Selector, Session};

fn run() -> (Session, MemorySink) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/expr_idioms.dll");
    let session = fd_pipeline::open(path, &Options { jobs: 2, ..Options::default() }).expect("open");
    let mut sink = MemorySink::default();
    session.run(&RunOptions::default(), &mut sink).expect("run");
    (session, sink)
}

fn text(session: &Session, sink: &MemorySink, name: &str) -> String {
    let id = session.select(Selector::Name(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    sink.text(id).expect("a text").to_string()
}

/// The body of a text: its lines after the signature.
fn body(text: &str) -> &str {
    text.find("\n{").map_or(text, |i| &text[i..])
}

#[test]
fn a_byte_argument_prints_as_the_byte_where_the_callee_reads_no_more() {
    let (session, sink) = run();
    // The callee's list is "at least these" (an unknown callee may read r9): its body reads the
    // byte only, which is what the text passes.
    let calls = text(&session, &sink, "calls_flag");
    assert!(body(&calls).contains("takes_flag(a1, 0, 0, 1)"), "{calls}");
    // A guessed list of an unknown callee: the call site wrote the low byte only.
    let calls = text(&session, &sink, "calls_virtual_flag");
    assert!(body(&calls).contains("(a1, 1) /* likely */"), "{calls}");
    // A callee that reads the whole register gets the upper bits too.
    let calls = text(&session, &sink, "calls_word");
    assert!(body(&calls).contains("0xffffffffffffff00) | 1"), "{calls}");
}

#[test]
fn floating_point_arguments_print_as_floating_point_literals() {
    let (session, sink) = run();
    let calls = text(&session, &sink, "calls_scale");
    // `movss xmm1, [1.0f]`, `movsd xmm1, [64.0]`: the callees read a float and a double.
    assert!(body(&calls).contains("scale_f(__noarg, 1.0f)"), "{calls}");
    assert!(body(&calls).contains("scale_d(__noarg, 64.0)"), "{calls}");
    // A NaN with a payload has no literal: the bits, reinterpreted.
    assert!(body(&calls).contains("as_f64(0x7ff8000000000123)"), "{calls}");
}

#[test]
fn a_table_whose_first_bytes_are_text_is_a_global() {
    let (session, sink) = run();
    // Read 4 bytes at a time: a table, not the string "rB".
    let table = text(&session, &sink, "table_entry");
    assert!(!body(&table).contains("\"rB\""), "{table}");
    assert!(body(&table).contains("((uint32_u *)g_"), "{table}");
    // A string returned is no table: its bytes are text and nothing reads them otherwise.
    let greeting = text(&session, &sink, "greeting");
    assert!(body(&greeting).contains("\"hello, world\""), "{greeting}");
}
