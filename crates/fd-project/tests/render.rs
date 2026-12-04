//! The rendered declarations of user records against a C compiler: every member at the offset
//! the compiler gives the original declaration, the sizes equal, `-Wall` clean.

use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

use fd_project::ctype::{Abi, TypeStore, layout, parse, render};

#[test]
fn rendered_layouts_match_the_compiler() {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || Command::new("cc").arg("--version").output().is_err()
    {
        eprintln!("skipped: requires x86-64 Linux host C compiler");
        return;
    }
    let original = "\
struct V { float x, y, z; };
union U { int32_t i; double d; char c[3]; };
struct In { int16_t a; struct V v; };
struct A {
    char c;
    int32_t i;
    struct V v[2];
    union U u;
    long double ld;
    void (*cb)(int);
    struct { int8_t p; int64_t q; } anon_named;
    union { uint32_t w; float f; };
    struct In in[3];
    bool flag;
    double m[2][3];
    char tail[];
};";
    let mut s = TypeStore::new(Abi::SysV);
    assert!(parse::parse_header(original, &mut s).is_empty());
    assert!(layout::finish(&mut s).is_empty());
    let a = s.record_by_name("A").unwrap();
    let mut rendered = String::new();
    render::render(&s, a, &[], &mut rendered, &mut HashSet::new());
    let mut text = String::from(
        "#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\ntypedef unsigned __int128 uint128_t;\n",
    );
    text.push_str(&rendered);
    // The original, under other tags.
    let renamed = original
        .replace("struct V", "struct OV")
        .replace("union U", "union OU")
        .replace("struct In", "struct OIn")
        .replace("struct A", "struct OA");
    text.push_str(&renamed);
    text.push('\n');
    let size = s.record(a).size.unwrap();
    text.push_str(&format!("_Static_assert(sizeof(struct OA) == {size}, \"size\");\n"));
    for m in &s.record(a).members {
        if let Some(n) = &m.name {
            text.push_str(&format!(
                "_Static_assert(offsetof(struct OA, {n}) == {}, \"{n}\");\n_Static_assert(offsetof(struct A, {n}) == {}, \"{n}\");\n",
                m.offset, m.offset
            ));
        }
    }
    // The leaves: each one's offset in the rendered declaration (the float lanes by their names).
    for leaf in layout::leaves(&s, a) {
        let member = leaf.path.clone();
        text.push_str(&format!(
            "_Static_assert(offsetof(struct OA, {member}) == {}, \"{member}\");\n",
            leaf.offset
        ));
    }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let file = dir.join("render_layouts.c");
    std::fs::write(&file, &text).unwrap();
    let out = Command::new("cc")
        .args(["-std=gnu17", "-fsyntax-only", "-Wall", "-Werror"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}\n{text}", String::from_utf8_lossy(&out.stderr));
}
