//! Every data file reads back to its exact text, every table decodes without an error, and the
//! tables keep their canonical order.

use fd_libdata::format::{AbiTypedefs, Item, Reader, Section, write_item};
use fd_libdata::{Abi, Library, Scalar, Source, TypeTable, sources};

/// open-decomp's Windows tables: not part of the library (the Windows tables are generated from
/// the mingw-w64 headers), kept as an independent extraction to compare against.
const OPEN_DECOMP_WINDOWS: [Source; 6] = [
    Source { path: "data/open-decomp/crt.txt", text: include_str!("../data/open-decomp/crt.txt") },
    Source { path: "data/open-decomp/kernel32.txt", text: include_str!("../data/open-decomp/kernel32.txt") },
    Source { path: "data/open-decomp/user32.txt", text: include_str!("../data/open-decomp/user32.txt") },
    Source { path: "data/open-decomp/advapi32.txt", text: include_str!("../data/open-decomp/advapi32.txt") },
    Source { path: "data/open-decomp/ws2_32.txt", text: include_str!("../data/open-decomp/ws2_32.txt") },
    Source { path: "data/open-decomp/shell32.txt", text: include_str!("../data/open-decomp/shell32.txt") },
];

/// The comparison tables with the ABI typedef columns their type codes use.
fn open_decomp_windows() -> Vec<Source> {
    let abi_typedefs = sources().iter().find(|source| source.path.ends_with("abi-typedefs.txt"));
    abi_typedefs.into_iter().chain(OPEN_DECOMP_WINDOWS.iter()).copied().collect()
}

fn all_sources() -> impl Iterator<Item = &'static Source> {
    sources().iter().chain(OPEN_DECOMP_WINDOWS.iter())
}

fn abi_typedefs() -> AbiTypedefs {
    let mut typedefs = AbiTypedefs::default();
    let empty = AbiTypedefs::default();
    for source in sources() {
        let mut reader = Reader::new(source.text, &empty);
        let mut types = TypeTable::new(Abi::SysV);
        let mut section = None;
        while let Ok(true) = reader.read(&mut types) {
            match reader.item() {
                Some(Item::Section(Section::AbiTypedefs(abis))) => section = Some(abis),
                Some(Item::Section(_)) => {
                    section = None;
                    reader.skip_section();
                }
                Some(Item::AbiTypedef { name, kinds }) => {
                    typedefs.insert(name, section.expect("an ABI typedef row inside its section"), kinds);
                }
                _ => {}
            }
        }
    }
    typedefs
}

#[test]
fn every_file_round_trips_on_every_abi() {
    let typedefs = abi_typedefs();
    let (mut files, mut lines) = (0, 0);
    for source in all_sources() {
        for abi in Abi::ALL {
            let mut types = TypeTable::new(abi);
            let mut reader = Reader::new(source.text, &typedefs).decode_all_typedefs();
            let mut out = String::with_capacity(source.text.len());
            loop {
                match reader.read(&mut types) {
                    Ok(false) => break,
                    Ok(true) => {}
                    Err(error) => panic!("{}:{}: {}", source.path, error.line, error.message),
                }
                let item = reader.item().expect("an item after a successful read");
                write_item(&mut out, &item, &types, &reader);
                out.push('\n');
                lines += 1;
            }
            if !out.lines().eq(source.text.lines()) {
                let line = out.lines().zip(source.text.lines()).position(|(ours, theirs)| ours != theirs);
                let line = line.unwrap_or_else(|| out.lines().count().min(source.text.lines().count()));
                panic!(
                    "{} ({}) differs at line {}:\n  read back {:?}\n  file      {:?}",
                    source.path,
                    abi.name(),
                    line + 1,
                    out.lines().nth(line),
                    source.text.lines().nth(line)
                );
            }
        }
        files += 1;
    }
    println!("{files} files, {lines} lines read back identically (3 ABIs each)");
    assert!(files >= 20 && lines > 80_000);
}

#[test]
fn every_table_decodes() {
    for abi in Abi::ALL {
        let library = Library::for_abi(abi);
        let errors = library.validate();
        for error in errors.iter().take(20) {
            println!("{}:{}: {}", error.file, error.line, error.message);
        }
        let prototypes = library.prototypes().count();
        println!(
            "{}: {} prototypes in {} families, {} data symbols, {} records, {} decode failures",
            abi.name(),
            prototypes,
            library.families().count(),
            library.variables().count(),
            library.records().len(),
            errors.len()
        );
        assert!(errors.is_empty(), "{} lines of the {} tables do not decode", errors.len(), abi.name());
        assert_eq!(prototypes, library.function_count(), "the index and the tables disagree");
        let minimum = match abi {
            Abi::Win64 => 10_000,
            Abi::SysV => 2_500,
            Abi::DarwinArm64 => 3_000,
        };
        assert!(prototypes >= minimum, "{}: only {prototypes} prototypes", abi.name());
        // Every prototype prints, and every parameter has a name.
        for prototype in library.prototypes() {
            assert!(!library.declaration(prototype).to_string().is_empty());
            assert!(
                library.params(prototype).iter().all(|param| !param.name.is_empty()),
                "{}",
                prototype.name
            );
            assert!(!library.header(prototype).is_empty() && !library.provenance(prototype).is_empty());
        }
    }
    // The comparison tables decode too.
    let library = Library::build(Abi::Win64, &open_decomp_windows());
    assert_eq!(library.validate(), []);
    assert!(library.prototypes().count() > 3_500);
}

#[test]
fn sections_are_sorted_without_duplicates() {
    for source in all_sources() {
        let mut previous: Option<(&str, bool)> = None;
        let mut in_family = false;
        for line in source.text.lines() {
            if line.starts_with('!') {
                in_family = line.starts_with("!family ") || line.starts_with("!records ");
                previous = None;
                continue;
            }
            if !in_family || line.starts_with('#') {
                continue;
            }
            // Functions (or records) first, then `=` rows, each group in byte order.
            let is_extra = line.starts_with('=');
            let name = line.trim_start_matches('=').split('|').next().unwrap_or("");
            if let Some((last, last_extra)) = previous
                && last_extra == is_extra
            {
                assert!(last < name, "{}: `{name}` after `{last}`", source.path);
            }
            previous = Some((name, is_extra));
        }
    }
}

/// The generated Windows tables against open-decomp's extraction of the same libraries (another
/// generator, another mingw-w64 release, another clang): where both declare a function, the
/// arity, the variadic flag and the machine class of every parameter and of the result agree.
#[test]
fn generated_windows_tables_agree_with_open_decomp() {
    let ours = Library::for_abi(Abi::Win64);
    let theirs = Library::build(Abi::Win64, &open_decomp_windows());
    let (mut compared, mut missing, mut different) = (0, Vec::new(), Vec::new());
    for prototype in theirs.prototypes() {
        let Some(generated) = ours.lookup_c_name(prototype.name) else {
            missing.push(prototype.name);
            continue;
        };
        compared += 1;
        let (their_types, our_types) = (theirs.types(prototype), ours.types(generated));
        let their_params = theirs.params(prototype);
        let our_params = ours.params(generated);
        // Width and register class; not signedness (open-decomp reads enums as `int`).
        let class = |types: &TypeTable, ty| match types.scalar(ty) {
            Some(Scalar::Int { bits, .. }) => (0, bits),
            Some(Scalar::Float { bits }) => (1, bits),
            Some(Scalar::Pointer) => (2, 64),
            None => (3, 0),
        };
        // The generated tables add noreturn facts (data/noreturn.txt), never remove one.
        let same = their_params.len() == our_params.len()
            && prototype.variadic == generated.variadic
            && (!prototype.noreturn || generated.noreturn)
            && class(their_types, prototype.ret) == class(our_types, generated.ret)
            && their_params
                .iter()
                .zip(our_params)
                .all(|(a, b)| class(their_types, a.ty) == class(our_types, b.ty));
        if !same {
            different.push(format!("{}  vs  {}", theirs.declaration(prototype), ours.declaration(generated)));
        }
    }
    println!(
        "{compared} functions in both extractions, {} differ, {} only in open-decomp's: {}",
        different.len(),
        missing.len(),
        missing.join(" ")
    );
    for difference in &different {
        println!("  DIFFERENT {difference}");
    }
    assert!(compared > 3_400);
    assert!(different.is_empty(), "{} differences", different.len());
}
