//! End-to-end AArch64 (ARM64) Mach-O decompilation tests on the checked-in `macho-arm64` fixture.

use std::path::PathBuf;

use fd_pipeline::{
    FuncOptions, MemorySink, Options, RunOptions, Selector, Session, State, VerifyOptions, Worker,
};

fn macho_arm64_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fd-image/tests/fixtures/macho-arm64")
}

fn open_arm64() -> Session {
    fd_pipeline::open(macho_arm64_path(), &Options { jobs: 2, ..Options::default() })
        .expect("open macho-arm64")
}

#[test]
fn macho_arm64_discovers_functions_and_import_thunks() {
    let session = open_arm64();
    assert_eq!(session.image().arch(), fd_image::Arch::Aarch64);

    for name in ["_main", "_exported_sum", "_square", "_negate", "_at_shutdown"] {
        session.select(Selector::Name(name)).unwrap_or_else(|e| panic!("missing {name}: {e:?}"));
    }

    let import_thunks: Vec<_> = session
        .functions()
        .filter(|f| session.flags(f.id).any(|flag| flag == "import-thunk"))
        .map(|f| f.name.to_string())
        .collect();
    for stub in ["_abort", "_fprintf", "_strlen", "_getentropy", "___cxa_atexit"] {
        assert!(
            import_thunks.iter().any(|name| name == stub),
            "expected {stub} as import-thunk, got {import_thunks:?}"
        );
    }

    let abort_id = session.select(Selector::Name("_abort")).expect("_abort");
    assert!(session.flags(abort_id).any(|f| f == "noreturn"));
}

#[test]
fn macho_arm64_decompiles_and_verifies_every_function() {
    let session = open_arm64();
    let mut sink = MemorySink::default();
    let stats = session
        .run(
            &RunOptions {
                func: FuncOptions {
                    verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
                    ..FuncOptions::default()
                },
                ..RunOptions::default()
            },
            &mut sink,
        )
        .expect("run macho-arm64");

    assert!(stats.functions >= 20, "expected >= 20 functions, got {}", stats.functions);
    assert_eq!(stats.verify_failures(), 0, "verify failures on macho-arm64");
    assert_eq!(stats.internal_errors(), 0, "internal errors on macho-arm64");
    assert_eq!(stats.states[State::SizeCutoff as usize], 0, "unexpected size cut-offs");

    let text = sink.concatenated();
    assert!(text.contains("int32_t square("), "missing square signature:\n{text}");
    assert!(text.contains("a1 * a1"), "missing square body:\n{text}");
    assert!(text.contains("exported_sum("), "missing exported_sum:\n{text}");
    assert!(text.contains("abort();"), "missing noreturn abort() in main:\n{text}");
    assert!(text.contains("strlen("), "missing strlen call in main:\n{text}");
    // Darwin ARM64 passes variadic arguments on the stack: fprintf must recover both `%d` and `%zu`.
    assert!(
        text.contains("fprintf(") && text.contains("\"%d %zu\\n\"") && !text.contains("__noarg"),
        "expected Darwin ARM64 stack variadics in fprintf without __noarg:\n{text}"
    );
}

#[test]
fn macho_arm64_disassembly_and_single_function_verify() {
    let session = open_arm64();
    let id = session.select(Selector::Name("_square")).expect("_square");

    let mut disasm = String::new();
    session.disassemble(id, &mut disasm).expect("disassemble _square");
    assert!(disasm.contains("mul"), "expected ARM64 mul in disasm:\n{disasm}");
    assert!(disasm.contains("ret"), "expected ARM64 ret in disasm:\n{disasm}");

    let mut worker = Worker::new();
    let out = session.decompile_one(
        id,
        &mut worker,
        &FuncOptions { verify: Some(VerifyOptions::default()), ..FuncOptions::default() },
    );
    assert_eq!(out.state, State::Ok);
    assert!(out.text.contains("return a1 * a1;"), "unexpected _square body:\n{}", out.text);
}

#[test]
fn elf_aarch64_decompiles_and_verifies() {
    // Minimal ELF64 little-endian ET_EXEC for EM_AARCH64 (183) with one PT_LOAD segment at 0x400000
    // and entry point at 0x400100:
    //   0x400100: mov x2, #0            ; 0xd280_0002
    //   0x400104: cbz x1, #0x400118     ; 0xb400_00a1
    //   0x400108: add x2, x2, x0        ; 0x8b00_0042
    //   0x40010c: sub x1, x1, #1        ; 0xd100_0421
    //   0x400110: cbnz x1, #0x400108    ; 0xb5ff_ffc1
    //   0x400114: mov x0, x2            ; 0xaa02_03e0
    //   0x400118: ret                   ; 0xd65f_03c0
    let mut elf = vec![0u8; 0x200];
    // e_ident: \x7fELF, ELFCLASS64 (2), ELFDATA2LSB (1), EV_CURRENT (1)
    elf[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&0x400100u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // PT_LOAD at offset 64: R|X, offset=0, vaddr=0x400000, filesz=0x200, memsz=0x200, align=0x1000
    let ph = &mut elf[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    ph[8..16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    ph[16..24].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
    ph[24..32].copy_from_slice(&0x400000u64.to_le_bytes()); // p_paddr
    ph[32..40].copy_from_slice(&0x200u64.to_le_bytes()); // p_filesz
    ph[40..48].copy_from_slice(&0x200u64.to_le_bytes()); // p_memsz
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    let code: [u32; 7] = [
        0xd280_0002, // mov x2, #0
        0xb400_00a1, // cbz x1, +0x14 (0x400118)
        0x8b00_0042, // add x2, x2, x0
        0xd100_0421, // sub x1, x1, #1
        0xb5ff_ffc1, // cbnz x1, -8 (0x400108)
        0xaa02_03e0, // mov x0, x2
        0xd65f_03c0, // ret
    ];
    for (i, w) in code.iter().enumerate() {
        elf[0x100 + i * 4..0x100 + (i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }

    let image = fd_image::Image::parse(elf).expect("parse AArch64 ELF");
    assert_eq!(image.format(), fd_image::Format::Elf);
    assert_eq!(image.arch(), fd_image::Arch::Aarch64);
    assert_eq!(image.abi(), fd_image::Abi::SysV);

    let session =
        Session::from_image(image, &Options { jobs: 1, ..Options::default() }, std::time::Duration::ZERO)
            .expect("open AArch64 ELF session");
    let mut sink = MemorySink::default();
    let stats = session
        .run(
            &RunOptions {
                func: FuncOptions {
                    verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
                    ..FuncOptions::default()
                },
                ..RunOptions::default()
            },
            &mut sink,
        )
        .expect("run AArch64 ELF");

    assert_eq!(stats.functions, 1);
    assert_eq!(stats.verify_failures(), 0);
    assert_eq!(stats.internal_errors(), 0);
    let text = sink.concatenated();
    assert!(text.contains("while") || text.contains("do {"), "expected loop in ELF AArch64 output:\n{text}");
}

#[test]
fn elf_aarch64_plt_and_imports_decompile() {
    // Synthetic ELF64 EM_AARCH64 executable with `.text`, `.plt` (classic 16-byte + BTI 16-byte
    // stubs), `.got.plt`, `.dynsym`, `.dynstr`, and `.rela.plt` (`R_AARCH64_JUMP_SLOT`).
    const BASE: u64 = 0x40_0000;
    const TEXT_OFF: usize = 0x1000;
    const PLT_OFF: usize = 0x1100;
    const GOT_OFF: usize = 0x2000;
    const DYNSYM_OFF: usize = 0x2100;
    const DYNSTR_OFF: usize = 0x2200;
    const RELA_OFF: usize = 0x2300;
    const SHSTR_OFF: usize = 0x2400;
    const SHDR_OFF: usize = 0x2800;

    let mut elf = vec![0u8; 0x3000];
    // ELF header
    elf[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&(BASE + TEXT_OFF as u64).to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[40..48].copy_from_slice(&(SHDR_OFF as u64).to_le_bytes()); // e_shoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    elf[60..62].copy_from_slice(&8u16.to_le_bytes()); // e_shnum
    elf[62..64].copy_from_slice(&7u16.to_le_bytes()); // e_shstrndx

    // PT_LOAD[0]: R|X covering [0x401000, 0x402000)
    let ph0 = &mut elf[64..120];
    ph0[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph0[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    ph0[8..16].copy_from_slice(&(TEXT_OFF as u64).to_le_bytes());
    ph0[16..24].copy_from_slice(&(BASE + TEXT_OFF as u64).to_le_bytes());
    ph0[24..32].copy_from_slice(&(BASE + TEXT_OFF as u64).to_le_bytes());
    ph0[32..40].copy_from_slice(&0x1000u64.to_le_bytes());
    ph0[40..48].copy_from_slice(&0x1000u64.to_le_bytes());
    ph0[48..56].copy_from_slice(&0x1000u64.to_le_bytes());

    // PT_LOAD[1]: R|W covering [0x402000, 0x402800)
    let ph1 = &mut elf[120..176];
    ph1[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph1[4..8].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W
    ph1[8..16].copy_from_slice(&(GOT_OFF as u64).to_le_bytes());
    ph1[16..24].copy_from_slice(&(BASE + GOT_OFF as u64).to_le_bytes());
    ph1[24..32].copy_from_slice(&(BASE + GOT_OFF as u64).to_le_bytes());
    ph1[32..40].copy_from_slice(&0x800u64.to_le_bytes());
    ph1[40..48].copy_from_slice(&0x800u64.to_le_bytes());
    ph1[48..56].copy_from_slice(&0x1000u64.to_le_bytes());

    // `.text` @ 0x401000:
    //   0x401000: stp x29, x30, [sp, #-32]!  ; 0xa9be_7bfd
    //   0x401004: mov x29, sp                ; 0x9100_03fd
    //   0x401008: str x19, [sp, #16]         ; 0xf900_0bf3
    //   0x40100c: mov x19, x0                ; 0xaa00_03f3
    //   0x401010: bl 0x401100 (puts)         ; imm26 = (+0xf0)/4 = 0x3c -> 0x9400_003c
    //   0x401014: mov x0, x19                ; 0xaa13_03e0
    //   0x401018: bl 0x401110 (strlen, bti)  ; imm26 = (+0xf8)/4 = 0x3e -> 0x9400_003e
    //   0x40101c: ldr x19, [sp, #16]         ; 0xf940_0bf3
    //   0x401020: ldp x29, x30, [sp], #32    ; 0xa8c2_7bfd
    //   0x401024: ret                        ; 0xd65f_03c0
    let text_insns: [u32; 10] = [
        0xa9be_7bfd,
        0x9100_03fd,
        0xf900_0bf3,
        0xaa00_03f3,
        0x9400_003c,
        0xaa13_03e0,
        0x9400_003e,
        0xf940_0bf3,
        0xa8c2_7bfd,
        0xd65f_03c0,
    ];
    for (i, w) in text_insns.iter().enumerate() {
        elf[TEXT_OFF + i * 4..TEXT_OFF + (i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }

    // `.plt` @ 0x401100:
    // Stub 0 @ 0x401100 (classic 16-byte ELF AArch64 PLT -> GOT 0x402010 = puts):
    //   adrp x16, #0x402000      (delta = +1 page -> immlo=1, immhi=0 -> 0xb000_0010)
    //   ldr  x17, [x16, #0x10]   (imm12 = 2 -> 0xf940_0a11)
    //   add  x16, x16, #0x10     (0x9100_4210)
    //   br   x17                 (0xd61f_0220)
    // Stub 1 @ 0x401110 (BTI-prefixed 16-byte ELF AArch64 PLT -> GOT 0x402018 = strlen):
    //   bti  c                   (0xd503_245f)
    //   adrp x16, #0x402000      (0xb000_0010)
    //   ldr  x17, [x16, #0x18]   (imm12 = 3 -> 0xf940_0e11)
    //   br   x17                 (0xd61f_0220)
    let plt_insns: [u32; 8] = [
        0xb000_0010,
        0xf940_0a11,
        0x9100_4210,
        0xd61f_0220,
        0xd503_245f,
        0xb000_0010,
        0xf940_0e11,
        0xd61f_0220,
    ];
    for (i, w) in plt_insns.iter().enumerate() {
        elf[PLT_OFF + i * 4..PLT_OFF + (i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }

    // `.dynstr`: "\0puts\0strlen\0"
    let dynstr = b"\0puts\0strlen\0";
    elf[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(dynstr);

    // `.dynsym`: 3 entries (24 bytes each): [null, puts (off 1), strlen (off 6)]
    let write_sym = |buf: &mut [u8], idx: usize, name_off: u32| {
        let o = DYNSYM_OFF + idx * 24;
        buf[o..o + 4].copy_from_slice(&name_off.to_le_bytes());
        buf[o + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    };
    write_sym(&mut elf, 1, 1);
    write_sym(&mut elf, 2, 6);

    // `.rela.plt`: 2 entries (24 bytes each), R_AARCH64_JUMP_SLOT = 1026
    let write_rela = |buf: &mut [u8], idx: usize, slot_va: u64, sym_idx: u64| {
        let o = RELA_OFF + idx * 24;
        buf[o..o + 8].copy_from_slice(&slot_va.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&((sym_idx << 32) | 1026u64).to_le_bytes());
    };
    write_rela(&mut elf, 0, BASE + GOT_OFF as u64 + 0x10, 1);
    write_rela(&mut elf, 1, BASE + GOT_OFF as u64 + 0x18, 2);

    // `.shstrtab`
    let shstr = b"\0.text\0.plt\0.got.plt\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab\0";
    elf[SHSTR_OFF..SHSTR_OFF + shstr.len()].copy_from_slice(shstr);

    #[allow(clippy::too_many_arguments)]
    let write_shdr = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      ty: u32,
                      flags: u64,
                      addr: u64,
                      off: u64,
                      size: u64,
                      link: u32,
                      info: u32,
                      entsize: u64| {
        let o = SHDR_OFF + idx * 64;
        buf[o..o + 4].copy_from_slice(&name.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&ty.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
        buf[o + 16..o + 24].copy_from_slice(&addr.to_le_bytes());
        buf[o + 24..o + 32].copy_from_slice(&off.to_le_bytes());
        buf[o + 32..o + 40].copy_from_slice(&size.to_le_bytes());
        buf[o + 40..o + 44].copy_from_slice(&link.to_le_bytes());
        buf[o + 44..o + 48].copy_from_slice(&info.to_le_bytes());
        buf[o + 48..o + 56].copy_from_slice(&8u64.to_le_bytes());
        buf[o + 56..o + 64].copy_from_slice(&entsize.to_le_bytes());
    };
    // 1: .text (off 1)
    write_shdr(&mut elf, 1, 1, 1, 0x6, BASE + TEXT_OFF as u64, TEXT_OFF as u64, 40, 0, 0, 0);
    // 2: .plt (off 7)
    write_shdr(&mut elf, 2, 7, 1, 0x6, BASE + PLT_OFF as u64, PLT_OFF as u64, 32, 0, 0, 16);
    // 3: .got.plt (off 12)
    write_shdr(&mut elf, 3, 12, 1, 0x3, BASE + GOT_OFF as u64, GOT_OFF as u64, 0x40, 0, 0, 8);
    // 4: .dynsym (off 21) -> link=5 (.dynstr)
    write_shdr(&mut elf, 4, 21, 11, 0x2, BASE + DYNSYM_OFF as u64, DYNSYM_OFF as u64, 72, 5, 1, 24);
    // 5: .dynstr (off 29)
    write_shdr(
        &mut elf,
        5,
        29,
        3,
        0x2,
        BASE + DYNSTR_OFF as u64,
        DYNSTR_OFF as u64,
        dynstr.len() as u64,
        0,
        0,
        0,
    );
    // 6: .rela.plt (off 37) -> link=4 (.dynsym), info=3 (.got.plt)
    write_shdr(&mut elf, 6, 37, 4, 0x2, BASE + RELA_OFF as u64, RELA_OFF as u64, 48, 4, 3, 24);
    // 7: .shstrtab (off 47)
    write_shdr(&mut elf, 7, 47, 3, 0, 0, SHSTR_OFF as u64, shstr.len() as u64, 0, 0, 0);

    let image = fd_image::Image::parse(elf).expect("parse AArch64 ELF with PLT");
    let session =
        Session::from_image(image, &Options { jobs: 1, ..Options::default() }, std::time::Duration::ZERO)
            .expect("open AArch64 ELF PLT session");

    for name in ["puts", "strlen"] {
        let id = session.select(Selector::Name(name)).unwrap_or_else(|e| panic!("missing {name}: {e:?}"));
        assert!(session.flags(id).any(|f| f == "import-thunk"), "{name} should be import-thunk");
    }

    let mut sink = MemorySink::default();
    let stats = session
        .run(
            &RunOptions {
                func: FuncOptions {
                    verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
                    ..FuncOptions::default()
                },
                ..RunOptions::default()
            },
            &mut sink,
        )
        .expect("run AArch64 ELF PLT");

    assert_eq!(stats.verify_failures(), 0);
    assert_eq!(stats.internal_errors(), 0);
    let text = sink.concatenated();
    assert!(text.contains("puts("), "expected puts call:\n{text}");
    assert!(text.contains("strlen("), "expected strlen call:\n{text}");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn macho_arm64_objc_and_swift_compiled() {
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("fd-arm64-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("create temp dir");

    // 1. Real compiled ObjC ARM64 Mach-O binary (`__cfstring`, `__objc_ivar`, `__objc_selrefs`, class).
    let objc_src = tmp.join("sample.m");
    let objc_bin = tmp.join("sample_objc");
    std::fs::write(
        &objc_src,
        r#"
#import <Foundation/Foundation.h>

@interface SampleBox : NSOperation {
    @public
    int _count;
}
- (int)bumpWithTag:(NSString *)tag;
@end

@implementation SampleBox
- (int)bumpWithTag:(NSString *)tag {
    NSString *prefix = @"SampleTag";
    _count += (int)([tag length] + [prefix length]);
    return _count;
}
@end

int main(void) {
    SampleBox *b = [[SampleBox alloc] init];
    return [b bumpWithTag:@"Hello"];
}
"#,
    )
    .expect("write sample.m");

    let status = Command::new("clang")
        .args(["-arch", "arm64", "-O1", "-framework", "Foundation", "-o"])
        .arg(&objc_bin)
        .arg(&objc_src)
        .status()
        .expect("run clang");
    assert!(status.success(), "clang failed to build ObjC fixture");

    let session = fd_pipeline::open(&objc_bin, &Options { jobs: 2, ..Options::default() })
        .expect("open compiled ObjC Mach-O");
    let mut sink = MemorySink::default();
    let stats = session
        .run(
            &RunOptions {
                func: FuncOptions {
                    verify: Some(VerifyOptions { equiv_runs: 4, ..VerifyOptions::default() }),
                    ..FuncOptions::default()
                },
                ..RunOptions::default()
            },
            &mut sink,
        )
        .expect("decompile ObjC Mach-O");
    assert_eq!(stats.verify_failures(), 0, "ObjC verify failures");
    assert_eq!(stats.internal_errors(), 0, "ObjC internal errors");
    let text = sink.concatenated();
    assert!(text.contains("SampleBox"), "missing SampleBox in ObjC output:\n{text}");
    assert!(text.contains("cfstr_SampleTag"), "missing cfstr_SampleTag in ObjC output:\n{text}");
    assert!(text.contains("OBJC_IVAR___SampleBox__count"), "missing ivar in ObjC output:\n{text}");
    assert!(
        text.contains("objc_msgSend_bumpWithTag_(") && !text.contains("__noarg"),
        "expected clean objc_msgSend selector stub call without __noarg:\n{text}"
    );

    // 2. Real compiled Swift ARM64 Mach-O binary (Swift demangling + `@objc` Swift class).
    let swift_src = tmp.join("sample.swift");
    let swift_bin = tmp.join("sample_swift");
    std::fs::write(
        &swift_src,
        r#"
import Foundation

public struct Counter {
    public var value: Int
    @inline(never)
    public func scaled(by factor: Int) -> Int {
        return value * factor + 7
    }
}

@objc public class SwiftBridge: NSObject {
    @objc public func greetValue() -> Int {
        let c = Counter(value: 6)
        return c.scaled(by: 7)
    }
}

let bridge = SwiftBridge()
exit(Int32(bridge.greetValue()))
"#,
    )
    .expect("write sample.swift");

    let status = Command::new("swiftc")
        .args(["-O", "-module-name", "SampleMod", "-o"])
        .arg(&swift_bin)
        .arg(&swift_src)
        .status()
        .expect("run swiftc");
    assert!(status.success(), "swiftc failed to build Swift fixture");

    let session = fd_pipeline::open(&swift_bin, &Options { jobs: 2, ..Options::default() })
        .expect("open compiled Swift Mach-O");
    let mut sink = MemorySink::default();
    let stats = session
        .run(
            &RunOptions {
                func: FuncOptions {
                    verify: Some(VerifyOptions { equiv_runs: 4, ..VerifyOptions::default() }),
                    ..FuncOptions::default()
                },
                ..RunOptions::default()
            },
            &mut sink,
        )
        .expect("decompile Swift Mach-O");
    assert_eq!(stats.verify_failures(), 0, "Swift verify failures");
    assert_eq!(stats.internal_errors(), 0, "Swift internal errors");
    let text = sink.concatenated();
    assert!(
        text.contains("SampleMod__Counter__scaled") || text.contains("SampleMod.Counter.scaled"),
        "missing demangled Swift method in output:\n{text}"
    );
    assert!(
        text.contains("SampleMod.SwiftBridge") || text.contains("SampleMod_SwiftBridge"),
        "missing demangled @objc Swift class in output:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn elf_aarch64_compiled_native() {
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("fd-arm64-elf-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("create temp dir");
    let src = tmp.join("sample.c");
    let bin = tmp.join("sample_elf");
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
int sum_range(int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += i * 3 + 1;
    }
    return total;
}

__attribute__((noinline))
int dispatch(int k, const char *s) {
    switch (k) {
        case 0: return (int)strlen(s);
        case 1: return sum_range(10);
        case 2: return (int)strlen(s) + sum_range(5);
        default: abort();
    }
}

int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "hello";
    int r = dispatch(argc % 3, s);
    printf("%d %zu\n", r, strlen(s));
    return 0;
}
"#,
    )
    .expect("write sample.c");

    let status = Command::new("cc").args(["-O2", "-o"]).arg(&bin).arg(&src).status().expect("run cc");
    assert!(status.success(), "cc failed to build AArch64 ELF fixture");

    let session = fd_pipeline::open(&bin, &Options { jobs: 2, ..Options::default() })
        .expect("open compiled AArch64 ELF");
    assert_eq!(session.image().format(), fd_image::Format::Elf);
    assert_eq!(session.image().arch(), fd_image::Arch::Aarch64);

    let mut sink = MemorySink::default();
    let stats = session
        .run(
            &RunOptions {
                func: FuncOptions {
                    verify: Some(VerifyOptions { equiv_runs: 8, ..VerifyOptions::default() }),
                    ..FuncOptions::default()
                },
                ..RunOptions::default()
            },
            &mut sink,
        )
        .expect("decompile compiled AArch64 ELF");
    assert_eq!(stats.verify_failures(), 0, "AArch64 ELF verify failures");
    assert_eq!(stats.internal_errors(), 0, "AArch64 ELF internal errors");
    let text = sink.concatenated();
    assert!(text.contains("sum_range"), "missing sum_range:\n{text}");
    assert!(text.contains("strlen("), "missing strlen PLT call:\n{text}");
    assert!(
        text.contains("printf(") || text.contains("__printf_chk("),
        "missing printf/__printf_chk PLT call:\n{text}"
    );
    assert!(text.contains("abort();"), "missing noreturn abort PLT call:\n{text}");

    let _ = std::fs::remove_dir_all(&tmp);
}
