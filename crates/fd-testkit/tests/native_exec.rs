//! Hand-written expectations for the native executor: each test states what the Intel SDM says
//! one instruction does and checks that the harness reports exactly that.

use fd_testkit::cpu::host_has;
use fd_testkit::iced_x86::CpuidFeature;
use fd_testkit::native::Error;
use fd_testkit::state::{MXCSR_DEFAULT, flag, gpr};
use fd_testkit::{
    CpuState, Fault, Layout, MemChange, Memory, NativeRunner, Outcome, Perm, Rng, Signal,
    skip_without_native, x86,
};

const CF: u64 = flag::CF;
const PF: u64 = flag::PF;
const AF: u64 = flag::AF;
const ZF: u64 = flag::ZF;
const SF: u64 = flag::SF;
const DF: u64 = flag::DF;
const OF: u64 = flag::OF;

const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
const SI_KERNEL: i32 = 0x80;
const FPE_INTDIV: i32 = 1;

fn layout() -> Layout {
    Layout::default()
}

/// A zeroed state at the standard layout running `bytes`, which must disassemble to `text`
/// (so a wrong hand encoding cannot go unnoticed).
fn case(bytes: &[u8], text: &str) -> (CpuState, Memory) {
    let l = layout();
    assert_eq!(x86::disasm(bytes, l.rip()), text, "encoding {}", x86::hex(bytes));
    assert_eq!(x86::decode(bytes, l.rip()).len(), bytes.len(), "trailing bytes in {}", x86::hex(bytes));
    let mut state = CpuState { rip: l.rip(), ..CpuState::default() };
    state.gpr[gpr::RSP] = l.rsp();
    (state, l.memory(bytes))
}

/// Runs one step and expects it to complete; returns the end state and the memory after.
fn step(runner: &mut NativeRunner, state: &CpuState, mem: &Memory) -> (CpuState, Memory) {
    match runner.run(state, mem).unwrap() {
        Outcome::Stepped { state: end, mem: changes } => {
            let mut after = mem.clone();
            after.apply(&changes);
            (end, after)
        }
        other => panic!("expected a completed step, got {other:?}"),
    }
}

/// Runs one step and expects a fault with nothing changed except possibly nothing at all.
fn expect_fault(runner: &mut NativeRunner, state: &CpuState, mem: &Memory) -> Fault {
    match runner.run(state, mem).unwrap() {
        Outcome::Fault { fault, state: end, mem: changes } => {
            assert_eq!(
                end.diff(state).to_string(),
                "(states are equal)",
                "a fault must leave the state alone"
            );
            assert!(changes.is_empty(), "a fault must leave memory alone");
            fault
        }
        other => panic!("expected a fault, got {other:?}"),
    }
}

/// `expected` with RIP advanced by `len`: the usual end state.
fn advanced(mut expected: CpuState, len: u64) -> CpuState {
    expected.rip += len;
    expected
}

fn assert_state(got: &CpuState, want: &CpuState) {
    assert!(got == want, "state differs (got != want):\n{}", got.diff(want));
}

fn f64_bits(x: f64) -> u128 {
    u128::from(x.to_bits())
}

#[test]
fn nop_preserves_every_register() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x90], "nop");
    let mut rng = Rng::new(7);
    for _ in 0..50 {
        for r in &mut s.gpr {
            *r = rng.next_u64();
        }
        s.rflags = rng.next_u64() & flag::ALL;
        for i in 0..16 {
            s.xmm[i] = rng.next_u128();
            s.ymm_hi[i] = rng.next_u128();
        }
        s.mxcsr = MXCSR_DEFAULT | (rng.next_u32() & 0x603F) | (rng.next_u32() & 0x8040);
        s.fs_base = rng.next_u64() & 0x7FFF_FFFF_0000;
        s.gs_base = rng.next_u64() & 0x7FFF_FFFF_0000;
        s.x87.fcw = 0x0040 | (rng.next_u32() as u16 & 0x0F3F);
        s.x87.fsw = rng.next_u32() as u16 & 0x7F00;
        s.x87.ftw = rng.next_u32() as u8;
        for st in &mut s.x87.st {
            rng.fill(st);
        }
        let (end, after) = step(&mut runner, &s, &mem);
        assert_state(&end, &advanced(s.clone(), 1));
        assert_eq!(after, mem);
    }
}

#[test]
fn add_sets_all_six_flags() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x48, 0x01, 0xD8], "add rax, rbx");
    s.gpr[gpr::RAX] = u64::MAX;
    s.gpr[gpr::RBX] = 1;
    s.rflags = SF | OF | DF;
    let (end, _) = step(&mut runner, &s, &mem);
    let mut want = advanced(s.clone(), 3);
    want.gpr[gpr::RAX] = 0;
    want.rflags = CF | PF | AF | ZF | DF;
    assert_state(&end, &want);

    // Signed overflow: 0x7fff...f + 1.
    s.gpr[gpr::RAX] = i64::MAX as u64;
    s.rflags = 0;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 1 << 63);
    assert_eq!(end.rflags, OF | SF | AF | PF);
}

#[test]
fn adc_adds_the_carry_in() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x11, 0xD8], "adc eax, ebx");
    s.gpr[gpr::RAX] = 0xFFFF_FFFF_0000_0010;
    s.gpr[gpr::RBX] = 0x20;
    s.rflags = CF;
    let (end, _) = step(&mut runner, &s, &mem);
    // 32-bit result zero-extends into RAX.
    assert_eq!(end.gpr[gpr::RAX], 0x31);
    assert_eq!(end.rflags, 0);
    s.rflags = 0;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x30);
    assert_eq!(end.rflags, PF);
    // Carry out of bit 31 from the carry in alone.
    s.gpr[gpr::RAX] = 0xFFFF_FFFF;
    s.gpr[gpr::RBX] = 0;
    s.rflags = CF;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0);
    assert_eq!(end.rflags, CF | ZF | AF | PF);
}

#[test]
fn mul_widens_into_rdx_rax() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x48, 0xF7, 0xE3], "mul rbx");
    s.gpr[gpr::RAX] = 0x8000_0000_0000_0001;
    s.gpr[gpr::RBX] = 4;
    s.gpr[gpr::RDX] = 0xDEAD;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RDX], end.gpr[gpr::RAX]), (2, 4));
    // CF and OF are set when the high half is non-zero; SF, ZF, AF, PF are undefined.
    assert_eq!(end.rflags & (CF | OF), CF | OF);
    s.gpr[gpr::RAX] = 3;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RDX], end.gpr[gpr::RAX]), (0, 12));
    assert_eq!(end.rflags & (CF | OF), 0);
}

#[test]
fn imul_three_operand_truncates_and_flags_overflow() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x6B, 0xC3, 0xFD], "imul eax, ebx, 0xfffffffd");
    s.gpr[gpr::RBX] = 7;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0xFFFF_FFEB); // -21, zero-extended from 32 bits
    assert_eq!(end.rflags & (CF | OF), 0);
    s.gpr[gpr::RBX] = 0x4000_0000;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x4000_0000);
    assert_eq!(end.rflags & (CF | OF), CF | OF);
}

#[test]
fn div_divides_and_raises_divide_error() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x48, 0xF7, 0xF3], "div rbx");
    s.gpr[gpr::RDX] = 1;
    s.gpr[gpr::RAX] = 5;
    s.gpr[gpr::RBX] = 16;
    let (end, _) = step(&mut runner, &s, &mem);
    // (2^64 + 5) / 16
    assert_eq!((end.gpr[gpr::RAX], end.gpr[gpr::RDX]), (1 << 60, 5));
    assert_eq!(end.rip, s.rip + 3);

    // Divide by zero: #DE, reported as SIGFPE / FPE_INTDIV, nothing changed, RIP at the div.
    s.gpr[gpr::RBX] = 0;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f, Fault { signal: Signal::Fpe, code: FPE_INTDIV, addr: None });

    // Quotient overflow (RDX >= divisor) is the same fault.
    s.gpr[gpr::RBX] = 1;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f.signal, Signal::Fpe);

    // The child survives faults: the next run works.
    s.gpr[gpr::RDX] = 0;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 5);
    assert_eq!(runner.spawn_count(), 1);
}

#[test]
fn idiv_signed_overflow_faults() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0xF7, 0xFB], "idiv ebx");
    s.gpr[gpr::RAX] = 0xFFFF_FFF9; // EDX:EAX = -7
    s.gpr[gpr::RDX] = 0xFFFF_FFFF;
    s.gpr[gpr::RBX] = 2;
    let (end, _) = step(&mut runner, &s, &mem);
    // Truncation toward zero: -7 / 2 = -3 remainder -1.
    assert_eq!((end.gpr[gpr::RAX], end.gpr[gpr::RDX]), (0xFFFF_FFFD, 0xFFFF_FFFF));
    // INT_MIN / -1 does not fit.
    s.gpr[gpr::RAX] = 0x8000_0000;
    s.gpr[gpr::RBX] = 0xFFFF_FFFF;
    assert_eq!(expect_fault(&mut runner, &s, &mem).signal, Signal::Fpe);
}

#[test]
fn shl_by_zero_one_and_count() {
    let mut runner = skip_without_native!();
    // Count 0: nothing changes, flags included.
    let (mut s, mem) = case(&[0x48, 0xD3, 0xE0], "shl rax, cl");
    s.gpr[gpr::RAX] = 0xC000_0000_0000_0001;
    s.gpr[gpr::RCX] = 0x40; // masked to 6 bits: 0
    s.rflags = CF | OF | ZF | AF;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_state(&end, &advanced(s.clone(), 3));

    // Count 1: CF = bit shifted out, OF = CF xor new sign bit.
    s.gpr[gpr::RCX] = 1;
    s.rflags = 0;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x8000_0000_0000_0002);
    assert_eq!(end.rflags & (CF | OF | ZF | SF | PF), CF | SF);
    s.gpr[gpr::RAX] = 0x4000_0000_0000_0000;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.rflags & (CF | OF | ZF | SF | PF), OF | SF | PF);

    // Count 4: CF = last bit shifted out; OF undefined.
    s.gpr[gpr::RAX] = 0x1F00_0000_0000_00F0;
    s.gpr[gpr::RCX] = 4;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0xF000_0000_0000_0F00);
    assert_eq!(end.rflags & (CF | ZF | SF | PF), CF | SF | PF);

    // 32-bit operand: the count is masked to 5 bits, and a zero masked count still zero-extends.
    let (mut s, mem) = case(&[0xD3, 0xE0], "shl eax, cl");
    s.gpr[gpr::RAX] = 0xFFFF_FFFF_8000_0001;
    s.gpr[gpr::RCX] = 0x20;
    s.rflags = CF;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x8000_0001);
    assert_eq!(end.rflags, CF);
}

#[test]
fn cmpxchg_register_and_locked_memory() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x48, 0x0F, 0xB1, 0xCB], "cmpxchg rbx, rcx");
    s.gpr[gpr::RAX] = 5;
    s.gpr[gpr::RBX] = 5;
    s.gpr[gpr::RCX] = 9;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RAX], end.gpr[gpr::RBX]), (5, 9));
    assert_eq!(end.rflags, ZF | PF);
    s.gpr[gpr::RBX] = 6;
    let (end, _) = step(&mut runner, &s, &mem);
    // Not equal: the destination is loaded into the accumulator; flags as for cmp 5, 6.
    assert_eq!((end.gpr[gpr::RAX], end.gpr[gpr::RBX]), (6, 6));
    assert_eq!(end.rflags, CF | SF | AF | PF);

    let (mut s, mut mem) = case(&[0xF0, 0x0F, 0xB1, 0x0B], "lock cmpxchg [rbx], ecx");
    let addr = layout().data_mid();
    assert!(mem.write(addr, &0x1111_2222_3333_4444u64.to_le_bytes()));
    s.gpr[gpr::RBX] = addr;
    s.gpr[gpr::RAX] = 0xAAAA_AAAA_3333_4444;
    s.gpr[gpr::RCX] = 0x7777_7777_5555_6666;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(after.read_u64(addr), Some(0x1111_2222_5555_6666));
    assert_eq!(end.gpr[gpr::RAX], 0xAAAA_AAAA_3333_4444, "equal: the accumulator is not written");
    assert_eq!(end.rflags, ZF | PF);
    s.gpr[gpr::RAX] = 1;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(after, mem);
    assert_eq!(end.gpr[gpr::RAX], 0x3333_4444, "not equal: EAX is loaded and zero-extended");
}

#[test]
fn movzx_and_movsx_extend() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x0F, 0xB6, 0xC7], "movzx eax, bh");
    s.gpr[gpr::RAX] = u64::MAX;
    s.gpr[gpr::RBX] = 0x1234_8765;
    s.rflags = flag::ALL;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x87);
    assert_eq!(end.rflags, flag::ALL, "mov does not touch flags");

    let (mut s, mem) = case(&[0x48, 0x0F, 0xBE, 0xC3], "movsx rax, bl");
    s.gpr[gpr::RBX] = 0x80;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0xFFFF_FFFF_FFFF_FF80);

    let (mut s, mem) = case(&[0x66, 0x0F, 0xBE, 0xC3], "movsx ax, bl");
    s.gpr[gpr::RAX] = 0x1111_1111_1111_1111;
    s.gpr[gpr::RBX] = 0xF0;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x1111_1111_1111_FFF0, "a 16-bit write preserves bits 16..64");

    let (mut s, mut mem) = case(&[0x48, 0x63, 0x03], "movsxd rax, [rbx]");
    let addr = layout().data_mid();
    assert!(mem.write(addr, &0x8000_0001u32.to_le_bytes()));
    s.gpr[gpr::RBX] = addr;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0xFFFF_FFFF_8000_0001);
}

#[test]
fn push_pop_call_ret_move_rsp_and_rip() {
    let mut runner = skip_without_native!();
    let l = layout();
    let rsp = l.rsp();

    let (mut s, mem) = case(&[0x53], "push rbx");
    s.gpr[gpr::RBX] = 0x0102_0304_0506_0708;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RSP], rsp - 8);
    assert_eq!(after.read_u64(rsp - 8), Some(0x0102_0304_0506_0708));
    assert_eq!(end.rip, s.rip + 1);

    // push rsp stores the value RSP had before the push.
    let (s, mem) = case(&[0x54], "push rsp");
    let (_, after) = step(&mut runner, &s, &mem);
    assert_eq!(after.read_u64(rsp - 8), Some(rsp));

    let (s, mut mem) = case(&[0x41, 0x5C], "pop r12");
    assert!(mem.write(rsp, &0xAABB_CCDD_EEFF_0011u64.to_le_bytes()));
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::R12], 0xAABB_CCDD_EEFF_0011);
    assert_eq!(end.gpr[gpr::RSP], rsp + 8);
    assert_eq!(after, mem);

    // call rel32: pushes the address of the next instruction, jumps relative to it.
    let (s, mem) = case(&[0xE8, 0x00, 0x01, 0x00, 0x00], "call 0x0000000010000905");
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(end.rip, s.rip + 5 + 0x100);
    assert_eq!(end.gpr[gpr::RSP], rsp - 8);
    assert_eq!(after.read_u64(rsp - 8), Some(s.rip + 5));

    // call through a register to an unmapped address: the call itself completes.
    let (mut s, mem) = case(&[0xFF, 0xD0], "call rax");
    s.gpr[gpr::RAX] = 0x1234_5678_9000;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(end.rip, 0x1234_5678_9000);
    assert_eq!(after.read_u64(rsp - 8), Some(s.rip + 2));

    let (s, mut mem) = case(&[0xC3], "ret");
    assert!(mem.write(rsp, &0x7000_1234u64.to_le_bytes()));
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.rip, 0x7000_1234);
    assert_eq!(end.gpr[gpr::RSP], rsp + 8);

    let (s, mut mem) = case(&[0xC2, 0x10, 0x00], "ret 0x10");
    assert!(mem.write(rsp, &0x7000_1234u64.to_le_bytes()));
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.rip, end.gpr[gpr::RSP]), (0x7000_1234, rsp + 8 + 0x10));

    // A return to a non-canonical address is a general protection fault on the ret (Intel).
    // Bit 56 set with bits 57..63 clear is non-canonical on both 4-level (48-bit) and 5-level
    // (LA57, 57-bit) paging CPUs.
    let (s, mut mem) = case(&[0xC3], "ret");
    assert!(mem.write(rsp, &0x0100_0000_0000_0000u64.to_le_bytes()));
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f, Fault { signal: Signal::Segv, code: SI_KERNEL, addr: None });
}

#[test]
fn enter_and_leave_build_and_drop_a_frame() {
    let mut runner = skip_without_native!();
    let rsp = layout().rsp();
    let (mut s, mem) = case(&[0xC8, 0x20, 0x00, 0x00], "enter 0x20, 0");
    s.gpr[gpr::RBP] = 0x5555;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(after.read_u64(rsp - 8), Some(0x5555));
    assert_eq!((end.gpr[gpr::RBP], end.gpr[gpr::RSP]), (rsp - 8, rsp - 8 - 0x20));

    let (mut s, mut mem) = case(&[0xC9], "leave");
    s.gpr[gpr::RBP] = rsp + 0x40;
    assert!(mem.write(rsp + 0x40, &0x6666u64.to_le_bytes()));
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RBP], end.gpr[gpr::RSP]), (0x6666, rsp + 0x48));
}

#[test]
fn jcc_taken_and_not_taken() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x74, 0x10], "je short 0x0000000010000812");
    s.rflags = ZF;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.rip, s.rip + 2 + 0x10);
    s.rflags = flag::ALL & !ZF;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.rip, s.rip + 2);
    assert_eq!(end.rflags, s.rflags);

    // jl: SF != OF. Backward rel32.
    let (mut s, mem) = case(&[0x0F, 0x8C, 0x00, 0xFF, 0xFF, 0xFF], "jl 0x0000000010000706");
    s.rflags = SF;
    assert_eq!(step(&mut runner, &s, &mem).0.rip, s.rip + 6 - 0x100);
    s.rflags = SF | OF;
    assert_eq!(step(&mut runner, &s, &mem).0.rip, s.rip + 6);

    // jrcxz and loop use RCX, not flags.
    let (mut s, mem) = case(&[0xE3, 0x05], "jrcxz 0x0000000010000807");
    assert_eq!(step(&mut runner, &s, &mem).0.rip, s.rip + 7);
    s.gpr[gpr::RCX] = 1 << 40;
    assert_eq!(step(&mut runner, &s, &mem).0.rip, s.rip + 2);
    let (mut s, mem) = case(&[0xE2, 0xFE], "loop 0x0000000010000800");
    s.gpr[gpr::RCX] = 2;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.rip, end.gpr[gpr::RCX]), (s.rip, 1));
    s.gpr[gpr::RCX] = 1;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.rip, end.gpr[gpr::RCX]), (s.rip + 2, 0));
}

#[test]
fn cmov_and_setcc_read_flags() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x0F, 0x42, 0xC3], "cmovb eax, ebx");
    s.gpr[gpr::RAX] = 0xFFFF_FFFF_0000_0001;
    s.gpr[gpr::RBX] = 2;
    s.rflags = CF;
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 2);
    s.rflags = 0;
    // Not taken: the 32-bit destination is still zero-extended.
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 1);

    let (mut s, mem) = case(&[0x40, 0x0F, 0x9F, 0xC6], "setg sil");
    s.gpr[gpr::RSI] = 0xFFFF;
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RSI], 0xFF01);
    s.rflags = ZF;
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RSI], 0xFF00);
}

#[test]
fn rep_movsb_steps_one_iteration_at_a_time() {
    let mut runner = skip_without_native!();
    let (mut s, mut mem) = case(&[0xF3, 0xA4], "rep movsb [rdi], [rsi]");
    let src = layout().data_mid();
    let dst = src + 0x100;
    assert!(mem.write(src, b"fast-decomp"));
    s.gpr[gpr::RSI] = src;
    s.gpr[gpr::RDI] = dst;
    s.gpr[gpr::RCX] = 11;

    // One single-step: one byte copied, RIP still at the instruction.
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RSI], end.gpr[gpr::RDI], end.gpr[gpr::RCX]), (src + 1, dst + 1, 10));
    assert_eq!(end.rip, s.rip);
    assert_eq!(after.read(dst, 2), Some(&b"f\0"[..]));

    // Until RIP leaves: the whole copy.
    let (out, steps) = runner.run_until_rip_leaves(&s, &mem, 1000).unwrap();
    let Outcome::Stepped { state: end, mem: changes } = out else { panic!("{out:?}") };
    assert_eq!(steps, 11);
    assert_eq!((end.gpr[gpr::RSI], end.gpr[gpr::RDI], end.gpr[gpr::RCX]), (src + 11, dst + 11, 0));
    assert_eq!(end.rip, s.rip + 2);
    let copied: Vec<u8> = changes.iter().map(|c| c.new).collect();
    assert_eq!(copied, b"fast-decomp");
    assert_eq!(changes[0], MemChange { addr: dst, old: 0, new: b'f' });

    // The step cap.
    let (out, steps) = runner.run_until_rip_leaves(&s, &mem, 4).unwrap();
    assert!(matches!(out, Outcome::StepLimit { .. }), "{out:?}");
    assert_eq!((steps, out.state().gpr[gpr::RCX], out.mem().len()), (4, 7, 4));

    // RCX = 0: nothing is copied and one step leaves the instruction.
    s.gpr[gpr::RCX] = 0;
    let (out, steps) = runner.run_until_rip_leaves(&s, &mem, 1000).unwrap();
    assert_eq!((steps, out.state().rip, out.mem().len()), (1, s.rip + 2, 0));

    // DF = 1 copies downwards.
    s.gpr[gpr::RCX] = 3;
    s.gpr[gpr::RSI] = src + 2;
    s.gpr[gpr::RDI] = dst + 2;
    s.rflags = DF;
    let (out, _) = runner.run_until_rip_leaves(&s, &mem, 1000).unwrap();
    assert_eq!((out.state().gpr[gpr::RSI], out.state().gpr[gpr::RDI]), (src - 1, dst - 1));
    let addrs: Vec<u64> = out.mem().iter().map(|c| c.addr).collect();
    assert_eq!(addrs, [dst, dst + 1, dst + 2]);

    // A fault in the middle keeps the completed iterations: precise state at the fault.
    let end_of_data = layout().data + layout().data_len;
    s.rflags = 0;
    s.gpr[gpr::RCX] = 8;
    s.gpr[gpr::RSI] = src;
    s.gpr[gpr::RDI] = end_of_data - 3;
    let (out, steps) = runner.run_until_rip_leaves(&s, &mem, 1000).unwrap();
    let Outcome::Fault { fault, state: end, mem: changes } = out else { panic!("{out:?}") };
    assert_eq!(fault, Fault { signal: Signal::Segv, code: SEGV_MAPERR, addr: Some(end_of_data) });
    assert_eq!((steps, end.gpr[gpr::RCX], end.rip, changes.len()), (4, 5, s.rip, 3));
}

#[test]
fn a_jump_to_itself_hits_the_step_limit() {
    let mut runner = skip_without_native!();
    let (s, mem) = case(&[0xEB, 0xFE], "jmp short 0x0000000010000800");
    let (out, steps) = runner.run_until_rip_leaves(&s, &mem, 16).unwrap();
    assert!(matches!(out, Outcome::StepLimit { .. }));
    assert_eq!(steps, 16);
    assert!(runner.run(&s, &mem).unwrap().is_stepped());
}

#[test]
fn movaps_faults_on_a_misaligned_address() {
    let mut runner = skip_without_native!();
    let (mut s, mut mem) = case(&[0x0F, 0x28, 0x03], "movaps xmm0, [rbx]");
    let addr = layout().data_mid();
    assert!(mem.write(addr, &0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100u128.to_le_bytes()));
    s.gpr[gpr::RBX] = addr;
    s.ymm_hi[0] = 77;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100);
    assert_eq!(end.ymm_hi[0], 77, "a legacy SSE write leaves the upper YMM half alone");

    // Misaligned: #GP, which carries no address.
    s.gpr[gpr::RBX] = addr + 8;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f, Fault { signal: Signal::Segv, code: SI_KERNEL, addr: None });

    // movups has no alignment requirement.
    let (mut s, mem2) = case(&[0x0F, 0x10, 0x03], "movups xmm0, [rbx]");
    s.gpr[gpr::RBX] = addr + 8;
    let mut mem2 = mem2;
    assert!(mem2.write(addr, mem.read(addr, 16).unwrap()));
    let (end, _) = step(&mut runner, &s, &mem2);
    assert_eq!(end.xmm[0], 0x0F0E_0D0C_0B0A_0908);
}

#[test]
fn addsd_adds_the_low_double_and_sets_inexact() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0xF2, 0x0F, 0x58, 0xC1], "addsd xmm0, xmm1");
    s.xmm[0] = (0xAAAA_u128 << 64) | f64_bits(1.5);
    s.xmm[1] = (0xBBBB_u128 << 64) | f64_bits(2.25);
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], (0xAAAA_u128 << 64) | f64_bits(3.75), "the upper lane is preserved");
    assert_eq!(end.mxcsr, MXCSR_DEFAULT, "an exact sum raises no flag");

    s.xmm[0] = f64_bits(1.0);
    s.xmm[1] = f64_bits(1e-30);
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], f64_bits(1.0));
    assert_eq!(end.mxcsr, MXCSR_DEFAULT | 0x20, "PE (precision) is sticky in MXCSR");

    // Round toward +inf (RC = 10) changes the result.
    s.mxcsr = MXCSR_DEFAULT | 0x4000;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], u128::from(1.0f64.to_bits() + 1));

    // inf + -inf: invalid, the default NaN.
    s.mxcsr = MXCSR_DEFAULT;
    s.xmm[0] = f64_bits(f64::INFINITY);
    s.xmm[1] = f64_bits(f64::NEG_INFINITY);
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], 0xFFF8_0000_0000_0000);
    assert_eq!(end.mxcsr, MXCSR_DEFAULT | 0x01);
}

#[test]
fn unmasked_simd_exception_is_a_sigfpe() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0xF2, 0x0F, 0x5E, 0xC1], "divsd xmm0, xmm1");
    s.xmm[0] = f64_bits(1.0);
    s.xmm[1] = f64_bits(0.0);
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], f64_bits(f64::INFINITY));
    assert_eq!(end.mxcsr, MXCSR_DEFAULT | 0x04);
    // ZM cleared: the division traps instead (#XM).
    s.mxcsr = MXCSR_DEFAULT & !0x200;
    let out = runner.run(&s, &mem).unwrap();
    let Outcome::Fault { fault, state: end, .. } = out else { panic!("{out:?}") };
    assert_eq!(fault.signal, Signal::Fpe);
    assert_eq!(end.xmm[0], f64_bits(1.0));
    assert_eq!(end.rip, s.rip);
}

#[test]
fn cvttsd2si_of_nan_gives_the_integer_indefinite() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0xF2, 0x48, 0x0F, 0x2C, 0xC0], "cvttsd2si rax, xmm0");
    s.xmm[0] = f64_bits(f64::NAN);
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x8000_0000_0000_0000);
    assert_eq!(end.mxcsr, MXCSR_DEFAULT | 0x01, "IE is set");
    s.xmm[0] = f64_bits(-2.75);
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], (-2i64) as u64);
    assert_eq!(end.mxcsr, MXCSR_DEFAULT | 0x20);
    s.xmm[0] = f64_bits(1e30);
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 0x8000_0000_0000_0000);

    let (mut s, mem) = case(&[0xF2, 0x0F, 0x2C, 0xC0], "cvttsd2si eax, xmm0");
    s.gpr[gpr::RAX] = u64::MAX;
    s.xmm[0] = f64_bits(f64::NAN);
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 0x8000_0000);
}

#[test]
fn pshufd_permutes_dwords() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0x66, 0x0F, 0x70, 0xC1, 0x1B], "pshufd xmm0, xmm1, 0x1b");
    s.xmm[1] = 0x4444_4444_3333_3333_2222_2222_1111_1111;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], 0x1111_1111_2222_2222_3333_3333_4444_4444);
    assert_eq!(end.xmm[1], s.xmm[1]);
}

#[test]
fn vex_128_zeroes_the_upper_ymm_half() {
    let mut runner = skip_without_native!();
    let (mut s, mem) = case(&[0xC5, 0xF0, 0x58, 0xC2], "vaddps xmm0, xmm1, xmm2");
    let ones = u128::from_le_bytes([0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F, 0, 0, 0x80, 0x3F]);
    let twos = u128::from_le_bytes([0, 0, 0, 0x40, 0, 0, 0, 0x40, 0, 0, 0, 0x40, 0, 0, 0, 0x40]);
    s.xmm[1] = ones;
    s.xmm[2] = ones;
    s.ymm_hi = [u128::MAX; 16];
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.xmm[0], twos);
    assert_eq!(end.ymm_hi[0], 0, "VEX.128 zeroes bits 128..=255 of the destination");
    assert_eq!(end.ymm_hi[1..], [u128::MAX; 15]);

    let (mut s, mem) = case(&[0xC5, 0xF4, 0x58, 0xC2], "vaddps ymm0, ymm1, ymm2");
    s.xmm[1] = ones;
    s.xmm[2] = ones;
    s.ymm_hi[1] = ones;
    s.ymm_hi[2] = twos;
    let (end, _) = step(&mut runner, &s, &mem);
    let threes =
        u128::from_le_bytes([0, 0, 0x40, 0x40, 0, 0, 0x40, 0x40, 0, 0, 0x40, 0x40, 0, 0, 0x40, 0x40]);
    assert_eq!(end.ymm(0), (twos, threes));

    let (mut s, mem) = case(&[0xC5, 0xF8, 0x77], "vzeroupper");
    s.xmm = [5; 16];
    s.ymm_hi = [6; 16];
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.xmm, end.ymm_hi), ([5; 16], [0; 16]));
}

#[test]
fn page_faults_report_the_address() {
    let mut runner = skip_without_native!();
    let l = layout();
    let (mut s, mem) = case(&[0x48, 0x8B, 0x03], "mov rax, [rbx]");
    // Unmapped.
    s.gpr[gpr::RBX] = 0x4000_0123;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f, Fault { signal: Signal::Segv, code: SEGV_MAPERR, addr: Some(0x4000_0123) });
    // Straddling the end of the data region: the address is the first unmapped byte.
    s.gpr[gpr::RBX] = l.data + l.data_len - 4;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f.addr, Some(l.data + l.data_len));
    // Non-canonical on both 4-level (48-bit) and 5-level (LA57, 57-bit) paging: #GP, no address.
    s.gpr[gpr::RBX] = 0x0100_0000_0000_0000;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f, Fault { signal: Signal::Segv, code: SI_KERNEL, addr: None });
    // Address zero and the kernel half are unmapped too.
    s.gpr[gpr::RBX] = 0;
    assert_eq!(expect_fault(&mut runner, &s, &mem).addr, Some(0));
    s.gpr[gpr::RBX] = 0xFFFF_FFFF_FF60_0000;
    assert_eq!(expect_fault(&mut runner, &s, &mem).addr, Some(0xFFFF_FFFF_FF60_0000));

    // Writing to the code region (read + execute): protection fault.
    let (mut s, mem) = case(&[0x48, 0x89, 0x03], "mov [rbx], rax");
    s.gpr[gpr::RBX] = l.code + 0x10;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f, Fault { signal: Signal::Segv, code: SEGV_ACCERR, addr: Some(l.code + 0x10) });

    // Executing where nothing is mapped, and executing data.
    let (mut s, mem) = case(&[0x90], "nop");
    s.rip = 0x5000_0000;
    assert_eq!(expect_fault(&mut runner, &s, &mem).addr, Some(0x5000_0000));
    s.rip = l.data;
    let f = expect_fault(&mut runner, &s, &mem);
    assert_eq!(f, Fault { signal: Signal::Segv, code: SEGV_ACCERR, addr: Some(l.data) });
}

#[test]
fn memory_changes_list_only_bytes_that_changed() {
    let mut runner = skip_without_native!();
    let (mut s, mut mem) = case(&[0x48, 0x89, 0x03], "mov [rbx], rax");
    let addr = layout().data_mid() + 3;
    assert!(mem.write(addr, &[0x11; 8]));
    s.gpr[gpr::RBX] = addr;
    s.gpr[gpr::RAX] = 0x1111_2211_1111_3311;
    let out = runner.run(&s, &mem).unwrap();
    assert_eq!(
        out.mem(),
        [
            MemChange { addr: addr + 1, old: 0x11, new: 0x33 },
            MemChange { addr: addr + 5, old: 0x11, new: 0x22 }
        ]
    );
}

#[test]
fn software_interrupts_and_invalid_opcodes_are_faults() {
    let mut runner = skip_without_native!();
    let (s, mem) = case(&[0xCC], "int3");
    let out = runner.run(&s, &mem).unwrap();
    let Outcome::Fault { fault, state: end, .. } = out else { panic!("{out:?}") };
    assert_eq!(fault.signal, Signal::Trap);
    assert_eq!(end.rip, s.rip + 1, "int3 is a trap: RIP is past it");

    let (s, mem) = case(&[0x0F, 0x0B], "ud2");
    assert_eq!(expect_fault(&mut runner, &s, &mem).signal, Signal::Ill);

    // Privileged instructions: #GP.
    let (s, mem) = case(&[0xF4], "hlt");
    assert_eq!(
        expect_fault(&mut runner, &s, &mem),
        Fault { signal: Signal::Segv, code: SI_KERNEL, addr: None }
    );
    let (s, mem) = case(&[0xE4, 0x60], "in al, 0x60");
    assert_eq!(expect_fault(&mut runner, &s, &mem).signal, Signal::Segv);
    // An AVX-512 instruction on a host without AVX-512 is #UD (skip the check where it exists).
    if !host_has(CpuidFeature::AVX512F) {
        let (s, mem) = case(&[0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC1], "vaddps zmm0, zmm0, zmm1");
        assert_eq!(expect_fault(&mut runner, &s, &mem).signal, Signal::Ill);
    }
}

#[test]
fn system_calls_are_blocked() {
    let mut runner = skip_without_native!();
    for (bytes, text) in
        [(&[0x0F, 0x05][..], "syscall"), (&[0xCD, 0x80][..], "int 0x80"), (&[0x0F, 0x34][..], "sysenter")]
    {
        let (mut s, mem) = case(bytes, text);
        s.gpr[gpr::RAX] = 60; // exit(77) if it were let through (also exit in the 32-bit table: 1)
        s.gpr[gpr::RDI] = 77;
        // sysenter reads its sixth argument from the user stack at EBP before the filter runs.
        s.gpr[gpr::RBP] = layout().rsp();
        let out = runner.run(&s, &mem).unwrap();
        let Outcome::Fault { fault, .. } = out else { panic!("{text}: {out:?}") };
        // `sysenter` in 64-bit long mode raises `#UD` (`Signal::Ill`) on AMD CPUs and
        // `Signal::Sys` under seccomp on Intel CPUs.
        let allowed = |sig| sig == Signal::Sys || (text == "sysenter" && sig == Signal::Ill);
        assert!(allowed(fault.signal), "{text}: got {:?}", fault.signal);
        // exit_group through the 32-bit table as well.
        s.gpr[gpr::RAX] = 1;
        s.gpr[gpr::RBX] = 77;
        assert!(runner.run(&s, &mem).unwrap().fault().is_some_and(|f| allowed(f.signal)), "{text}");
    }
    // Jumping to the harness's own syscall instruction only moves RIP: a single step never
    // executes it.
    let (mut s, mem) = case(&[0xFF, 0xE0], "jmp rax");
    s.gpr[gpr::RAX] = fd_testkit::mem::HARNESS_PAGE;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.rip, fd_testkit::mem::HARNESS_PAGE);
    // Starting inside the harness page is refused: it is the one place the filter lets through.
    s.rip = fd_testkit::mem::HARNESS_PAGE;
    assert!(matches!(runner.run(&s, &mem), Err(Error::BadState(_))));
    // sysenter with an unreadable EBP fails before the filter is even consulted (or raises #UD on AMD).
    let (s, mem) = case(&[0x0F, 0x34], "sysenter");
    let signal = runner.run(&s, &mem).unwrap().fault().map(|f| f.signal);
    assert!(matches!(signal, Some(Signal::Segv | Signal::Sys | Signal::Ill)), "{signal:?}");
    // The same child is still in use and still works.
    assert_eq!(runner.spawn_count(), 1);
    let (s, mem) = case(&[0x90], "nop");
    assert!(runner.run(&s, &mem).unwrap().is_stepped());
}

#[test]
fn segment_bases_are_installed_and_reported() {
    let mut runner = skip_without_native!();
    let addr = layout().data_mid();
    let (mut s, mut mem) =
        case(&[0x64, 0x48, 0x8B, 0x04, 0x25, 0x10, 0x00, 0x00, 0x00], "mov rax, fs:[0x10]");
    assert!(mem.write(addr + 0x10, &0x1234_5678u64.to_le_bytes()));
    s.fs_base = addr;
    s.gs_base = 0x7000_0000_0000;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RAX], 0x1234_5678);
    assert_eq!((end.fs_base, end.gs_base), (addr, 0x7000_0000_0000));

    let (mut s, mut mem) = case(&[0x65, 0x48, 0x8B, 0x03], "mov rax, gs:[rbx]");
    assert!(mem.write(addr + 0x20, &0xABCDu64.to_le_bytes()));
    s.gs_base = addr + 0x1020;
    s.gpr[gpr::RBX] = (-0x1000i64) as u64;
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 0xABCD);

    if host_has(CpuidFeature::FSGSBASE) {
        let (mut s, mem) = case(&[0xF3, 0x48, 0x0F, 0xAE, 0xC0], "rdfsbase rax");
        s.fs_base = 0x1234_5000;
        assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 0x1234_5000);
        let (mut s, mem) = case(&[0xF3, 0x48, 0x0F, 0xAE, 0xD8], "wrgsbase rax");
        s.gpr[gpr::RAX] = 0x7654_3000;
        assert_eq!(step(&mut runner, &s, &mem).0.gs_base, 0x7654_3000);
    }

    // A base the kernel would refuse is rejected up front and the runner stays usable.
    let (mut s, mem) = case(&[0x90], "nop");
    s.fs_base = 0xFFFF_8000_0000_0000;
    assert!(matches!(runner.run(&s, &mem), Err(Error::BadState(_))));
    s.fs_base = 0;
    s.mxcsr = 0x1_0000;
    assert!(matches!(runner.run(&s, &mem), Err(Error::BadState(_))));
    s.mxcsr = MXCSR_DEFAULT;
    assert!(runner.run(&s, &mem).unwrap().is_stepped());
    assert_eq!(runner.spawn_count(), 1);
}

#[test]
fn flag_instructions() {
    let mut runner = skip_without_native!();
    let (s, mem) = case(&[0xFD], "std");
    assert_eq!(step(&mut runner, &s, &mem).0.rflags, DF);
    let (mut s, mem) = case(&[0xFC], "cld");
    s.rflags = flag::ALL;
    assert_eq!(step(&mut runner, &s, &mem).0.rflags, flag::STATUS);
    let (mut s, mem) = case(&[0x9F], "lahf");
    s.rflags = SF | ZF | AF | PF | CF | OF;
    // AH = SF:ZF:0:AF:0:PF:1:CF
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 0xD7 << 8);
    let (mut s, mem) = case(&[0x9E], "sahf");
    s.gpr[gpr::RAX] = 0xFF00;
    s.rflags = OF;
    assert_eq!(step(&mut runner, &s, &mem).0.rflags, SF | ZF | AF | PF | CF | OF);
}

#[test]
fn pushfq_and_popfq() {
    let mut runner = skip_without_native!();
    let rsp = layout().rsp();
    let (mut s, mem) = case(&[0x9C], "pushfq");
    s.rflags = CF | ZF | DF;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RSP], rsp - 8);
    let pushed = after.read_u64(rsp - 8).unwrap();
    assert_eq!(pushed & flag::ALL, CF | ZF | DF);
    // Outside the modelled flags the image holds bit 1 (always set) and IF, as in normal
    // execution: the harness hides the TF it sets for the single step.
    assert_eq!(pushed & !flag::ALL, 0x202);

    // The 16-bit form stores the low word only.
    let (mut s, mem) = case(&[0x66, 0x9C], "pushf");
    s.rflags = OF | SF;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RSP], rsp - 2);
    assert_eq!(after.read(rsp - 2, 2), Some(&[0x82, 0x0A][..]));

    let (s, mut mem) = case(&[0x9D], "popfq");
    assert!(mem.write(rsp, &(SF | OF | PF | AF).to_le_bytes()));
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.rflags, end.gpr[gpr::RSP]), (SF | OF | PF | AF, rsp + 8));
    // Popping an image with TF, AC, ID and NT set does not disturb the harness or later runs.
    assert!(mem.write(rsp, &0x0024_4100u64.to_le_bytes()));
    assert_eq!(step(&mut runner, &s, &mem).0.rflags, 0);
    let (s, mem) = case(&[0x9C], "pushfq");
    let (_, after) = step(&mut runner, &s, &mem);
    assert_eq!(after.read_u64(rsp - 8), Some(0x202));
}

#[test]
fn bit_instructions() {
    let mut runner = skip_without_native!();
    // bsf with a zero source: ZF set, destination unchanged (documented by AMD, observed on Intel).
    let (mut s, mem) = case(&[0x48, 0x0F, 0xBC, 0xC3], "bsf rax, rbx");
    s.gpr[gpr::RAX] = 0x1234;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RAX], end.rflags & ZF), (0x1234, ZF));
    s.gpr[gpr::RBX] = 0x50;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RAX], end.rflags & ZF), (4, 0));

    // bt with a register offset into memory addresses the bit string: bit 67 is bit 3 of byte 8.
    let (mut s, mut mem) = case(&[0x48, 0x0F, 0xA3, 0x03], "bt [rbx], rax");
    let addr = layout().data_mid();
    assert!(mem.write(addr + 8, &[0x08]));
    assert!(mem.write(addr - 1, &[0x80]));
    s.gpr[gpr::RBX] = addr;
    s.gpr[gpr::RAX] = 67;
    assert_eq!(step(&mut runner, &s, &mem).0.rflags & CF, CF);
    s.gpr[gpr::RAX] = 66;
    assert_eq!(step(&mut runner, &s, &mem).0.rflags & CF, 0);
    s.gpr[gpr::RAX] = (-1i64) as u64;
    assert_eq!(step(&mut runner, &s, &mem).0.rflags & CF, CF);

    if host_has(CpuidFeature::POPCNT) {
        let (mut s, mem) = case(&[0xF3, 0x48, 0x0F, 0xB8, 0xC3], "popcnt rax, rbx");
        s.gpr[gpr::RBX] = 0xF0F0;
        s.rflags = flag::STATUS;
        let (end, _) = step(&mut runner, &s, &mem);
        assert_eq!((end.gpr[gpr::RAX], end.rflags), (8, 0));
    }
    if host_has(CpuidFeature::BMI1) {
        let (mut s, mem) = case(&[0xF3, 0x48, 0x0F, 0xBC, 0xC3], "tzcnt rax, rbx");
        let (end, _) = step(&mut runner, &s, &mem);
        assert_eq!((end.gpr[gpr::RAX], end.rflags & (CF | ZF)), (64, CF));
        s.gpr[gpr::RBX] = 1;
        let (end, _) = step(&mut runner, &s, &mem);
        assert_eq!((end.gpr[gpr::RAX], end.rflags & (CF | ZF)), (0, ZF));
    }
}

#[test]
fn xchg_lea_and_high_byte_registers() {
    let mut runner = skip_without_native!();
    let (mut s, mut mem) = case(&[0x48, 0x87, 0x03], "xchg [rbx], rax");
    let addr = layout().data_mid();
    assert!(mem.write(addr, &1u64.to_le_bytes()));
    s.gpr[gpr::RBX] = addr;
    s.gpr[gpr::RAX] = 2;
    let (end, after) = step(&mut runner, &s, &mem);
    assert_eq!((end.gpr[gpr::RAX], after.read_u64(addr)), (1, Some(2)));

    let (mut s, mem) = case(&[0x4A, 0x8D, 0x44, 0xA3, 0x80], "lea rax, [rbx+r12*4-0x80]");
    s.gpr[gpr::RBX] = 0x1000;
    s.gpr[gpr::R12] = 0x10;
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 0x1000 + 0x40 - 0x80);

    // 32-bit address size: the effective address is truncated to 32 bits.
    let (mut s, mem) = case(&[0x67, 0x48, 0x8D, 0x04, 0x0B], "lea rax, [ebx+ecx]");
    s.gpr[gpr::RBX] = 0xFFFF_FFFF;
    s.gpr[gpr::RCX] = 2;
    assert_eq!(step(&mut runner, &s, &mem).0.gpr[gpr::RAX], 1);

    let (mut s, mem) = case(&[0x00, 0xE7], "add bh, ah");
    s.gpr[gpr::RAX] = 0x7F00;
    s.gpr[gpr::RBX] = 0xFFFF_FFFF_FFFF_01FF;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.gpr[gpr::RBX], 0xFFFF_FFFF_FFFF_80FF);
    assert_eq!(end.rflags, OF | SF | AF);
}

#[test]
fn x87_and_mmx_state_is_visible() {
    let mut runner = skip_without_native!();
    let (s, mem) = case(&[0xD9, 0xE8], "fld1");
    let (end, _) = step(&mut runner, &s, &mem);
    // TOP becomes 7; ST(0) = 1.0 = significand 0x8000000000000000, exponent 0x3fff.
    assert_eq!(end.x87.top(), 7);
    assert_eq!(end.x87.st[0], [0, 0, 0, 0, 0, 0, 0, 0x80, 0xFF, 0x3F]);
    assert_eq!(end.x87.ftw, 0x80, "physical register 7 is in use");

    // faddp on an empty stack: stack fault (IE + SF), masked, gives the default NaN.
    let (s, mem) = case(&[0xDE, 0xC1], "faddp");
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.x87.fsw & 0x41, 0x41);

    // An MMX write sets the significand, the exponent to all ones, TOP to 0 and all tags valid.
    let (mut s, mem) = case(&[0x48, 0x0F, 0x6E, 0xD0], "movq mm2, rax");
    s.gpr[gpr::RAX] = 0x0123_4567_89AB_CDEF;
    s.x87.fsw = 5 << 11;
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.x87.mm(2), 0x0123_4567_89AB_CDEF);
    assert_eq!((end.x87.top(), end.x87.ftw), (0, 0xFF));
    assert_eq!(end.x87.st[2][8..], [0xFF, 0xFF]);

    let (mut s, mem) = case(&[0x0F, 0xFC, 0xC1], "paddb mm0, mm1");
    s.x87.set_mm(0, 0x00FF_7F80_0102_0304);
    s.x87.set_mm(1, 0x0101_0101_0101_0101);
    let (end, _) = step(&mut runner, &s, &mem);
    assert_eq!(end.x87.mm(0), 0x0100_8081_0203_0405);
}

#[test]
fn regions_can_change_between_runs() {
    let mut runner = skip_without_native!();
    let bytes = [0x48, 0x8B, 0x03]; // mov rax, [rbx]
    for (i, base) in [0x1_0000u64, 0x7000_0000, 0x7FFF_FFFF_E000, 0x1_0000].into_iter().enumerate() {
        let mut mem = Memory::new();
        mem.map(0x4000_0000, 0x1000, Perm::Rx).unwrap();
        mem.map(base, 0x1000, Perm::R).unwrap();
        assert!(mem.write(0x4000_0000, &bytes));
        assert!(mem.write(base + 0xFF8, &(i as u64 + 100).to_le_bytes()));
        let mut s = CpuState { rip: 0x4000_0000, ..CpuState::default() };
        s.gpr[gpr::RBX] = base + 0xFF8;
        let (end, _) = step(&mut runner, &s, &mem);
        assert_eq!(end.gpr[gpr::RAX], i as u64 + 100);
        // The previous layout is gone (ignore the immutable kernel `[vsyscall]` mapping).
        let maps = runner.child_maps().unwrap();
        let user_maps = maps.lines().filter(|l| !l.contains("[vsyscall]")).count();
        assert_eq!(user_maps, 3, "{maps}");
    }
    // A writable + executable region may modify the instruction that follows.
    let mut mem = Memory::new();
    mem.map(0x4000_0000, 0x2000, Perm::Rwx).unwrap();
    assert!(mem.write(0x4000_0000, &[0xC6, 0x05, 0x00, 0x00, 0x00, 0x00, 0x90])); // mov byte [rip+0], 0x90
    let s = CpuState { rip: 0x4000_0000, ..CpuState::default() };
    let out = runner.run(&s, &mem).unwrap();
    assert_eq!(out.mem(), [MemChange { addr: 0x4000_0007, old: 0, new: 0x90 }]);

    // More memory than the arena holds is refused without disturbing the runner.
    let mut big = Memory::new();
    big.map(0x1_0000_0000, 65 << 20, Perm::Rw).unwrap();
    assert!(matches!(runner.run(&s, &big), Err(Error::TooMuchMemory { .. })));
    assert!(runner.run(&s, &mem).unwrap().is_stepped());
    assert_eq!(runner.spawn_count(), 1);
}

#[test]
fn the_child_can_reach_nothing_but_the_regions() {
    let mut runner = skip_without_native!();
    let (s, mem) = case(&[0x90], "nop");
    runner.run(&s, &mem).unwrap();
    let maps = runner.child_maps().unwrap();
    let ranges: Vec<&str> =
        maps.lines().filter(|l| !l.contains("[vsyscall]")).filter_map(|l| l.split(' ').next()).collect();
    assert_eq!(
        ranges,
        ["10000000-10001000", "20000000-20004000", "30000000-30002000", "600000000000-600000001000"],
        "{maps}"
    );
}

#[test]
fn results_are_deterministic_across_runs_and_children() {
    let mut runner = skip_without_native!();
    let l = layout();
    let programs: [&[u8]; 6] = [
        &[0x48, 0x0F, 0xAF, 0xC3], // imul rax, rbx
        &[0x48, 0xF7, 0xF3],       // div rbx
        &[0x48, 0x01, 0x03],       // add [rbx], rax
        &[0xF2, 0x0F, 0x59, 0xC1], // mulsd xmm0, xmm1
        &[0xC5, 0xF5, 0xFE, 0xC2], // vpaddd ymm0, ymm1, ymm2
        &[0x48, 0xD3, 0xD0],       // rcl rax, cl
    ];
    let run_all = |runner: &mut NativeRunner| -> Vec<Outcome> {
        let mut rng = Rng::new(0xD5);
        let mut out = Vec::new();
        for i in 0..300 {
            let bytes = programs[i % programs.len()];
            let mut mem = l.memory(bytes);
            rng.fill(mem.slice_mut(l.data, l.data_len as usize).unwrap());
            let mut s = CpuState { rip: l.rip(), ..CpuState::default() };
            for r in &mut s.gpr {
                *r = rng.next_u64() >> rng.below(64);
            }
            s.gpr[gpr::RSP] = l.rsp();
            s.gpr[gpr::RBX] = if i % 3 == 2 { l.data_mid() + rng.below(64) } else { s.gpr[gpr::RBX] };
            s.rflags = rng.next_u64() & flag::ALL;
            for x in s.xmm.iter_mut().chain(&mut s.ymm_hi) {
                *x = rng.next_u128();
            }
            out.push(runner.run(&s, &mem).unwrap());
        }
        out
    };
    let first = run_all(&mut runner);
    let second = run_all(&mut runner);
    assert_eq!(runner.spawn_count(), 1);
    runner.respawn();
    let third = run_all(&mut runner);
    assert_eq!(runner.spawn_count(), 2);
    assert!(first == second, "same child, same inputs, different results");
    assert!(first == third, "a fresh child gives different results");
    assert!(first.iter().any(|o| o.fault().is_some()) && first.iter().any(Outcome::is_stepped));
    let mut other = NativeRunner::new().unwrap();
    assert!(first == run_all(&mut other), "another runner gives different results");
}

#[test]
fn several_runners_on_several_threads() {
    if !NativeRunner::supported() {
        eprintln!("skipped: native execution needs an x86-64 Linux host");
        return;
    }
    let handles: Vec<_> = (0..4u64)
        .map(|t| {
            std::thread::spawn(move || {
                let mut runner = NativeRunner::new().unwrap();
                let (mut s, mem) = case(&[0x48, 0x01, 0xD8], "add rax, rbx");
                for i in 0..500 {
                    s.gpr[gpr::RAX] = i;
                    s.gpr[gpr::RBX] = t;
                    assert_eq!(runner.run(&s, &mem).unwrap().state().gpr[gpr::RAX], i + t);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}
