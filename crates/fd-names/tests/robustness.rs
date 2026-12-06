//! Malformed names: deterministic mutants of valid names of every scheme, and names built to
//! explode (deep nesting, substitution chains, long packs). Each one is demangled within a time
//! bound and a heap bound, on a thread with a 1 MiB stack (deep recursion must be refused, not
//! overflow); the forms it gives are bounded and every identifier is a C identifier.
//!
//! `FD_NAMES_MUTATIONS=N` sets the number of mutants (default 40,000).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fd_names::{Demangler, Format};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards to the system allocator, only counting the bytes.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(now, Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const SEEDS: &[&str] = &[
    "_ZNK4Rect4areaEv",
    "_ZNSt3mapIiSt6vectorIPKcSaIS2_EESt4lessIiESaISt4pairIKiS4_EEE2atERS8_",
    "_ZZ1fvENKUlRKT_E_clIiEEDaS2_",
    "_Z1fPFviEPA10_iM1AFivEM1Ai",
    "_ZN1AcvT_IiEEv",
    "_Z1fIiEDTplfp_fp_ET_",
    "_ZTCN10__cxxabiv117__class_type_infoE0_NS_16__shim_type_infoE",
    "_ZThn16_N7Derived1fEv",
    "_ZTv0_n24_N7DerivedD1Ev",
    "_ZNSt4pairIKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEN4node8builtins13BuiltinSourceEEC1IRA24_KcS9_EEOT_OT0_",
    "_ZN2v88internal8compiler14GraphAssembler10BranchImplIJNS0_5TNodeINS0_6ObjectEEEEEEvNS1_15BranchSemanticsEPNS1_4NodeEPNS1_19GraphAssemblerLabelIXsZT_EEESC_NS0_10BranchHintEDpT_",
    "_ZSteqIcEN9__gnu_cxx11__enable_ifIXsrSt9__is_charIT_E7__valueEbE6__typeERKNSt7__cxx1112basic_stringIS3_St11char_traitsIS3_ESaIS3_EEESE_.isra.0",
    "_ZZN4node11Environment11CloseHandleI11uv_handle_sZZNS0_18ClosePerEnvHandlesEvENKUlPS2_E_clES3_EUlS3_E_EEvPT_T0_ENUlS3_E_4_FUNES3_",
    "_ZN4node10StreamBase8JSMethodIXadL_ZNS0_6WritevERKN2v820FunctionCallbackInfoINS2_5ValueEEEEEEEvS7_",
    "?Get@?$Pool@UStation@@$0BAA@@@QEAAPEAUStation@@I@Z",
    "??_GWindow@@UEAAPEAXI@Z",
    "?x@?1??f@@YAXXZ@4HA",
    "_RINvCshNomWfStjau_1r5totalNtB2_4RectEB2_",
    "_RNCNvCsgStHSCytQ6I_7mycrate4main0B3_",
    "_ZN4core3fmt5write17h0123456789abcdefE",
    "_$s10Foundation13URLComponentsV3url23resolvingAgainstBaseURLACSgAA0G0Vh_SbtcfC",
    "_$s7SwiftUI12_FrameLayoutV5width6height9alignmentAC12CoreGraphics7CGFloatVSg_AjA9AlignmentVtcfC",
    "_$s7SwiftUI13withAnimationyxAA0D0VSg_xyKXEtKlF",
    "_$s7SwiftUI14EnvironmentKeyP12_valuesEqualySb5ValueQz_AFtFZTq",
    "_$sScA15unownedExecutorScevgTj",
    "_$s9SwiftData6SchemaC7VersionVyAESi_S2itcfC",
    "_TtC10Calculator11AppDelegate",
];

/// xorshift64: the same mutants on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const ALPHABET: &[u8] = b"_ZNSEIJLTDCKVRPOFAXYMGHUQWBdtlpvicsjmyx0123456789?@$abcfghknoqruwz.";

fn mutate(rng: &mut Rng) -> String {
    let mut s: Vec<u8> = SEEDS[rng.below(SEEDS.len())].as_bytes().to_vec();
    for _ in 0..1 + rng.below(4) {
        if s.is_empty() {
            s.push(b'_');
        }
        let i = rng.below(s.len());
        match rng.below(6) {
            0 => s[i] = ALPHABET[rng.below(ALPHABET.len())],
            1 => s.insert(i, ALPHABET[rng.below(ALPHABET.len())]),
            2 => s.truncate(i),
            3 => {
                // Repeat a piece: nesting and substitution bombs.
                let end = (i + 1 + rng.below(6)).min(s.len());
                let piece = s[i..end].to_vec();
                for _ in 0..1 + rng.below(80) {
                    s.splice(end..end, piece.iter().copied());
                }
            }
            4 => {
                s.remove(i);
            }
            _ => {
                let other = SEEDS[rng.below(SEEDS.len())].as_bytes();
                let a = rng.below(other.len());
                let b = (a + rng.below(16)).min(other.len());
                s.splice(i..i, other[a..b].iter().copied());
            }
        }
    }
    String::from_utf8_lossy(&s).into_owned()
}

fn bombs() -> Vec<String> {
    let mut v = Vec::new();
    for n in [10, 100, 1_000, 5_000] {
        for piece in
            ["I", "S_", "N1a", "Z1f", "PF", "Dp", "S0_", "PS_", "A1_", "IT_", "J", "L", "X", "cl", "?$A@"]
        {
            v.push(format!("_Z1f{}", piece.repeat(n)));
            v.push(format!("_ZN1aI{}EE", piece.repeat(n)));
        }
        v.push(format!("_Z1fIJ{}EEvv", "S_S_".repeat(n)));
        v.push(format!("?f@@YA{}XZ", "PEA".repeat(n)));
        v.push(format!("_RNv{}3foo", "B_".repeat(n)));
    }
    // Each parameter refers to the pair made of the previous one twice.
    let mut chain = String::from("_Z1fSt4pairIiiE");
    for k in 1..200usize {
        chain.push_str(&format!("St4pairIS{0}_S{0}_E", to_base36(2 * k - 2)));
    }
    v.push(chain);
    v
}

fn to_base36(mut n: usize) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut digits = Vec::new();
    loop {
        digits.push(DIGITS[n % 36]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

fn is_identifier(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c == b'_' || c.is_ascii_alphabetic())
        && b.all(|c| c == b'_' || c.is_ascii_alphanumeric())
}

#[test]
fn malformed_names_are_bounded() {
    let count: usize =
        std::env::var("FD_NAMES_MUTATIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(40_000);
    let worker = std::thread::Builder::new().stack_size(1 << 20).spawn(move || {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut names = bombs();
        names.extend((0..count).map(|_| mutate(&mut rng)));
        let mut d = Demangler::new();
        // Grow the buffers first: the heap bound is about one name, not the buffers.
        for name in names.iter().take(64) {
            d.demangle(name, Format::Elf);
        }
        let (mut worst_time, mut worst_heap) = (Duration::ZERO, 0usize);
        let mut demangled = 0;
        for name in &names {
            for format in [Format::Elf, Format::Pe] {
                if std::env::var("FD_NAMES_TRACE").is_ok() {
                    eprintln!("{format:?} {}", &name[..name.len().min(60)]);
                }
                let base = CURRENT.load(Ordering::Relaxed);
                PEAK.store(base, Ordering::Relaxed);
                let clock = Instant::now();
                let n = d.demangle(name, format);
                let time = clock.elapsed();
                let heap = PEAK.load(Ordering::Relaxed).saturating_sub(base);
                assert!(is_identifier(n.ident), "{name:?}: identifier {:?}", n.ident);
                assert!(n.full.len() <= name.len().max(4096 + 3), "{name:?}: {} bytes", n.full.len());
                assert!(n.short.len() <= name.len().max(1024 + 3), "{name:?}");
                demangled += usize::from(n.scheme != fd_names::Scheme::Plain);
                assert!(time < Duration::from_millis(50), "{name:?}: {time:?}");
                assert!(heap < 8 << 20, "{name:?}: {heap} bytes");
                worst_time = worst_time.max(time);
                worst_heap = worst_heap.max(heap);
            }
            let _ = d.rtti_class(name.as_bytes());
        }
        println!(
            "{} names ({} demangled in some format): worst {worst_time:?}, worst heap growth {worst_heap} bytes",
            names.len(),
            demangled
        );
    });
    match worker.map(|w| w.join()) {
        Ok(Ok(())) => {}
        Ok(Err(panic)) => std::panic::resume_unwind(panic),
        Err(e) => panic!("cannot start the thread: {e}"),
    }
}
