//! `eval` on float ops against Rust's IEEE-754 arithmetic, the documented NaN rules, and (on an
//! x86-64 host) what the CPU's SSE instructions produce.

#[cfg(target_arch = "x86_64")]
use std::hint::black_box;

use fd_ir::{FToIMode, FloatCC, MinMaxKind, Op, RoundMode, Sub, Ty, Value, eval, eval_small};

const F32_QNAN: u32 = 0x7fc0_0000;
const F32_DEFAULT_NAN: u32 = 0xffc0_0000;
const F32_SNAN: u32 = 0x7f80_0001;
const F32_NEG_QNAN_PAYLOAD: u32 = 0xffc1_2345;
const F32_SNAN_PAYLOAD: u32 = 0x7fa0_0f0f;
const F64_QNAN: u64 = 0x7ff8_0000_0000_0000;
const F64_DEFAULT_NAN: u64 = 0xfff8_0000_0000_0000;
const F64_SNAN: u64 = 0x7ff0_0000_0000_0001;
const F64_NEG_QNAN_PAYLOAD: u64 = 0xfff8_0000_1234_5678;
const F64_SNAN_PAYLOAD: u64 = 0x7ff4_0000_0000_beef;

fn f32_values() -> Vec<u32> {
    let floats = [
        0.0f32,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        1.5,
        2.5,
        -2.5,
        3.0,
        0.1,
        1e10,
        -1e10,
        1e-10,
        16_777_216.0,
        16_777_217.0,
        2_147_483_648.0,
        -2_147_483_648.0,
        2_147_483_520.0,
        4_294_967_296.0,
        9.223_372e18,
        -9.223_372e18,
        1.8446744e19,
        f32::MAX,
        f32::MIN,
        f32::MIN_POSITIVE,
        f32::EPSILON,
        f32::INFINITY,
        f32::NEG_INFINITY,
        0.499_999_97,
        127.5,
        -128.5,
        255.5,
        65535.5,
        4_294_967_040.0,
    ];
    let mut bits: Vec<u32> = floats.iter().map(|f| f.to_bits()).collect();
    bits.extend([1, 0x8000_0001, 0x007f_ffff]); // subnormals
    bits.extend([F32_QNAN, F32_DEFAULT_NAN, F32_SNAN, F32_NEG_QNAN_PAYLOAD, F32_SNAN_PAYLOAD]);
    bits
}

fn f64_values() -> Vec<u64> {
    let floats = [
        0.0f64,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        1.5,
        2.5,
        -2.5,
        3.0,
        0.1,
        1e100,
        -1e100,
        1e-100,
        9_007_199_254_740_992.0,
        9_007_199_254_740_993.0,
        2_147_483_648.0,
        -2_147_483_648.0,
        2_147_483_647.5,
        -2_147_483_648.5,
        4_294_967_295.5,
        4_294_967_296.0,
        9.223_372_036_854_776e18,
        -9.223_372_036_854_776e18,
        1.844_674_407_370_955_2e19,
        9_223_372_036_854_774_784.0,
        f64::MAX,
        f64::MIN,
        f64::MIN_POSITIVE,
        f64::EPSILON,
        f64::INFINITY,
        f64::NEG_INFINITY,
        0.499_999_999_999_999_94,
        127.5,
        -128.5,
        255.5,
        65535.5,
        1e40,
        3.4028235677973366e38,
    ];
    let mut bits: Vec<u64> = floats.iter().map(|f| f.to_bits()).collect();
    bits.extend([1, 0x8000_0000_0000_0001, 0x000f_ffff_ffff_ffff]);
    bits.extend([F64_QNAN, F64_DEFAULT_NAN, F64_SNAN, F64_NEG_QNAN_PAYLOAD, F64_SNAN_PAYLOAD]);
    bits
}

fn is_nan32(bits: u32) -> bool {
    f32::from_bits(bits).is_nan()
}

fn is_nan64(bits: u64) -> bool {
    f64::from_bits(bits).is_nan()
}

/// Evaluates through both entry points and checks they agree.
fn ev(op: Op, kind: u8, result: Ty, args: &[(u64, Ty)]) -> u64 {
    let values: Vec<Value> = args.iter().map(|&(bits, ty)| Value::new(ty, bits)).collect();
    let general = eval(op, Sub::kind_only(kind), result, 0, &values, &[]).unwrap();
    let get = |i: usize| args.get(i).map_or((0, Ty::I1), |&a| a);
    let small =
        eval_small(op, Sub::kind_only(kind), result, 0, get(0).0, get(1).0, get(2).0, get(0).1, get(1).1)
            .unwrap();
    assert_eq!(general, Value::new(result, small), "{op:?}");
    small
}

fn bin32(op: Op, a: u32, b: u32) -> u32 {
    ev(op, 0, Ty::I32, &[(a.into(), Ty::I32), (b.into(), Ty::I32)]) as u32
}

fn bin64(op: Op, a: u64, b: u64) -> u64 {
    ev(op, 0, Ty::I64, &[(a, Ty::I64), (b, Ty::I64)])
}

#[test]
fn arithmetic_matches_ieee_and_the_nan_rules() {
    for &a in &f32_values() {
        for &b in &f32_values() {
            let (x, y) = (f32::from_bits(a), f32::from_bits(b));
            for (op, exact) in [(Op::FAdd, x + y), (Op::FSub, x - y), (Op::FMul, x * y), (Op::FDiv, x / y)] {
                let got = bin32(op, a, b);
                // The documented rule: first NaN operand quieted, else the default NaN for an
                // invalid operation, else the IEEE result.
                let expected = if is_nan32(a) {
                    a | 0x0040_0000
                } else if is_nan32(b) {
                    b | 0x0040_0000
                } else if exact.is_nan() {
                    F32_DEFAULT_NAN
                } else {
                    exact.to_bits()
                };
                assert_eq!(got, expected, "{op:?} {a:#x} {b:#x}");
            }
        }
    }
    for &a in &f64_values() {
        for &b in &f64_values() {
            let (x, y) = (f64::from_bits(a), f64::from_bits(b));
            for (op, exact) in [(Op::FAdd, x + y), (Op::FSub, x - y), (Op::FMul, x * y), (Op::FDiv, x / y)] {
                let expected = if is_nan64(a) {
                    a | 0x0008_0000_0000_0000
                } else if is_nan64(b) {
                    b | 0x0008_0000_0000_0000
                } else if exact.is_nan() {
                    F64_DEFAULT_NAN
                } else {
                    exact.to_bits()
                };
                assert_eq!(bin64(op, a, b), expected, "{op:?} {a:#x} {b:#x}");
            }
        }
    }
    // Spot checks of the invalid operations.
    let inf = f32::INFINITY.to_bits();
    assert_eq!(bin32(Op::FSub, inf, inf), F32_DEFAULT_NAN);
    assert_eq!(bin32(Op::FMul, inf, 0), F32_DEFAULT_NAN);
    assert_eq!(bin32(Op::FDiv, 0, 0), F32_DEFAULT_NAN);
    assert_eq!(bin32(Op::FDiv, 1.0f32.to_bits(), 0), inf);
    assert_eq!(bin32(Op::FAdd, F32_SNAN, F32_NEG_QNAN_PAYLOAD), F32_SNAN | 0x0040_0000);
    assert_eq!(bin32(Op::FAdd, 1.0f32.to_bits(), F32_SNAN_PAYLOAD), F32_SNAN_PAYLOAD | 0x0040_0000);
}

/// On an x86-64 host Rust's float arithmetic is the SSE instruction, so with at most one NaN
/// operand (no operand-order question) the CPU's own result is the reference, NaN bits included.
#[cfg(target_arch = "x86_64")]
#[test]
fn arithmetic_matches_the_host_cpu() {
    for &a in &f32_values() {
        for &b in &f32_values() {
            if is_nan32(a) && is_nan32(b) {
                continue;
            }
            let (x, y) = (black_box(f32::from_bits(a)), black_box(f32::from_bits(b)));
            assert_eq!(bin32(Op::FAdd, a, b), black_box(x + y).to_bits(), "fadd {a:#x} {b:#x}");
            assert_eq!(bin32(Op::FSub, a, b), black_box(x - y).to_bits(), "fsub {a:#x} {b:#x}");
            assert_eq!(bin32(Op::FMul, a, b), black_box(x * y).to_bits(), "fmul {a:#x} {b:#x}");
            assert_eq!(bin32(Op::FDiv, a, b), black_box(x / y).to_bits(), "fdiv {a:#x} {b:#x}");
        }
        let x = black_box(f32::from_bits(a));
        assert_eq!(
            ev(Op::FSqrt, 0, Ty::I32, &[(a.into(), Ty::I32)]) as u32,
            black_box(x.sqrt()).to_bits(),
            "fsqrt {a:#x}"
        );
        assert_eq!(
            ev(Op::FConvert, 0, Ty::I64, &[(a.into(), Ty::I32)]),
            black_box(x as f64).to_bits(),
            "fconvert {a:#x}"
        );
    }
    for &a in &f64_values() {
        for &b in &f64_values() {
            if is_nan64(a) && is_nan64(b) {
                continue;
            }
            let (x, y) = (black_box(f64::from_bits(a)), black_box(f64::from_bits(b)));
            assert_eq!(bin64(Op::FAdd, a, b), black_box(x + y).to_bits(), "fadd {a:#x} {b:#x}");
            assert_eq!(bin64(Op::FSub, a, b), black_box(x - y).to_bits(), "fsub {a:#x} {b:#x}");
            assert_eq!(bin64(Op::FMul, a, b), black_box(x * y).to_bits(), "fmul {a:#x} {b:#x}");
            assert_eq!(bin64(Op::FDiv, a, b), black_box(x / y).to_bits(), "fdiv {a:#x} {b:#x}");
        }
        let x = black_box(f64::from_bits(a));
        assert_eq!(ev(Op::FSqrt, 0, Ty::I64, &[(a, Ty::I64)]), black_box(x.sqrt()).to_bits(), "fsqrt {a:#x}");
        let narrowed = ev(Op::FConvert, 0, Ty::I32, &[(a, Ty::I64)]) as u32;
        assert_eq!(narrowed, black_box(x as f32).to_bits(), "fconvert {a:#x}");
    }
}

#[test]
fn sqrt_neg_abs() {
    for &a in &f32_values() {
        let x = f32::from_bits(a);
        let got = ev(Op::FSqrt, 0, Ty::I32, &[(a.into(), Ty::I32)]) as u32;
        let expected = if x.is_nan() {
            a | 0x0040_0000
        } else if x < 0.0 {
            F32_DEFAULT_NAN
        } else {
            x.sqrt().to_bits()
        };
        assert_eq!(got, expected, "fsqrt {a:#x}");
        // Sign operations are bit operations: NaNs are not quieted.
        assert_eq!(ev(Op::FNeg, 0, Ty::I32, &[(a.into(), Ty::I32)]) as u32, a ^ 0x8000_0000);
        assert_eq!(ev(Op::FAbs, 0, Ty::I32, &[(a.into(), Ty::I32)]) as u32, a & 0x7fff_ffff);
    }
    for &a in &f64_values() {
        let x = f64::from_bits(a);
        let got = ev(Op::FSqrt, 0, Ty::I64, &[(a, Ty::I64)]);
        let expected = if x.is_nan() {
            a | 0x0008_0000_0000_0000
        } else if x < 0.0 {
            F64_DEFAULT_NAN
        } else {
            x.sqrt().to_bits()
        };
        assert_eq!(got, expected, "fsqrt {a:#x}");
        assert_eq!(ev(Op::FNeg, 0, Ty::I64, &[(a, Ty::I64)]), a ^ (1 << 63));
        assert_eq!(ev(Op::FAbs, 0, Ty::I64, &[(a, Ty::I64)]), a & !(1 << 63));
    }
    assert_eq!(
        ev(Op::FSqrt, 0, Ty::I32, &[((-0.0f32).to_bits().into(), Ty::I32)]) as u32,
        (-0.0f32).to_bits()
    );
}

#[test]
fn min_max_variants() {
    let run32 = |op, kind: MinMaxKind, a: u32, b: u32| {
        ev(op, kind as u8, Ty::I32, &[(a.into(), Ty::I32), (b.into(), Ty::I32)]) as u32
    };
    let run64 =
        |op, kind: MinMaxKind, a: u64, b: u64| ev(op, kind as u8, Ty::I64, &[(a, Ty::I64), (b, Ty::I64)]);
    for &a in &f32_values() {
        for &b in &f32_values() {
            let (x, y) = (f32::from_bits(a), f32::from_bits(b));
            // x86: the second operand unless the comparison picks the first; nothing is quieted.
            assert_eq!(
                run32(Op::FMin, MinMaxKind::X86, a, b),
                if x < y { a } else { b },
                "x86 min {a:#x} {b:#x}"
            );
            assert_eq!(
                run32(Op::FMax, MinMaxKind::X86, a, b),
                if x > y { a } else { b },
                "x86 max {a:#x} {b:#x}"
            );
            for (op, is_min) in [(Op::FMin, true), (Op::FMax, false)] {
                let ieee = run32(op, MinMaxKind::Ieee, a, b);
                let num = run32(op, MinMaxKind::Num, a, b);
                let signaling = |v: u32| is_nan32(v) && v & 0x0040_0000 == 0;
                if x.is_nan() || y.is_nan() {
                    // A signalling NaN wins over a quiet one, the first operand over the second.
                    let chosen = if signaling(a) || (x.is_nan() && !signaling(b)) { a } else { b };
                    assert_eq!(ieee, chosen | 0x0040_0000, "ieee {a:#x} {b:#x}");
                    let one_quiet = x.is_nan() != y.is_nan() && !signaling(a) && !signaling(b);
                    let expected =
                        if one_quiet { if x.is_nan() { b } else { a } } else { chosen | 0x0040_0000 };
                    assert_eq!(num, expected, "num {a:#x} {b:#x}");
                } else {
                    // Total order on non-NaNs with -0 < +0.
                    let key = |v: u32| if v >> 31 == 1 { -((v & 0x7fff_ffff) as i64) - 1 } else { v as i64 };
                    let first = if is_min { key(a) <= key(b) } else { key(a) >= key(b) };
                    assert_eq!(ieee, if first { a } else { b }, "ieee {a:#x} {b:#x}");
                    assert_eq!(num, ieee);
                }
            }
        }
    }
    let (pz, nz) = (0.0f64.to_bits(), (-0.0f64).to_bits());
    assert_eq!(run64(Op::FMin, MinMaxKind::X86, pz, nz), nz);
    assert_eq!(run64(Op::FMin, MinMaxKind::X86, nz, pz), pz);
    assert_eq!(run64(Op::FMin, MinMaxKind::Ieee, pz, nz), nz);
    assert_eq!(run64(Op::FMin, MinMaxKind::Ieee, nz, pz), nz);
    assert_eq!(run64(Op::FMax, MinMaxKind::Ieee, nz, pz), pz);
    assert_eq!(run64(Op::FMax, MinMaxKind::Num, pz, nz), pz);
    let one = 1.0f64.to_bits();
    assert_eq!(run64(Op::FMin, MinMaxKind::X86, F64_QNAN, one), one);
    assert_eq!(run64(Op::FMin, MinMaxKind::X86, one, F64_SNAN), F64_SNAN);
    assert_eq!(run64(Op::FMin, MinMaxKind::Ieee, one, F64_SNAN), F64_SNAN | 0x0008_0000_0000_0000);
    assert_eq!(run64(Op::FMax, MinMaxKind::Num, F64_QNAN, one), one);
    assert_eq!(run64(Op::FMax, MinMaxKind::Num, one, F64_NEG_QNAN_PAYLOAD), one);
    assert_eq!(run64(Op::FMax, MinMaxKind::Num, one, F64_SNAN), F64_SNAN | 0x0008_0000_0000_0000);
    assert_eq!(run64(Op::FMax, MinMaxKind::Num, F64_QNAN, F64_NEG_QNAN_PAYLOAD), F64_QNAN);
    for &a in &f64_values() {
        for &b in &f64_values() {
            let (x, y) = (f64::from_bits(a), f64::from_bits(b));
            assert_eq!(run64(Op::FMin, MinMaxKind::X86, a, b), if x < y { a } else { b });
            assert_eq!(run64(Op::FMax, MinMaxKind::X86, a, b), if x > y { a } else { b });
            if !x.is_nan() && !y.is_nan() && x != y {
                assert_eq!(run64(Op::FMin, MinMaxKind::Ieee, a, b), x.min(y).to_bits());
                assert_eq!(run64(Op::FMax, MinMaxKind::Num, a, b), x.max(y).to_bits());
            }
        }
    }
}

#[test]
fn rounding() {
    for &mode in RoundMode::ALL {
        for &a in &f32_values() {
            let x = f32::from_bits(a);
            let expected = if x.is_nan() {
                a | 0x0040_0000
            } else {
                match mode {
                    RoundMode::NearestEven => x.round_ties_even(),
                    RoundMode::TowardZero => x.trunc(),
                    RoundMode::Down => x.floor(),
                    RoundMode::Up => x.ceil(),
                    RoundMode::NearestAway => x.round(),
                }
                .to_bits()
            };
            assert_eq!(
                ev(Op::FRound, mode as u8, Ty::I32, &[(a.into(), Ty::I32)]) as u32,
                expected,
                "{mode} {a:#x}"
            );
        }
        for &a in &f64_values() {
            let x = f64::from_bits(a);
            let expected = if x.is_nan() {
                a | 0x0008_0000_0000_0000
            } else {
                match mode {
                    RoundMode::NearestEven => x.round_ties_even(),
                    RoundMode::TowardZero => x.trunc(),
                    RoundMode::Down => x.floor(),
                    RoundMode::Up => x.ceil(),
                    RoundMode::NearestAway => x.round(),
                }
                .to_bits()
            };
            assert_eq!(ev(Op::FRound, mode as u8, Ty::I64, &[(a, Ty::I64)]), expected, "{mode} {a:#x}");
        }
    }
    let round = |mode: RoundMode, x: f64| {
        f64::from_bits(ev(Op::FRound, mode as u8, Ty::I64, &[(x.to_bits(), Ty::I64)]))
    };
    assert_eq!(round(RoundMode::NearestEven, 2.5), 2.0);
    assert_eq!(round(RoundMode::NearestEven, 3.5), 4.0);
    assert_eq!(round(RoundMode::NearestAway, 2.5), 3.0);
    assert_eq!(round(RoundMode::NearestAway, -2.5), -3.0);
    assert_eq!(round(RoundMode::Down, -0.5), -1.0);
    assert_eq!(round(RoundMode::Up, -0.5).to_bits(), (-0.0f64).to_bits());
    assert_eq!(round(RoundMode::TowardZero, -0.9).to_bits(), (-0.0f64).to_bits());
}

#[test]
fn fused_multiply_add() {
    let run64 = |a: f64, b: f64, c: f64| {
        ev(Op::FMulAdd, 0, Ty::I64, &[(a.to_bits(), Ty::I64), (b.to_bits(), Ty::I64), (c.to_bits(), Ty::I64)])
    };
    // A case where fusing matters: (1 + e)(1 - e) - 1 = -e^2 exactly, 0 when the product is rounded.
    let e = f64::EPSILON;
    assert_eq!(f64::from_bits(run64(1.0 + e, 1.0 - e, -1.0)), -e * e);
    assert_ne!((1.0 + e) * (1.0 - e) - 1.0, -e * e);
    let values = f64_values();
    for (i, &a) in values.iter().enumerate() {
        let (b, c) = (values[(i * 7 + 3) % values.len()], values[(i * 11 + 5) % values.len()]);
        let (x, y, z) = (f64::from_bits(a), f64::from_bits(b), f64::from_bits(c));
        let got = ev(Op::FMulAdd, 0, Ty::I64, &[(a, Ty::I64), (b, Ty::I64), (c, Ty::I64)]);
        let first_nan = [a, b, c].into_iter().find(|&v| is_nan64(v));
        let expected = match first_nan {
            Some(nan) => nan | 0x0008_0000_0000_0000,
            None if x.mul_add(y, z).is_nan() => F64_DEFAULT_NAN,
            None => x.mul_add(y, z).to_bits(),
        };
        assert_eq!(got, expected, "fmuladd {a:#x} {b:#x} {c:#x}");
    }
    let values = f32_values();
    for (i, &a) in values.iter().enumerate() {
        let (b, c) = (values[(i * 5 + 1) % values.len()], values[(i * 13 + 2) % values.len()]);
        let (x, y, z) = (f32::from_bits(a), f32::from_bits(b), f32::from_bits(c));
        let got =
            ev(Op::FMulAdd, 0, Ty::I32, &[(a.into(), Ty::I32), (b.into(), Ty::I32), (c.into(), Ty::I32)])
                as u32;
        let first_nan = [a, b, c].into_iter().find(|&v| is_nan32(v));
        let expected = match first_nan {
            Some(nan) => nan | 0x0040_0000,
            None if x.mul_add(y, z).is_nan() => F32_DEFAULT_NAN,
            None => x.mul_add(y, z).to_bits(),
        };
        assert_eq!(got, expected, "fmuladd {a:#x} {b:#x} {c:#x}");
    }
    assert_eq!(run64(f64::INFINITY, 0.0, 1.0), F64_DEFAULT_NAN);
}

fn fcmp_reference(cc: FloatCC, x: f64, y: f64) -> bool {
    let unordered = x.is_nan() || y.is_nan();
    match cc {
        FloatCC::Oeq => x == y,
        FloatCC::Ogt => x > y,
        FloatCC::Oge => x >= y,
        FloatCC::Olt => x < y,
        FloatCC::Ole => x <= y,
        FloatCC::One => !unordered && x != y,
        FloatCC::Ord => !unordered,
        FloatCC::Uno => unordered,
        FloatCC::Ueq => unordered || x == y,
        FloatCC::Ugt => unordered || x > y,
        FloatCC::Uge => unordered || x >= y,
        FloatCC::Ult => unordered || x < y,
        FloatCC::Ule => unordered || x <= y,
        FloatCC::Une => unordered || x != y,
    }
}

#[test]
fn comparisons() {
    for &cc in FloatCC::ALL {
        for &a in &f32_values() {
            for &b in &f32_values() {
                let got = ev(Op::FCmp, cc as u8, Ty::I1, &[(a.into(), Ty::I32), (b.into(), Ty::I32)]) == 1;
                let expected = fcmp_reference(cc, f32::from_bits(a).into(), f32::from_bits(b).into());
                assert_eq!(got, expected, "{cc} {a:#x} {b:#x}");
                let inverse =
                    ev(Op::FCmp, cc.inverse() as u8, Ty::I1, &[(a.into(), Ty::I32), (b.into(), Ty::I32)])
                        == 1;
                assert_eq!(inverse, !expected);
            }
        }
        for &a in &f64_values() {
            for &b in &f64_values() {
                let got = ev(Op::FCmp, cc as u8, Ty::I1, &[(a, Ty::I64), (b, Ty::I64)]) == 1;
                assert_eq!(
                    got,
                    fcmp_reference(cc, f64::from_bits(a), f64::from_bits(b)),
                    "{cc} {a:#x} {b:#x}"
                );
            }
        }
    }
}

#[test]
fn float_width_conversion() {
    for &a in &f32_values() {
        let x = f32::from_bits(a);
        let got = ev(Op::FConvert, 0, Ty::I64, &[(a.into(), Ty::I32)]);
        if x.is_nan() {
            // Sign kept, payload moved to the top of the wider payload, quiet bit set.
            let expected =
                (u64::from(a >> 31) << 63) | 0x7ff8_0000_0000_0000 | (u64::from(a & 0x003f_ffff) << 29);
            assert_eq!(got, expected, "{a:#x}");
        } else {
            assert_eq!(got, f64::from(x).to_bits(), "{a:#x}");
        }
    }
    for &a in &f64_values() {
        let x = f64::from_bits(a);
        let got = ev(Op::FConvert, 0, Ty::I32, &[(a, Ty::I64)]) as u32;
        if x.is_nan() {
            let expected = ((a >> 63) as u32) << 31 | 0x7fc0_0000 | ((a >> 29) as u32 & 0x003f_ffff);
            assert_eq!(got, expected, "{a:#x}");
        } else {
            assert_eq!(got, (x as f32).to_bits(), "{a:#x}");
        }
    }
    assert_eq!(ev(Op::FConvert, 0, Ty::I64, &[(F32_SNAN_PAYLOAD.into(), Ty::I32)]), 0x7ffc_01e1_e000_0000);
}

#[test]
fn integer_to_float() {
    let ints: [u64; 14] = [
        0,
        1,
        2,
        0x7f,
        0x80,
        0xff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0001,
        16_777_217,
        9_007_199_254_740_993,
        0x7fff_ffff_ffff_ffff,
        u64::MAX,
    ];
    for from in [1u32, 8, 16, 32, 64] {
        let m = if from == 64 { u64::MAX } else { (1 << from) - 1 };
        for &raw in &ints {
            let a = raw & m;
            let signed = ((a << (64 - from)) as i64) >> (64 - from);
            let from_ty = Ty::new(from).unwrap();
            let ctx = format!("{from} bits, {a:#x}");
            assert_eq!(
                ev(Op::SIToF, 0, Ty::I64, &[(a, from_ty)]),
                (signed as f64).to_bits(),
                "sitof64 {ctx}"
            );
            assert_eq!(
                ev(Op::SIToF, 0, Ty::I32, &[(a, from_ty)]) as u32,
                (signed as f32).to_bits(),
                "sitof32 {ctx}"
            );
            assert_eq!(ev(Op::UIToF, 0, Ty::I64, &[(a, from_ty)]), (a as f64).to_bits(), "uitof64 {ctx}");
            assert_eq!(
                ev(Op::UIToF, 0, Ty::I32, &[(a, from_ty)]) as u32,
                (a as f32).to_bits(),
                "uitof32 {ctx}"
            );
        }
    }
    // Round to nearest even at the 2^53 boundary, in one step.
    let run = |a: u64| f64::from_bits(ev(Op::UIToF, 0, Ty::I64, &[(a, Ty::I64)]));
    assert_eq!(run(9_007_199_254_740_993), 9_007_199_254_740_992.0);
    assert_eq!(run(9_007_199_254_740_995), 9_007_199_254_740_996.0);
}

fn round_reference(mode: RoundMode, x: f64) -> f64 {
    match mode {
        RoundMode::NearestEven => x.round_ties_even(),
        RoundMode::TowardZero => x.trunc(),
        RoundMode::Down => x.floor(),
        RoundMode::Up => x.ceil(),
        RoundMode::NearestAway => x.round(),
    }
}

/// Float to integer, the documented rule, written independently of the implementation with
/// 128-bit integers: round, then check the exact integer against the destination range.
fn ftoi_reference(signed: bool, mode: FToIMode, to: u32, x: f64) -> u64 {
    let m = if to == 64 { u64::MAX } else { (1 << to) - 1 };
    let (min, max): (i128, i128) =
        if signed { (-(1i128 << (to - 1)), (1i128 << (to - 1)) - 1) } else { (0, m as i128) };
    let indefinite = if signed { 1u64 << (to - 1) } else { m };
    if x.is_nan() {
        return if mode.saturate { 0 } else { indefinite };
    }
    let rounded = round_reference(mode.round, x);
    // `as i128` saturates, which is only reached far outside every destination range.
    let exact = rounded as i128;
    let in_range = rounded.is_finite() && (min..=max).contains(&exact);
    if in_range {
        exact as u64 & m
    } else if mode.saturate {
        (if rounded < 0.0 { min } else { max }) as u64 & m
    } else {
        indefinite
    }
}

#[test]
fn float_to_integer() {
    let mut inputs: Vec<(u64, Ty)> = f64_values().into_iter().map(|v| (v, Ty::I64)).collect();
    inputs.extend(f32_values().into_iter().map(|v| (u64::from(v), Ty::I32)));
    for raw in 0..10 {
        let mode = FToIMode::from_raw(raw).unwrap();
        for to in [8u32, 16, 32, 64, 1, 33] {
            for &(bits, from) in &inputs {
                let x = if from == Ty::I32 {
                    f64::from(f32::from_bits(bits as u32))
                } else {
                    f64::from_bits(bits)
                };
                let to_ty = Ty::new(to).unwrap();
                let ctx = format!("{} to {to} bits from {x:e} ({bits:#x})", mode.name());
                assert_eq!(
                    ev(Op::FToSI, raw, to_ty, &[(bits, from)]),
                    ftoi_reference(true, mode, to, x),
                    "ftosi {ctx}"
                );
                assert_eq!(
                    ev(Op::FToUI, raw, to_ty, &[(bits, from)]),
                    ftoi_reference(false, mode, to, x),
                    "ftoui {ctx}"
                );
            }
        }
    }
    // Saturating truncation is exactly Rust's `as`.
    let sat = FToIMode::new(RoundMode::TowardZero, true).raw();
    for &v in &f64_values() {
        let x = f64::from_bits(v);
        assert_eq!(ev(Op::FToSI, sat, Ty::I32, &[(v, Ty::I64)]) as u32, x as i32 as u32);
        assert_eq!(ev(Op::FToSI, sat, Ty::I64, &[(v, Ty::I64)]), x as i64 as u64);
        assert_eq!(ev(Op::FToUI, sat, Ty::I32, &[(v, Ty::I64)]) as u32, x as u32);
        assert_eq!(ev(Op::FToUI, sat, Ty::I64, &[(v, Ty::I64)]), x as u64);
        assert_eq!(ev(Op::FToSI, sat, Ty::I8, &[(v, Ty::I64)]) as u8, x as i8 as u8);
        assert_eq!(ev(Op::FToUI, sat, Ty::I16, &[(v, Ty::I64)]) as u16, x as u16);
    }
    // x86 CVTTSD2SI / CVTSD2SI: "integer indefinite" for NaN and out of range.
    let rtz = FToIMode::new(RoundMode::TowardZero, false).raw();
    let rne = FToIMode::new(RoundMode::NearestEven, false).raw();
    let run = |kind, to: Ty, x: f64| ev(Op::FToSI, kind, to, &[(x.to_bits(), Ty::I64)]);
    assert_eq!(run(rtz, Ty::I32, 2_147_483_648.0), 0x8000_0000);
    assert_eq!(run(rtz, Ty::I32, 2_147_483_647.9), 0x7fff_ffff);
    assert_eq!(run(rne, Ty::I32, 2_147_483_647.5), 0x8000_0000);
    assert_eq!(run(rne, Ty::I32, 2_147_483_647.4), 0x7fff_ffff);
    assert_eq!(run(rtz, Ty::I32, -2_147_483_648.9), 0x8000_0000);
    assert_eq!(run(rtz, Ty::I32, f64::NAN), 0x8000_0000);
    assert_eq!(run(rtz, Ty::I64, 1e19), 1 << 63);
    assert_eq!(run(rne, Ty::I64, 2.5), 2);
    assert_eq!(run(rne, Ty::I64, -3.5) as i64, -4);
    assert_eq!(run(rtz, Ty::I64, -3.9) as i64, -3);
    assert_eq!(ev(Op::FToUI, rtz, Ty::I32, &[((-1.0f64).to_bits(), Ty::I64)]), 0xffff_ffff);
    assert_eq!(ev(Op::FToUI, rtz, Ty::I32, &[((-0.5f64).to_bits(), Ty::I64)]), 0);
    assert_eq!(ev(Op::FToUI, rtz, Ty::I64, &[(1.8446744073709552e19f64.to_bits(), Ty::I64)]), u64::MAX);
    assert_eq!(
        ev(Op::FToUI, rtz, Ty::I64, &[(1.844_674_407_370_955e19_f64.to_bits(), Ty::I64)]),
        0xffff_ffff_ffff_f800
    );
}

/// The CPU's own conversions (x86-64 host): `CVTTSS2SI`, `CVTSS2SI`, `CVTTSD2SI`, `CVTSD2SI`.
#[cfg(target_arch = "x86_64")]
#[test]
#[allow(unsafe_code)]
fn float_to_integer_matches_the_host_cpu() {
    // SAFETY: SSE2 is part of the x86-64 baseline, so every host this test is compiled for has
    // the instructions `host_conversions` is allowed to use.
    unsafe { host_conversions() }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
fn host_conversions() {
    use core::arch::x86_64::*;
    let rtz = FToIMode::new(RoundMode::TowardZero, false).raw();
    let rne = FToIMode::new(RoundMode::NearestEven, false).raw();
    for &v in &f32_values() {
        let x = _mm_set_ss(f32::from_bits(v));
        let arg = [(u64::from(v), Ty::I32)];
        assert_eq!(ev(Op::FToSI, rtz, Ty::I32, &arg) as u32, _mm_cvttss_si32(x) as u32, "cvttss2si {v:#x}");
        assert_eq!(ev(Op::FToSI, rne, Ty::I32, &arg) as u32, _mm_cvtss_si32(x) as u32, "cvtss2si {v:#x}");
        assert_eq!(ev(Op::FToSI, rtz, Ty::I64, &arg), _mm_cvttss_si64(x) as u64, "cvttss2si64 {v:#x}");
        assert_eq!(ev(Op::FToSI, rne, Ty::I64, &arg), _mm_cvtss_si64(x) as u64, "cvtss2si64 {v:#x}");
    }
    for &v in &f64_values() {
        let x = _mm_set_sd(f64::from_bits(v));
        let arg = [(v, Ty::I64)];
        assert_eq!(ev(Op::FToSI, rtz, Ty::I32, &arg) as u32, _mm_cvttsd_si32(x) as u32, "cvttsd2si {v:#x}");
        assert_eq!(ev(Op::FToSI, rne, Ty::I32, &arg) as u32, _mm_cvtsd_si32(x) as u32, "cvtsd2si {v:#x}");
        assert_eq!(ev(Op::FToSI, rtz, Ty::I64, &arg), _mm_cvttsd_si64(x) as u64, "cvttsd2si64 {v:#x}");
        assert_eq!(ev(Op::FToSI, rne, Ty::I64, &arg), _mm_cvtsd_si64(x) as u64, "cvtsd2si64 {v:#x}");
        // MINSD / MAXSD, including their NaN and signed-zero behaviour.
        for &w in &f64_values() {
            let y = _mm_set_sd(f64::from_bits(w));
            let args = [(v, Ty::I64), (w, Ty::I64)];
            let min = _mm_cvtsd_f64(_mm_min_sd(x, y)).to_bits();
            let max = _mm_cvtsd_f64(_mm_max_sd(x, y)).to_bits();
            assert_eq!(ev(Op::FMin, MinMaxKind::X86 as u8, Ty::I64, &args), min, "minsd {v:#x} {w:#x}");
            assert_eq!(ev(Op::FMax, MinMaxKind::X86 as u8, Ty::I64, &args), max, "maxsd {v:#x} {w:#x}");
        }
    }
}
