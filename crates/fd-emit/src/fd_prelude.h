/* fd_prelude.h: the types and helpers of fast-decomp's C-like output (docs/internals/EMIT.md).
 *
 * The dialect is C as gcc compiles it for x86-64 with -fwrapv -fno-strict-aliasing: arithmetic
 * on a printed type is modular, a conversion to a signed type keeps the low bits, `>>` of a
 * negative value is arithmetic. With this header, emitted functions that use only scalar
 * integer operations compile; the integer helpers are checked against the IR's semantics by
 * fd-emit's tests (compiled and run on random inputs). Float helpers follow the IR's
 * definitions but are not executed by those tests; lane-wise (`v_*`) and wider-than-128-bit
 * operations are named in the text but not defined here.
 *
 * Every helper is exact on all inputs: shift counts at or above the width, the most negative
 * value, zero operands of bit counts. Helpers named with a width (`rol32`) take and return
 * values of that width; the `_w` forms take values of a width C has no type for in a wider
 * container, with the width as last argument, and return the exact zero-extended result.
 */
#ifndef FD_PRELUDE_H
#define FD_PRELUDE_H

/* Only headers that declare no function: decompiled functions may be named like libc's. */
#include <stdbool.h>
#include <stdint.h>

/* <stddef.h>'s null pointer constant (<stddef.h> declares no function either). */
#include <stddef.h>

typedef unsigned __int128 uint128_t;
typedef __int128 int128_t;
typedef uint128_t v128_t;
typedef struct { uint64_t limb[4]; } v256_t;
typedef struct { uint64_t limb[8]; } v512_t;
typedef uint64_t (*fn_t)();
/* A virtual call through slot k of the vtable of the object at p (its vtable pointer is the
   8 bytes at p), when the object's class is not known; VTCALL takes the vtable pointer itself.
   With a known class the text calls through the class layout instead: p->vt->vf35(p, ..). */
#define VCALL(p, k) ((fn_t)*(uint64_u *)(*(uint64_u *)(p) + 8 * (k)))
#define VTCALL(vt, k) ((fn_t)*(uint64_u *)((char *)(vt) + 8 * (k)))
/* Memory is accessed through types of alignment 1: machine code may use any address. */
typedef uint16_t __attribute__((aligned(1))) uint16_u;
typedef uint32_t __attribute__((aligned(1))) uint32_u;
typedef uint64_t __attribute__((aligned(1))) uint64_u;
typedef uint128_t __attribute__((aligned(1))) uint128_u;
typedef int16_t __attribute__((aligned(1))) int16_u;
typedef int32_t __attribute__((aligned(1))) int32_u;
typedef int64_t __attribute__((aligned(1))) int64_u;
typedef float __attribute__((aligned(1))) float_u;
typedef double __attribute__((aligned(1))) double_u;
typedef void *__attribute__((aligned(1))) ptr_u;
_Static_assert(sizeof(ptr_u) == 8 && _Alignof(ptr_u) == 1, "ptr_u: 8 bytes at any address");
typedef struct { uint128_t reg[16]; } __regs_t;

#define FD_INLINE static inline __attribute__((unused))

/* ---- literals and markers ---- */

FD_INLINE uint128_t u128(uint64_t high, uint64_t low) { return (uint128_t)high << 64 | low; }

/* What the machine does is not modelled here; the arguments are what it reads. */
void __fdp_unknown(const char *what, ...);
#define __unknown(...) __fdp_unknown(__VA_ARGS__)
_Noreturn void __indirect_jump(uint64_t target, ...);
_Noreturn void __fdp_trap(const char *kind);
#define __trap(kind) __fdp_trap(kind)
#define __unreachable() __builtin_unreachable()
#define __regs(...) ((__regs_t){ { __VA_ARGS__ } })
/* A tail call returns whatever the callee returns. When the callee's prototype in scope is
 * `void` (a library function), the value is unknown; these forms compile either way and
 * evaluate the call once: `__tailcall` in a function returning several registers,
 * `__tailcall_value(T, ..)` in one returning an integer of type `T`. */
#define __fd_is_void(call) __builtin_types_compatible_p(__typeof__(call), void)
#define __fd_value(call) __builtin_choose_expr(__fd_is_void(call), 0, (call))
#define __tailcall(call) \
    __builtin_choose_expr(__fd_is_void(call), ((call), (__regs_t){ { 0 } }), ((__regs_t){ { __fd_value(call) } }))
#define __tailcall_value(T, call) ((T)__builtin_choose_expr(__fd_is_void(call), ((call), 0), (call)))

/* What a call or unknown effect left in a register it clobbers (premise P1): a value nothing
 * meaningful depends on, named after the register. The x86-64 ones; another ISA declares its own. */
#define FD_CLOBBERED(T, R) extern const T __clobbered_##R;
#define FD_CLOBBERED_GPRS(X) X(uint64_t, rax) X(uint64_t, rcx) X(uint64_t, rdx) X(uint64_t, rbx) \
    X(uint64_t, rsp) X(uint64_t, rbp) X(uint64_t, rsi) X(uint64_t, rdi) X(uint64_t, r8) X(uint64_t, r9) \
    X(uint64_t, r10) X(uint64_t, r11) X(uint64_t, r12) X(uint64_t, r13) X(uint64_t, r14) X(uint64_t, r15) \
    X(bool, cf) X(bool, pf) X(bool, af) X(bool, zf) X(bool, sf) X(bool, of)
FD_CLOBBERED_GPRS(FD_CLOBBERED)
#define FD_CLOBBERED_XMM(X) X(uint128_t, xmm0) X(uint128_t, xmm1) X(uint128_t, xmm2) X(uint128_t, xmm3) \
    X(uint128_t, xmm4) X(uint128_t, xmm5) X(uint128_t, xmm6) X(uint128_t, xmm7) X(uint128_t, xmm8) \
    X(uint128_t, xmm9) X(uint128_t, xmm10) X(uint128_t, xmm11) X(uint128_t, xmm12) X(uint128_t, xmm13) \
    X(uint128_t, xmm14) X(uint128_t, xmm15)
FD_CLOBBERED_XMM(FD_CLOBBERED)
#define FD_CLOBBERED_ARM64(X) X(uint64_t, x0) X(uint64_t, x1) X(uint64_t, x2) X(uint64_t, x3) \
    X(uint64_t, x4) X(uint64_t, x5) X(uint64_t, x6) X(uint64_t, x7) X(uint64_t, x8) X(uint64_t, x9) \
    X(uint64_t, x10) X(uint64_t, x11) X(uint64_t, x12) X(uint64_t, x13) X(uint64_t, x14) X(uint64_t, x15) \
    X(uint64_t, x16) X(uint64_t, x17) X(uint64_t, x18) X(uint64_t, x19) X(uint64_t, x20) X(uint64_t, x21) \
    X(uint64_t, x22) X(uint64_t, x23) X(uint64_t, x24) X(uint64_t, x25) X(uint64_t, x26) X(uint64_t, x27) \
    X(uint64_t, x28) X(uint64_t, x29) X(uint64_t, x30) X(uint64_t, sp) \
    X(bool, n) X(bool, z) X(bool, c) X(bool, v) X(uint32_t, fpsr) \
    X(uint128_t, v0) X(uint128_t, v1) X(uint128_t, v2) X(uint128_t, v3) X(uint128_t, v4) X(uint128_t, v5) \
    X(uint128_t, v6) X(uint128_t, v7) X(uint64_t, d8) X(uint64_t, d9) X(uint64_t, d10) X(uint64_t, d11) \
    X(uint64_t, d12) X(uint64_t, d13) X(uint64_t, d14) X(uint64_t, d15) X(uint64_t, v8h) X(uint64_t, v9h) \
    X(uint64_t, v10h) X(uint64_t, v11h) X(uint64_t, v12h) X(uint64_t, v13h) X(uint64_t, v14h) X(uint64_t, v15h) \
    X(uint128_t, v16) X(uint128_t, v17) X(uint128_t, v18) X(uint128_t, v19) X(uint128_t, v20) X(uint128_t, v21) \
    X(uint128_t, v22) X(uint128_t, v23) X(uint128_t, v24) X(uint128_t, v25) X(uint128_t, v26) X(uint128_t, v27) \
    X(uint128_t, v28) X(uint128_t, v29) X(uint128_t, v30) X(uint128_t, v31)
FD_CLOBBERED_ARM64(FD_CLOBBERED)

/* A stack argument of a call the analysis did not find written; `where` names its slot. */
#define __unset(where) __undef64()

/* A position of a call's argument list that the callee does not read (an unused parameter of
 * its list, below a used one): nothing is passed there. The same name at every such position,
 * no register: it names no variable and stands for no value of the caller. */
#define __noarg __undef64()

/* Some value: architecturally undefined or not modelled (an `undef` of the IR). */
uint8_t __undef8(void);
uint16_t __undef16(void);
uint32_t __undef32(void);
uint64_t __undef64(void);
uint128_t __undef128(void);

/* ---- reinterpretation ---- */

FD_INLINE float as_f32(uint32_t bits) { float f; __builtin_memcpy(&f, &bits, 4); return f; }
FD_INLINE double as_f64(uint64_t bits) { double f; __builtin_memcpy(&f, &bits, 8); return f; }
FD_INLINE uint32_t as_u32(float f) { uint32_t bits; __builtin_memcpy(&bits, &f, 4); return bits; }
FD_INLINE uint64_t as_u64(double f) { uint64_t bits; __builtin_memcpy(&bits, &f, 8); return bits; }

/* ---- widths without a C type ---- */

FD_INLINE uint128_t fdp_mask(unsigned bits) { return bits >= 128 ? ~(uint128_t)0 : ((uint128_t)1 << bits) - 1; }
/* The low `bits` bits of `x` read as a signed number. */
FD_INLINE int128_t sext(uint128_t x, unsigned bits) {
    return (int128_t)(x << (128 - bits)) >> (128 - bits);
}
FD_INLINE void store_w(void *addr, uint128_t value, unsigned bytes) { __builtin_memcpy(addr, &value, bytes); }
FD_INLINE uint128_t load_w(const void *addr, unsigned bytes) {
    uint128_t value = 0;
    __builtin_memcpy(&value, addr, bytes);
    return value;
}
FD_INLINE uint128_t insert128(uint128_t a, uint128_t b, unsigned lo, unsigned bits) {
    uint128_t m = fdp_mask(bits) << lo;
    return (a & ~m) | ((b << lo) & m);
}

/* ---- per standard width ---- */

#define FD_INT(W, U, S)                                                                            \
    FD_INLINE U shl##W(U a, uint128_t n) { return n >= W ? 0 : (U)(a << n); }                    \
    FD_INLINE U lshr##W(U a, uint128_t n) { return n >= W ? 0 : (U)(a >> n); }                   \
    FD_INLINE U ashr##W(U a, uint128_t n) { return (U)((S)a >> (n >= W ? W - 1 : (unsigned)n)); } \
    FD_INLINE U rol##W(U a, uint128_t n) {                                                       \
        unsigned k = (unsigned)(n % W);                                                         \
        return k == 0 ? a : (U)(a << k | a >> (W - k));                                         \
    }                                                                                            \
    FD_INLINE U ror##W(U a, uint128_t n) {                                                       \
        unsigned k = (unsigned)(n % W);                                                         \
        return k == 0 ? a : (U)(a >> k | a << (W - k));                                         \
    }                                                                                            \
    FD_INLINE U umin##W(U a, U b) { return a < b ? a : b; }                                      \
    FD_INLINE U umax##W(U a, U b) { return a > b ? a : b; }                                      \
    FD_INLINE U smin##W(U a, U b) { return (S)a < (S)b ? a : b; }                                \
    FD_INLINE U smax##W(U a, U b) { return (S)a > (S)b ? a : b; }                                \
    FD_INLINE U addsat_u##W(U a, U b) { U s = (U)(a + b); return s < a ? (U)~(U)0 : s; }       \
    FD_INLINE U subsat_u##W(U a, U b) { return a > b ? (U)(a - b) : 0; }                         \
    FD_INLINE U addsat_s##W(U a, U b) {                                                          \
        U s = (U)(a + b);                                                                        \
        if ((S)((s ^ a) & (s ^ b)) < 0) return (S)a < 0 ? (U)1 << (W - 1) : ((U)1 << (W - 1)) - 1; \
        return s;                                                                                \
    }                                                                                            \
    FD_INLINE U subsat_s##W(U a, U b) {                                                          \
        U d = (U)(a - b);                                                                        \
        if ((S)((a ^ b) & (a ^ d)) < 0) return (S)a < 0 ? (U)1 << (W - 1) : ((U)1 << (W - 1)) - 1; \
        return d;                                                                                \
    }                                                                                            \
    FD_INLINE U popcnt##W(U a) {                                                                 \
        U n = 0;                                                                                 \
        for (; a; a &= (U)(a - 1)) n++;                                                          \
        return n;                                                                                \
    }                                                                                            \
    FD_INLINE U clz##W(U a) {                                                                    \
        U n = 0;                                                                                 \
        for (U bit = (U)1 << (W - 1); bit && !(a & bit); bit >>= 1) n++;                        \
        return n;                                                                                \
    }                                                                                            \
    FD_INLINE U ctz##W(U a) {                                                                    \
        U n = 0;                                                                                 \
        for (U bit = 1; bit && !(a & bit); bit = (U)(bit << 1)) n++;                            \
        return n;                                                                                \
    }                                                                                            \
    FD_INLINE U bswap##W(U a) {                                                                  \
        U r = 0;                                                                                 \
        for (int i = 0; i < W / 8; i++) r = (U)(r << 8 | ((U)(a >> (8 * i)) & 0xff));           \
        return r;                                                                                \
    }                                                                                            \
    FD_INLINE bool add_carry_u##W(U a, U b) { return (U)(a + b) < a; }                          \
    FD_INLINE bool adc_carry_u##W(U a, U b, bool c) {                                            \
        U s = (U)(a + b);                                                                        \
        return s < a || (U)(s + c) < s;                                                          \
    }                                                                                            \
    FD_INLINE bool sub_borrow_u##W(U a, U b) { return a < b; }                                   \
    FD_INLINE bool sbb_borrow_u##W(U a, U b, bool c) { return a < b || (U)(a - b) < (U)c; }     \
    FD_INLINE bool adc_overflow_s##W(U a, U b, bool c) {                                         \
        U s = (U)(a + b + c);                                                                    \
        return (S)((s ^ a) & (s ^ b)) < 0;                                                       \
    }                                                                                            \
    FD_INLINE bool add_overflow_s##W(U a, U b) { return adc_overflow_s##W(a, b, 0); }           \
    FD_INLINE bool sbb_overflow_s##W(U a, U b, bool c) {                                         \
        U d = (U)(a - b - c);                                                                    \
        return (S)((a ^ b) & (a ^ d)) < 0;                                                       \
    }                                                                                            \
    FD_INLINE bool sub_overflow_s##W(U a, U b) { return sbb_overflow_s##W(a, b, 0); }           \
    FD_INLINE U truncsat_u##W(uint128_t a) { return a > (U)~(U)0 ? (U)~(U)0 : (U)a; }          \
    FD_INLINE U truncsat_s##W(int128_t a) {                                                      \
        int128_t hi = (int128_t)fdp_mask(W - 1), lo = -hi - 1;                                     \
        return (U)(a < lo ? lo : a > hi ? hi : a);                                               \
    }                                                                                            \
    FD_INLINE U truncsat_su##W(int128_t a) { return a < 0 ? 0 : (uint128_t)a > (U)~(U)0 ? (U)~(U)0 : (U)a; }

FD_INT(8, uint8_t, int8_t)
FD_INT(16, uint16_t, int16_t)
FD_INT(32, uint32_t, int32_t)
FD_INT(64, uint64_t, int64_t)

FD_INLINE uint8_t mulhi_u8(uint8_t a, uint8_t b) { return (uint8_t)((unsigned)a * b >> 8); }
FD_INLINE uint8_t mulhi_s8(uint8_t a, uint8_t b) { return (uint8_t)((int)(int8_t)a * (int8_t)b >> 8); }
FD_INLINE uint16_t mulhi_u16(uint16_t a, uint16_t b) { return (uint16_t)((uint32_t)a * b >> 16); }
FD_INLINE uint16_t mulhi_s16(uint16_t a, uint16_t b) { return (uint16_t)((int32_t)(int16_t)a * (int16_t)b >> 16); }
FD_INLINE uint32_t mulhi_u32(uint32_t a, uint32_t b) { return (uint32_t)((uint64_t)a * b >> 32); }
FD_INLINE uint32_t mulhi_s32(uint32_t a, uint32_t b) { return (uint32_t)((int64_t)(int32_t)a * (int32_t)b >> 32); }
FD_INLINE uint64_t mulhi_u64(uint64_t a, uint64_t b) { return (uint64_t)((uint128_t)a * b >> 64); }
FD_INLINE uint64_t mulhi_s64(uint64_t a, uint64_t b) { return (uint64_t)((int128_t)(int64_t)a * (int64_t)b >> 64); }

FD_INLINE bool parity8(uint128_t a) { return !(popcnt8((uint8_t)a) & 1); }

/* ---- the same in a container: `bits` < the container's width ---- */

FD_INLINE uint128_t shl_w(uint128_t a, uint128_t n, unsigned bits) { return n >= bits ? 0 : (a << n) & fdp_mask(bits); }
FD_INLINE uint128_t lshr_w(uint128_t a, uint128_t n, unsigned bits) { return n >= bits ? 0 : (a & fdp_mask(bits)) >> n; }
FD_INLINE uint128_t ashr_w(uint128_t a, uint128_t n, unsigned bits) {
    return (uint128_t)(sext(a, bits) >> (n >= bits ? bits - 1 : (unsigned)n)) & fdp_mask(bits);
}
FD_INLINE uint128_t rol_w(uint128_t a, uint128_t n, unsigned bits) {
    unsigned k = (unsigned)(n % bits);
    a &= fdp_mask(bits);
    return k == 0 ? a : ((a << k) | (a >> (bits - k))) & fdp_mask(bits);
}
FD_INLINE uint128_t ror_w(uint128_t a, uint128_t n, unsigned bits) { return rol_w(a, bits - n % bits, bits); }
FD_INLINE uint128_t umin_w(uint128_t a, uint128_t b, unsigned bits) { a &= fdp_mask(bits); b &= fdp_mask(bits); return a < b ? a : b; }
FD_INLINE uint128_t umax_w(uint128_t a, uint128_t b, unsigned bits) { a &= fdp_mask(bits); b &= fdp_mask(bits); return a > b ? a : b; }
FD_INLINE uint128_t smin_w(uint128_t a, uint128_t b, unsigned bits) { return (sext(a, bits) < sext(b, bits) ? a : b) & fdp_mask(bits); }
FD_INLINE uint128_t smax_w(uint128_t a, uint128_t b, unsigned bits) { return (sext(a, bits) > sext(b, bits) ? a : b) & fdp_mask(bits); }
FD_INLINE uint128_t addsat_u_w(uint128_t a, uint128_t b, unsigned bits) {
    uint128_t s = (a & fdp_mask(bits)) + (b & fdp_mask(bits));
    return s > fdp_mask(bits) ? fdp_mask(bits) : s;
}
FD_INLINE uint128_t subsat_u_w(uint128_t a, uint128_t b, unsigned bits) {
    a &= fdp_mask(bits); b &= fdp_mask(bits);
    return a > b ? a - b : 0;
}
FD_INLINE uint128_t fdp_clamp_s(int128_t v, unsigned bits) {
    int128_t hi = (int128_t)fdp_mask(bits - 1), lo = -hi - 1;
    return (uint128_t)(v < lo ? lo : v > hi ? hi : v) & fdp_mask(bits);
}
FD_INLINE uint128_t addsat_s_w(uint128_t a, uint128_t b, unsigned bits) { return fdp_clamp_s(sext(a, bits) + sext(b, bits), bits); }
FD_INLINE uint128_t subsat_s_w(uint128_t a, uint128_t b, unsigned bits) { return fdp_clamp_s(sext(a, bits) - sext(b, bits), bits); }
FD_INLINE uint128_t popcnt_w(uint128_t a, unsigned bits) {
    a &= fdp_mask(bits);
    unsigned n = 0;
    for (; a; a &= a - 1) n++;
    return n;
}
FD_INLINE uint128_t clz_w(uint128_t a, unsigned bits) {
    unsigned n = 0;
    while (n < bits && !(a >> (bits - 1 - n) & 1)) n++;
    return n;
}
FD_INLINE uint128_t ctz_w(uint128_t a, unsigned bits) {
    unsigned n = 0;
    while (n < bits && !(a >> n & 1)) n++;
    return n;
}
FD_INLINE uint128_t bswap_w(uint128_t a, unsigned bits) {
    uint128_t r = 0;
    for (unsigned i = 0; i < bits / 8; i++) r = r << 8 | (a >> (8 * i) & 0xff);
    return r;
}
FD_INLINE uint128_t mulhi_u_w(uint128_t a, uint128_t b, unsigned bits) {
    /* bits <= 63: the product fits 126 bits. */
    return ((a & fdp_mask(bits)) * (b & fdp_mask(bits))) >> bits & fdp_mask(bits);
}
FD_INLINE uint128_t mulhi_s_w(uint128_t a, uint128_t b, unsigned bits) {
    return (uint128_t)((sext(a, bits) * sext(b, bits)) >> bits) & fdp_mask(bits);
}
FD_INLINE uint128_t truncsat_u_w(uint128_t a, unsigned bits) { return a > fdp_mask(bits) ? fdp_mask(bits) : a; }
FD_INLINE uint128_t truncsat_s_w(int128_t a, unsigned bits) { return fdp_clamp_s(a, bits); }
FD_INLINE uint128_t truncsat_su_w(int128_t a, unsigned bits) {
    return a < 0 ? 0 : (uint128_t)a > fdp_mask(bits) ? fdp_mask(bits) : (uint128_t)a;
}
FD_INLINE bool add_carry_u_w(uint128_t a, uint128_t b, unsigned bits) {
    return (a & fdp_mask(bits)) + (b & fdp_mask(bits)) > fdp_mask(bits);
}
FD_INLINE bool adc_carry_u_w(uint128_t a, uint128_t b, bool c, unsigned bits) {
    return (a & fdp_mask(bits)) + (b & fdp_mask(bits)) + c > fdp_mask(bits);
}
FD_INLINE bool sub_borrow_u_w(uint128_t a, uint128_t b, unsigned bits) { return (a & fdp_mask(bits)) < (b & fdp_mask(bits)); }
FD_INLINE bool sbb_borrow_u_w(uint128_t a, uint128_t b, bool c, unsigned bits) {
    return (a & fdp_mask(bits)) < (b & fdp_mask(bits)) + c;
}
FD_INLINE bool adc_overflow_s_w(uint128_t a, uint128_t b, bool c, unsigned bits) {
    int128_t s = sext(a, bits) + sext(b, bits) + c;
    return s != sext((uint128_t)s, bits);
}
FD_INLINE bool add_overflow_s_w(uint128_t a, uint128_t b, unsigned bits) { return adc_overflow_s_w(a, b, 0, bits); }
FD_INLINE bool sbb_overflow_s_w(uint128_t a, uint128_t b, bool c, unsigned bits) {
    int128_t d = sext(a, bits) - sext(b, bits) - c;
    return d != sext((uint128_t)d, bits);
}
FD_INLINE bool sub_overflow_s_w(uint128_t a, uint128_t b, unsigned bits) { return sbb_overflow_s_w(a, b, 0, bits); }

/* ---- 128 bits ---- */

FD_INT(128, uint128_t, int128_t)

FD_INLINE uint128_t mulhi_u128(uint128_t a, uint128_t b) {
    uint128_t al = (uint64_t)a, ah = a >> 64, bl = (uint64_t)b, bh = b >> 64;
    uint128_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    uint128_t mid = (ll >> 64) + (uint64_t)lh + (uint64_t)hl;
    return hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
}
FD_INLINE uint128_t mulhi_s128(uint128_t a, uint128_t b) {
    uint128_t high = mulhi_u128(a, b);
    if ((int128_t)a < 0) high -= b;
    if ((int128_t)b < 0) high -= a;
    return high;
}

/* ---- floats (IR semantics under the default environment; compile with -ffp-contract=off) ----
 * A NaN result is the NaN operand quieted (`a + a` on x86), as the IR's evaluator gives it. */

#define FD_FLOAT(F, T, SUFFIX)                                                                     \
    FD_INLINE T F##_abs(T a) { return __builtin_fabs##SUFFIX(a); }                                \
    FD_INLINE T F##_sqrt(T a) { return __builtin_sqrt##SUFFIX(a); }                               \
    FD_INLINE T F##_fma(T a, T b, T c) { return __builtin_fma##SUFFIX(a, b, c); }                 \
    FD_INLINE T F##_round_nearest(T a) { return __builtin_isnan(a) ? a + a : __builtin_nearbyint##SUFFIX(a); } \
    FD_INLINE T F##_round_trunc(T a) { return __builtin_isnan(a) ? a + a : __builtin_trunc##SUFFIX(a); } \
    FD_INLINE T F##_round_floor(T a) { return __builtin_isnan(a) ? a + a : __builtin_floor##SUFFIX(a); } \
    FD_INLINE T F##_round_ceil(T a) { return __builtin_isnan(a) ? a + a : __builtin_ceil##SUFFIX(a); } \
    FD_INLINE T F##_round_away(T a) { return __builtin_isnan(a) ? a + a : __builtin_round##SUFFIX(a); } \
    FD_INLINE bool F##_lessgreater(T a, T b) { return __builtin_islessgreater(a, b); }            \
    FD_INLINE bool F##_unordered(T a, T b) { return __builtin_isunordered(a, b); }               \
    /* x86 MINSS/MAXSS: the second operand when either is a NaN or both are zeros. */            \
    FD_INLINE T F##_min_x86(T a, T b) { return a < b ? a : b; }                                   \
    FD_INLINE T F##_max_x86(T a, T b) { return a > b ? a : b; }                                   \
    FD_INLINE T F##_min_ieee(T a, T b) { return fdp_##F##_nan2(a, b, F##_lt_ieee(a, b) ? a : b); } \
    FD_INLINE T F##_max_ieee(T a, T b) { return fdp_##F##_nan2(a, b, F##_lt_ieee(b, a) ? a : b); } \
    FD_INLINE T F##_min_num(T a, T b) { return fdp_##F##_num(a, b) ? fdp_##F##_numpick(a, b) : F##_min_ieee(a, b); } \
    FD_INLINE T F##_max_num(T a, T b) { return fdp_##F##_num(a, b) ? fdp_##F##_numpick(a, b) : F##_max_ieee(a, b); }
/* AArch64 FMIN/FMAX (`ieee`): a NaN operand gives a quiet NaN, a signalling one first, then the
 * first operand; -0 < +0. FMINNM/FMAXNM (`num`): exactly one quiet NaN operand is ignored. */
#define FD_FLOAT_NAN(F, T, U, AS_U, AS_F, QUIET)                                                   \
    FD_INLINE bool fdp_##F##_snan(T a) { return __builtin_isnan(a) && !(AS_U(a) & QUIET); }        \
    FD_INLINE T fdp_##F##_quiet(T a) { return AS_F(AS_U(a) | QUIET); }                              \
    FD_INLINE T fdp_##F##_nan2(T a, T b, T otherwise) {                                             \
        if (fdp_##F##_snan(a)) return fdp_##F##_quiet(a);                                           \
        if (fdp_##F##_snan(b)) return fdp_##F##_quiet(b);                                           \
        if (__builtin_isnan(a)) return fdp_##F##_quiet(a);                                         \
        if (__builtin_isnan(b)) return fdp_##F##_quiet(b);                                         \
        return otherwise;                                                                        \
    }                                                                                            \
    /* a < b with -0 below +0 (neither is a NaN). */                                             \
    FD_INLINE bool F##_lt_ieee(T a, T b) {                                                       \
        return a < b || (a == b && __builtin_signbit(a) && !__builtin_signbit(b));                \
    }                                                                                            \
    FD_INLINE bool fdp_##F##_qnan(T a) { return __builtin_isnan(a) && !fdp_##F##_snan(a); }        \
    FD_INLINE bool fdp_##F##_num(T a, T b) {                                                      \
        return (fdp_##F##_qnan(a) && !__builtin_isnan(b)) || (fdp_##F##_qnan(b) && !__builtin_isnan(a)); \
    }                                                                                            \
    FD_INLINE T fdp_##F##_numpick(T a, T b) { return __builtin_isnan(a) ? b : a; }
FD_FLOAT_NAN(f32, float, uint32_t, as_u32, as_f32, 0x400000u)
FD_FLOAT_NAN(f64, double, uint64_t, as_u64, as_f64, 0x8000000000000ull)

FD_FLOAT(f32, float, f)
FD_FLOAT(f64, double, )

/* Float to integer: round with the named mode; out of range and NaN give the "integer
 * indefinite" value (x86), or with `_sat` the nearest bound and 0 for NaN. */
/* The results are unsigned like every helper's: `(int32_t)f32_to_i32_trunc(x)` reads them signed. */
#define FD_FTOI_MODE(F, FN, W, KIND, T, LO, HI, MAX, INDEF, MODE, ROUND)                           \
    FD_INLINE uint##W##_t F##_to_##KIND##W##_##MODE(FN x) {                                       \
        FN r = ROUND(x);                                                                         \
        return r >= LO && r < HI ? (uint##W##_t)(T)r : (uint##W##_t)(INDEF);                     \
    }                                                                                            \
    FD_INLINE uint##W##_t F##_to_##KIND##W##_##MODE##_sat(FN x) {                                 \
        FN r = ROUND(x);                                                                         \
        return __builtin_isnan(r) ? 0 : r < LO ? (uint##W##_t)(T)(LO) : r >= HI ? (uint##W##_t)(MAX) : (uint##W##_t)(T)r; \
    }
#define FD_FTOI(F, FN, W, KIND, T, LO, HI, MAX, INDEF)                                             \
    FD_FTOI_MODE(F, FN, W, KIND, T, LO, HI, MAX, INDEF, trunc, __builtin_trunc)                   \
    FD_FTOI_MODE(F, FN, W, KIND, T, LO, HI, MAX, INDEF, nearest, __builtin_nearbyint)             \
    FD_FTOI_MODE(F, FN, W, KIND, T, LO, HI, MAX, INDEF, floor, __builtin_floor)                   \
    FD_FTOI_MODE(F, FN, W, KIND, T, LO, HI, MAX, INDEF, ceil, __builtin_ceil)                     \
    FD_FTOI_MODE(F, FN, W, KIND, T, LO, HI, MAX, INDEF, away, __builtin_round)
FD_FTOI(f32, float, 32, i, int32_t, -2147483648.0f, 2147483648.0f, INT32_MAX, INT32_MIN)
FD_FTOI(f64, double, 32, i, int32_t, -2147483648.0, 2147483648.0, INT32_MAX, INT32_MIN)
FD_FTOI(f32, float, 64, i, int64_t, -9223372036854775808.0f, 9223372036854775808.0f, INT64_MAX, INT64_MIN)
FD_FTOI(f64, double, 64, i, int64_t, -9223372036854775808.0, 9223372036854775808.0, INT64_MAX, INT64_MIN)
FD_FTOI(f32, float, 32, u, uint32_t, 0.0f, 4294967296.0f, UINT32_MAX, UINT32_MAX)
FD_FTOI(f64, double, 32, u, uint32_t, 0.0, 4294967296.0, UINT32_MAX, UINT32_MAX)
FD_FTOI(f32, float, 64, u, uint64_t, 0.0f, 18446744073709551616.0f, UINT64_MAX, UINT64_MAX)
FD_FTOI(f64, double, 64, u, uint64_t, 0.0, 18446744073709551616.0, UINT64_MAX, UINT64_MAX)


/* ---- lane-wise operations on 128-bit values: v_<op><lane bits>x<lanes> ----
 * Lane 0 is the least significant. Inside a body, `a`, `b` (and `m`) are the lanes zero-extended
 * to 128 bits and `bits_` is the lane width; the result is cut to the lane. 256- and 512-bit
 * vectors (AVX) are named in the text but not defined here. */

#define FD_LANE(x_, i_, L) (((x_) >> ((L) * (i_))) & fdp_mask(L))
#define FD_V1(NAME, L, N, BODY)                                                                    \
    FD_INLINE uint128_t v_##NAME##L##x##N(uint128_t a_) {                                        \
        const unsigned bits_ = L;                                                                \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < N; i_++) {                                                    \
            uint128_t a = FD_LANE(a_, i_, L);                                                    \
            r_ |= ((uint128_t)(BODY) & fdp_mask(L)) << (L * i_);                                  \
        }                                                                                        \
        (void)bits_;                                                                             \
        return r_;                                                                               \
    }
#define FD_V2(NAME, L, N, BODY)                                                                    \
    FD_INLINE uint128_t v_##NAME##L##x##N(uint128_t a_, uint128_t b_) {                          \
        const unsigned bits_ = L;                                                                \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < N; i_++) {                                                    \
            uint128_t a = FD_LANE(a_, i_, L), b = FD_LANE(b_, i_, L);                            \
            r_ |= ((uint128_t)(BODY) & fdp_mask(L)) << (L * i_);                                  \
        }                                                                                        \
        (void)bits_;                                                                             \
        return r_;                                                                               \
    }
/* Every lane shifted by the one count `b_`. */
#define FD_VS(NAME, L, N, BODY)                                                                    \
    FD_INLINE uint128_t v_##NAME##L##x##N(uint128_t a_, uint128_t b) {                           \
        const unsigned bits_ = L;                                                                \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < N; i_++) {                                                    \
            uint128_t a = FD_LANE(a_, i_, L);                                                    \
            r_ |= ((uint128_t)(BODY) & fdp_mask(L)) << (L * i_);                                  \
        }                                                                                        \
        return r_;                                                                               \
    }
#define FD_V_ALL(KIND, NAME, BODY) KIND(NAME, 8, 16, BODY) KIND(NAME, 16, 8, BODY) KIND(NAME, 32, 4, BODY) KIND(NAME, 64, 2, BODY)

FD_V_ALL(FD_V2, add, a + b)
FD_V_ALL(FD_V2, sub, a - b)
FD_V_ALL(FD_V2, mul, a * b)
FD_V_ALL(FD_V2, mulhiu, mulhi_u_w(a, b, bits_))
FD_V_ALL(FD_V2, mulhis, mulhi_s_w(a, b, bits_))
FD_V_ALL(FD_V2, and, a & b)
FD_V_ALL(FD_V2, or, a | b)
FD_V_ALL(FD_V2, xor, a ^ b)
FD_V_ALL(FD_V2, umin, umin_w(a, b, bits_))
FD_V_ALL(FD_V2, umax, umax_w(a, b, bits_))
FD_V_ALL(FD_V2, smin, smin_w(a, b, bits_))
FD_V_ALL(FD_V2, smax, smax_w(a, b, bits_))
FD_V_ALL(FD_V2, addsatu, addsat_u_w(a, b, bits_))
FD_V_ALL(FD_V2, subsatu, subsat_u_w(a, b, bits_))
FD_V_ALL(FD_V2, addsats, addsat_s_w(a, b, bits_))
FD_V_ALL(FD_V2, subsats, subsat_s_w(a, b, bits_))
FD_V_ALL(FD_V2, eq, a == b ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, ne, a != b ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, ult, a < b ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, ule, a <= b ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, ugt, a > b ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, uge, a >= b ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, slt, sext(a, bits_) < sext(b, bits_) ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, sle, sext(a, bits_) <= sext(b, bits_) ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, sgt, sext(a, bits_) > sext(b, bits_) ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, sge, sext(a, bits_) >= sext(b, bits_) ? fdp_mask(bits_) : 0)
FD_V_ALL(FD_V2, shlv, shl_w(a, b, bits_))
FD_V_ALL(FD_V2, lshrv, lshr_w(a, b, bits_))
FD_V_ALL(FD_V2, ashrv, ashr_w(a, b, bits_))
FD_V_ALL(FD_V2, rolv, rol_w(a, b, bits_))
FD_V_ALL(FD_V2, rorv, ror_w(a, b, bits_))
FD_V_ALL(FD_VS, shl, shl_w(a, b, bits_))
FD_V_ALL(FD_VS, lshr, lshr_w(a, b, bits_))
FD_V_ALL(FD_VS, ashr, ashr_w(a, b, bits_))
FD_V_ALL(FD_VS, rol, rol_w(a, b, bits_))
FD_V_ALL(FD_VS, ror, ror_w(a, b, bits_))
FD_V_ALL(FD_V1, not, ~a)
FD_V_ALL(FD_V1, neg, -a)
FD_V_ALL(FD_V1, clz, clz_w(a, bits_))
FD_V_ALL(FD_V1, ctz, ctz_w(a, bits_))
FD_V_ALL(FD_V1, popcnt, popcnt_w(a, bits_))
FD_V_ALL(FD_V1, bswap, bswap_w(a, bits_))

/* A lane of `a` where the most significant bit of the mask lane is set, else of `b`. */
#define FD_VSEL(NAME, L, N, BODY)                                                                  \
    FD_INLINE uint128_t v_select##L##x##N(uint128_t m_, uint128_t a_, uint128_t b_) {            \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < N; i_++) {                                                    \
            uint128_t lane_ = FD_LANE(m_, i_, L) >> (L - 1) ? FD_LANE(a_, i_, L) : FD_LANE(b_, i_, L); \
            r_ |= lane_ << (L * i_);                                                             \
        }                                                                                        \
        return r_;                                                                               \
    }
FD_V_ALL(FD_VSEL, select, 0)

/* Lane `i` of the result is lane `t_i` of `a` (0 .. N-1) then `b` (N .. 2N-1); -1 is a zero lane. */
#define FD_VSHUF(NAME, L, N, BODY)                                                                 \
    FD_INLINE uint128_t v_shuffle##L##x##N(uint128_t a_, uint128_t b_, ...) {                    \
        __builtin_va_list table_;                                                                \
        __builtin_va_start(table_, b_);                                                          \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < N; i_++) {                                                    \
            int t_ = __builtin_va_arg(table_, int);                                              \
            uint128_t lane_ = t_ < 0 ? 0 : t_ < N ? FD_LANE(a_, t_, L) : FD_LANE(b_, t_ - N, L); \
            r_ |= lane_ << (L * i_);                                                             \
        }                                                                                        \
        __builtin_va_end(table_);                                                                \
        return r_;                                                                               \
    }
FD_V_ALL(FD_VSHUF, shuffle, 0)

/* Float lanes: `a`, `b` are the lanes as float (32x4) or double (64x2). */
#define FD_VF2(NAME, BODY)                                                                         \
    FD_INLINE uint128_t v_##NAME##32x4(uint128_t a_, uint128_t b_) {                             \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < 4; i_++) {                                                    \
            float a = as_f32((uint32_t)FD_LANE(a_, i_, 32)), b = as_f32((uint32_t)FD_LANE(b_, i_, 32)); \
            r_ |= (uint128_t)(uint32_t)(BODY(float, f32)) << (32 * i_);                          \
        }                                                                                        \
        return r_;                                                                               \
    }                                                                                            \
    FD_INLINE uint128_t v_##NAME##64x2(uint128_t a_, uint128_t b_) {                             \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < 2; i_++) {                                                    \
            double a = as_f64((uint64_t)FD_LANE(a_, i_, 64)), b = as_f64((uint64_t)FD_LANE(b_, i_, 64)); \
            r_ |= (uint128_t)(uint64_t)(BODY(double, f64)) << (64 * i_);                         \
        }                                                                                        \
        return r_;                                                                               \
    }
#define FD_VF1(NAME, BODY)                                                                         \
    FD_INLINE uint128_t v_##NAME##32x4(uint128_t a_) {                                           \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < 4; i_++) {                                                    \
            float a = as_f32((uint32_t)FD_LANE(a_, i_, 32));                                     \
            r_ |= (uint128_t)(uint32_t)(BODY(float, f32)) << (32 * i_);                          \
        }                                                                                        \
        return r_;                                                                               \
    }                                                                                            \
    FD_INLINE uint128_t v_##NAME##64x2(uint128_t a_) {                                           \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < 2; i_++) {                                                    \
            double a = as_f64((uint64_t)FD_LANE(a_, i_, 64));                                    \
            r_ |= (uint128_t)(uint64_t)(BODY(double, f64)) << (64 * i_);                         \
        }                                                                                        \
        return r_;                                                                               \
    }
#define FD_BITS_OF(T, F, x) (sizeof(T) == 4 ? (uint64_t)as_u32((float)(x)) : as_u64((double)(x)))
#define FD_MASK_OF(T, cond) ((cond) ? (sizeof(T) == 4 ? (uint64_t)UINT32_MAX : UINT64_MAX) : 0)
#define FD_FADD(T, F) FD_BITS_OF(T, F, (T)(a + b))
#define FD_FSUB(T, F) FD_BITS_OF(T, F, (T)(a - b))
#define FD_FMUL(T, F) FD_BITS_OF(T, F, (T)(a * b))
#define FD_FDIV(T, F) FD_BITS_OF(T, F, (T)(a / b))
#define FD_FMIN_X86(T, F) FD_BITS_OF(T, F, F##_min_x86(a, b))
#define FD_FMAX_X86(T, F) FD_BITS_OF(T, F, F##_max_x86(a, b))
#define FD_FMIN_IEEE(T, F) FD_BITS_OF(T, F, F##_min_ieee(a, b))
#define FD_FMAX_IEEE(T, F) FD_BITS_OF(T, F, F##_max_ieee(a, b))
#define FD_FMIN_NUM(T, F) FD_BITS_OF(T, F, F##_min_num(a, b))
#define FD_FMAX_NUM(T, F) FD_BITS_OF(T, F, F##_max_num(a, b))
#define FD_FSQRT(T, F) FD_BITS_OF(T, F, F##_sqrt(a))
#define FD_FNEG(T, F) FD_BITS_OF(T, F, -a)
#define FD_FABS(T, F) FD_BITS_OF(T, F, F##_abs(a))
#define FD_OEQ(T, F) FD_MASK_OF(T, a == b)
#define FD_OGT(T, F) FD_MASK_OF(T, a > b)
#define FD_OGE(T, F) FD_MASK_OF(T, a >= b)
#define FD_OLT(T, F) FD_MASK_OF(T, a < b)
#define FD_OLE(T, F) FD_MASK_OF(T, a <= b)
#define FD_ONE(T, F) FD_MASK_OF(T, __builtin_islessgreater(a, b))
#define FD_ORD(T, F) FD_MASK_OF(T, !__builtin_isunordered(a, b))
#define FD_UNO(T, F) FD_MASK_OF(T, __builtin_isunordered(a, b))
#define FD_UEQ(T, F) FD_MASK_OF(T, !__builtin_islessgreater(a, b))
#define FD_UGT(T, F) FD_MASK_OF(T, !(a <= b))
#define FD_UGE(T, F) FD_MASK_OF(T, !(a < b))
#define FD_ULT(T, F) FD_MASK_OF(T, !(a >= b))
#define FD_ULE(T, F) FD_MASK_OF(T, !(a > b))
#define FD_UNE(T, F) FD_MASK_OF(T, !(a == b))
FD_VF2(fadd, FD_FADD)
FD_VF2(fsub, FD_FSUB)
FD_VF2(fmul, FD_FMUL)
FD_VF2(fdiv, FD_FDIV)
FD_VF2(fmin_x86_, FD_FMIN_X86)
FD_VF2(fmax_x86_, FD_FMAX_X86)
FD_VF2(fmin_ieee, FD_FMIN_IEEE)
FD_VF2(fmax_ieee, FD_FMAX_IEEE)
FD_VF2(fmin_num, FD_FMIN_NUM)
FD_VF2(fmax_num, FD_FMAX_NUM)
FD_VF1(fsqrt, FD_FSQRT)
FD_VF1(fneg, FD_FNEG)
FD_VF1(fabs, FD_FABS)
FD_VF2(fcmp_oeq, FD_OEQ)
FD_VF2(fcmp_ogt, FD_OGT)
FD_VF2(fcmp_oge, FD_OGE)
FD_VF2(fcmp_olt, FD_OLT)
FD_VF2(fcmp_ole, FD_OLE)
FD_VF2(fcmp_one, FD_ONE)
FD_VF2(fcmp_ord, FD_ORD)
FD_VF2(fcmp_uno, FD_UNO)
FD_VF2(fcmp_ueq, FD_UEQ)
FD_VF2(fcmp_ugt, FD_UGT)
FD_VF2(fcmp_uge, FD_UGE)
FD_VF2(fcmp_ult, FD_ULT)
FD_VF2(fcmp_ule, FD_ULE)
FD_VF2(fcmp_une, FD_UNE)


/* Lane conversions: `v_<op><from>to<to>x<lanes>` (operand lanes of `from` bits, result lanes of
 * `to` bits), returning the result's exact type; float lane conversions on 32/64-bit lanes. */
#define FD_VCONV(NAME, FROM, TO, N, RT, BODY)                                                      \
    FD_INLINE RT v_##NAME##FROM##to##TO##x##N(uint128_t a_) {                                    \
        const unsigned from_ = FROM, to_ = TO;                                                   \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < N; i_++) {                                                    \
            uint128_t a = FD_LANE(a_, i_, FROM);                                                 \
            r_ |= ((uint128_t)(BODY) & fdp_mask(TO)) << (TO * i_);                               \
        }                                                                                        \
        (void)from_;                                                                             \
        (void)to_;                                                                               \
        return (RT)r_;                                                                           \
    }
#define FD_VWIDEN(NAME, BODY)                                                                      \
    FD_VCONV(NAME, 8, 16, 8, uint128_t, BODY) FD_VCONV(NAME, 8, 32, 4, uint128_t, BODY)          \
    FD_VCONV(NAME, 8, 64, 2, uint128_t, BODY) FD_VCONV(NAME, 16, 32, 4, uint128_t, BODY)         \
    FD_VCONV(NAME, 16, 64, 2, uint128_t, BODY) FD_VCONV(NAME, 32, 64, 2, uint128_t, BODY)
#define FD_VNARROW(NAME, BODY)                                                                     \
    FD_VCONV(NAME, 16, 8, 8, uint64_t, BODY) FD_VCONV(NAME, 32, 8, 4, uint32_t, BODY)            \
    FD_VCONV(NAME, 64, 8, 2, uint16_t, BODY) FD_VCONV(NAME, 32, 16, 4, uint64_t, BODY)           \
    FD_VCONV(NAME, 64, 16, 2, uint32_t, BODY) FD_VCONV(NAME, 64, 32, 2, uint64_t, BODY)
FD_VWIDEN(zext, a)
FD_VWIDEN(sext, (uint128_t)sext(a, from_))
FD_VNARROW(trunc, a)
FD_VNARROW(truncsatu, truncsat_u_w(a, to_))
FD_VNARROW(truncsats, truncsat_s_w(sext(a, from_), to_))
FD_VNARROW(truncsatsu, truncsat_su_w(sext(a, from_), to_))

#define FD_VF_CONV(NAME, BODY32, BODY64)                                                          \
    FD_INLINE uint128_t v_##NAME##32x4(uint128_t a_) {                                           \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < 4; i_++) {                                                    \
            uint32_t a = (uint32_t)FD_LANE(a_, i_, 32);                                          \
            r_ |= (uint128_t)(uint32_t)(BODY32) << (32 * i_);                                    \
        }                                                                                        \
        return r_;                                                                               \
    }                                                                                            \
    FD_INLINE uint128_t v_##NAME##64x2(uint128_t a_) {                                           \
        uint128_t r_ = 0;                                                                        \
        for (unsigned i_ = 0; i_ < 2; i_++) {                                                    \
            uint64_t a = (uint64_t)FD_LANE(a_, i_, 64);                                          \
            r_ |= (uint128_t)(uint64_t)(BODY64) << (64 * i_);                                    \
        }                                                                                        \
        return r_;                                                                               \
    }
FD_VF_CONV(sitof, as_u32((float)(int32_t)a), as_u64((double)(int64_t)a))
FD_VF_CONV(uitof, as_u32((float)a), as_u64((double)a))
FD_VF_CONV(ftosi_rtz, f32_to_i32_trunc(as_f32(a)), f64_to_i64_trunc(as_f64(a)))
FD_VF_CONV(ftosi_rne, f32_to_i32_nearest(as_f32(a)), f64_to_i64_nearest(as_f64(a)))
FD_VF_CONV(ftoui_rtz, f32_to_u32_trunc(as_f32(a)), f64_to_u64_trunc(as_f64(a)))
FD_VF_CONV(ftoui_rne, f32_to_u32_nearest(as_f32(a)), f64_to_u64_nearest(as_f64(a)))
/* binary32 lanes to binary64 lanes, and back (the result is the low 64 bits). */
FD_INLINE uint128_t v_fconvert32to64x2(uint64_t a_) {
    return (uint128_t)as_u64((double)as_f32((uint32_t)a_)) | (uint128_t)as_u64((double)as_f32((uint32_t)(a_ >> 32))) << 64;
}
FD_INLINE uint64_t v_fconvert64to32x2(uint128_t a_) {
    return (uint64_t)as_u32((float)as_f64((uint64_t)a_)) | (uint64_t)as_u32((float)as_f64((uint64_t)(a_ >> 64))) << 32;
}

#endif
