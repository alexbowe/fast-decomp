//! Demangling: every scheme on names whose full form is checked against `c++filt` (binutils
//! 2.44) and `undname`-style output, the short forms, identifiers and kinds, and malformed
//! input.

use super::*;

/// (mangled, full as `c++filt` prints it, short, identifier, kinds).
const ITANIUM: &[(&str, &str, &str, &str, &str)] = &[
    ("_ZNK4Rect4areaEv", "Rect::area() const", "Rect::area", "Rect__area", "function"),
    ("_ZN4RectC2Eii", "Rect::Rect(int, int)", "Rect::Rect", "Rect__Rect_base", "function,ctor"),
    ("_ZN4RectD0Ev", "Rect::~Rect()", "Rect::~Rect", "Rect__dtor_deleting", "function,dtor"),
    ("_ZN4RectD1Ev", "Rect::~Rect()", "Rect::~Rect", "Rect__dtor", "function,dtor"),
    (
        "_ZN5Godot4Node12add_child_toEPS0_b",
        "Godot::Node::add_child_to(Godot::Node*, bool)",
        "Godot::Node::add_child_to",
        "Godot__Node__add_child_to",
        "function",
    ),
    (
        "_ZNSt6vectorIiSaIiEE9push_backERKi",
        "std::vector<int, std::allocator<int> >::push_back(int const&)",
        "std::vector<int, std::allocator<int> >::push_back",
        "std__vector_int_std_allocator_int__push_back",
        "function",
    ),
    (
        "_ZNSt3mapIiSt6vectorIPKcSaIS2_EESt4lessIiESaISt4pairIKiS4_EEE2atERS8_",
        "std::map<int, std::vector<char const*, std::allocator<char const*> >, std::less<int>, std::allocator<std::pair<int const, std::vector<char const*, std::allocator<char const*> > > > >::at(int const&)",
        "std::map<…>::at",
        "std__map_T1e76f84a__at",
        "function",
    ),
    (
        "_ZN12_GLOBAL__N_13fooEv",
        "(anonymous namespace)::foo()",
        "(anonymous namespace)::foo",
        "anon__foo",
        "function",
    ),
    ("_ZN3fooB5cxx11Ev", "foo[abi:cxx11]()", "foo", "foo", "function"),
    (
        "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv",
        "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::size() const",
        "std::__cxx11::basic_string<…>::size",
        "std__cxx11__basic_string_Td574ab64__size",
        "function",
    ),
    (
        "_ZplRK7ComplexS1_",
        "operator+(Complex const&, Complex const&)",
        "operator+",
        "operator_add",
        "function,operator",
    ),
    (
        "_ZN7ComplexaSEOS_",
        "Complex::operator=(Complex&&)",
        "Complex::operator=",
        "Complex__operator_assign",
        "function,operator",
    ),
    ("_ZN1AcviEv", "A::operator int()", "A::operator int", "A__operator_int", "function,operator,conversion"),
    (
        "_ZN1AcvT_IiEEv",
        "A::operator int<int>()",
        "A::operator int<int>",
        "A__operator_int_int",
        "function,operator,conversion,template",
    ),
    ("_ZN1AclEii", "A::operator()(int, int)", "A::operator()", "A__operator_call", "function,operator"),
    ("_ZN1AixEm", "A::operator[](unsigned long)", "A::operator[]", "A__operator_index", "function,operator"),
    ("_ZnwmPv", "operator new(unsigned long, void*)", "operator new", "operator_new", "function,operator"),
    (
        "_ZdlPvm",
        "operator delete(void*, unsigned long)",
        "operator delete",
        "operator_delete",
        "function,operator",
    ),
    ("_ZTV4Rect", "vtable for Rect", "vtable for Rect", "Rect__vtable", "vtable"),
    ("_ZTI4Rect", "typeinfo for Rect", "typeinfo for Rect", "Rect__typeinfo", "typeinfo"),
    ("_ZTS4Rect", "typeinfo name for Rect", "typeinfo name for Rect", "Rect__typeinfo_name", "typeinfo-name"),
    ("_ZTT7Derived", "VTT for Derived", "VTT for Derived", "Derived__VTT", "vtt"),
    (
        "_ZThn16_N7Derived1fEv",
        "non-virtual thunk to Derived::f()",
        "non-virtual thunk to Derived::f",
        "Derived__f__thunk",
        "function,thunk",
    ),
    (
        "_ZTv0_n24_N7DerivedD1Ev",
        "virtual thunk to Derived::~Derived()",
        "virtual thunk to Derived::~Derived",
        "Derived__dtor__vthunk",
        "function,dtor,thunk",
    ),
    ("_ZGVZ4mainE1x", "guard variable for main::x", "guard variable for main::x", "main__x__guard", "guard"),
    ("_ZZ4mainE1x_0", "main::x", "main::x", "main__x", "local"),
    ("_ZZ4mainEs", "main::string literal", "main::string literal", "main__string_literal", "local"),
    (
        "_ZZ4mainENKUlvE_clEv",
        "main::{lambda()#1}::operator()() const",
        "main::{lambda#1}::operator()",
        "main__lambda_1__operator_call",
        "function,operator,local",
    ),
    (
        "_ZZ4mainENKUliE0_clEi",
        "main::{lambda(int)#2}::operator()(int) const",
        "main::{lambda#2}::operator()",
        "main__lambda_2__operator_call",
        "function,operator,local",
    ),
    (
        "_ZZ1fvENKUlRKT_E_clIiEEDaS2_",
        "auto f()::{lambda(auto:1 const&)#1}::operator()<int>({lambda(auto:1 const&)#1}) const",
        "f::{lambda#1}::operator()<int>",
        "f__lambda_1__operator_call_int",
        "function,operator,local,template",
    ),
    (
        "_Z1fPFviEPA10_iM1AFivEM1Ai",
        "f(void (*)(int), int (*) [10], int (A::*)(), int A::*)",
        "f",
        "f",
        "function",
    ),
    ("_Z1fRA24_KcOi", "f(char const (&) [24], int&&)", "f", "f", "function"),
    ("_Z1fIJicEEvDpT_", "void f<int, char>(int, char)", "f<int, char>", "f_int_char", "function,template"),
    ("_Z1fIJEEvDpT_", "void f<>()", "f<>", "f", "function,template"),
    ("_Z3maxIiET_S0_S0_", "int max<int>(int, int)", "max<int>", "max_int", "function,template"),
    (
        "_ZN1AIiE1fIcEEvT_",
        "void A<int>::f<char>(char)",
        "A<int>::f<char>",
        "A_int__f_char",
        "function,template",
    ),
    (
        "_Z1fILi5ELb1ELm18446744073709551615EEvv",
        "void f<5, true, 18446744073709551615ul>()",
        "f<5, true, 18446744073709551615ul>",
        "f_5_true_18446744073709551615ul",
        "function,template",
    ),
    ("_Z1fILin3EEvv", "void f<-3>()", "f<-3>", "f_neg_3", "function,template"),
    ("_Z1fIXplLi1ELi2EEEvv", "void f<(1)+(2)>()", "f<(1)+(2)>", "f_1_2", "function,template"),
    (
        "_Z1fIiEDTplfp_fp_ET_",
        "decltype ({parm#1}+{parm#1}) f<int>(int)",
        "f<int>",
        "f_int",
        "function,template",
    ),
    ("_Z1fPVKi", "f(int const volatile*)", "f", "f", "function"),
    ("_Z1fDv4_f", "f(float __vector(4))", "f", "f", "function"),
    (
        "_Z1fSt6vectorIiSaIiEESsSiSoSd",
        "f(std::vector<int, std::allocator<int> >, std::basic_string<char, std::char_traits<char>, std::allocator<char> >, std::basic_istream<char, std::char_traits<char> >, std::basic_ostream<char, std::char_traits<char> >, std::basic_iostream<char, std::char_traits<char> >)",
        "f",
        "f",
        "function",
    ),
    (
        "_ZNSoD1Ev",
        "std::basic_ostream<char, std::char_traits<char> >::~basic_ostream()",
        "std::ostream::~basic_ostream",
        "std__ostream__dtor",
        "function,dtor",
    ),
    (
        "_ZNSsC1EPKcRKSaIcE",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string(char const*, std::allocator<char> const&)",
        "std::string::basic_string",
        "std__string__basic_string",
        "function,ctor",
    ),
    ("_Z3barv.cold", "bar() [clone .cold]", "bar [clone .cold]", "bar_cold", "function,clone"),
    ("_Z3barv.isra.0", "bar() [clone .isra.0]", "bar [clone .isra.0]", "bar_isra_0", "function,clone"),
    (
        "_Z3barv.constprop.0.isra.0",
        "bar() [clone .constprop.0] [clone .isra.0]",
        "bar [clone .constprop.0] [clone .isra.0]",
        "bar_constprop_0_isra_0",
        "function,clone",
    ),
    ("_Z3barv.part.0", "bar() [clone .part.0]", "bar [clone .part.0]", "bar_part_0", "function,clone"),
    (
        "_ZN2v88internal12_GLOBAL__N_1L21kLongShortNarrowEnumsE",
        "v8::internal::(anonymous namespace)::kLongShortNarrowEnums",
        "v8::internal::(anonymous namespace)::kLongShortNarrowEnums",
        "v8__internal__anon__kLongShortNarrowEnums",
        "",
    ),
    ("_ZL3bazv", "baz()", "baz", "baz", "function"),
    (
        "_ZN1N1fIiEEvT_PFvS1_E",
        "void N::f<int>(int, void (*)(int))",
        "N::f<int>",
        "N__f_int",
        "function,template",
    ),
    ("_Z1fPFPFivEvE", "f(int (*(*)())())", "f", "f", "function"),
    (
        "_ZTCN10__cxxabiv117__class_type_infoE0_NS_16__shim_type_infoE",
        "construction vtable for __cxxabiv1::__shim_type_info-in-__cxxabiv1::__class_type_info",
        "construction vtable for __cxxabiv1::__shim_type_info-in-__cxxabiv1::__class_type_info",
        "__cxxabiv1__shim_type_info_in___cxxabiv1__class_type_info__construction_vtable",
        "vtt",
    ),
    (
        "_ZTHN3foo3barE",
        "TLS init function for foo::bar",
        "TLS init function for foo::bar",
        "foo__bar__tls_init",
        "tls",
    ),
    (
        "_ZTWN3foo3barE",
        "TLS wrapper function for foo::bar",
        "TLS wrapper function for foo::bar",
        "foo__bar__tls_wrapper",
        "tls",
    ),
    ("_Z1fM1AKFvvE", "f(void (A::*)() const)", "f", "f", "function"),
    ("_Z1fM1AFvvREOS_", "f(void (A::*)() &, A&&)", "f", "f", "function"),
    (
        "_Z1fIZ4mainEUlvE_EvT_",
        "void f<main::{lambda()#1}>(main::{lambda()#1})",
        "f<main::{lambda#1}>",
        "f_main_lambda_1",
        "function,template",
    ),
    (
        "_ZNKSt8functionIFvvEEclEv",
        "std::function<void ()>::operator()() const",
        "std::function<void ()>::operator()",
        "std__function_void__operator_call",
        "function,operator",
    ),
    (
        "_ZSt4moveIRiEONSt16remove_referenceIT_E4typeEOS2_",
        "std::remove_reference<int&>::type&& std::move<int&>(int&)",
        "std::move<int&>",
        "std__move_int_ref",
        "function,template",
    ),
];

fn kinds(kind: Kind) -> String {
    kind.names().collect::<Vec<_>>().join(",")
}

#[test]
fn itanium_names() {
    let mut d = Demangler::new();
    for &(raw, full, short, ident, kind) in ITANIUM {
        let n = d.demangle(raw, Format::Elf);
        assert_eq!(n.scheme, Scheme::Itanium, "{raw}");
        assert_eq!((n.full, n.short, n.ident, kinds(n.kind).as_str()), (full, short, ident, kind), "{raw}");
    }
}

#[test]
fn parameters_tell_overloads_apart() {
    let mut d = Demangler::new();
    assert_eq!(d.demangle("_ZN4Rect4areaEi", Format::Elf).params, "(int)");
    assert_eq!(d.demangle("_ZNK4Rect4areaEv", Format::Elf).params, "() const");
    assert_eq!(d.demangle("_ZN4Rect4areaEOS_", Format::Elf).params, "(Rect&&)");
    assert_eq!(d.demangle("_ZTV4Rect", Format::Elf).params, "");
    assert_eq!(d.demangle("main", Format::Elf).params, "");
}

#[test]
fn decorations() {
    let mut d = Demangler::new();
    // ELF versions stay in the full form only.
    let n = d.demangle("_Znwm@GLIBCXX_3.4", Format::Elf);
    assert_eq!(
        (n.full, n.short, n.ident),
        ("operator new(unsigned long)@GLIBCXX_3.4", "operator new", "operator_new")
    );
    let n = d.demangle("stdout@GLIBC_2.2.5", Format::Elf);
    assert_eq!(
        (n.scheme, n.full, n.short, n.ident),
        (Scheme::Plain, "stdout@GLIBC_2.2.5", "stdout", "stdout")
    );
    assert_eq!(canonical("stdout@@GLIBC_2.2.5", Format::Elf), "stdout");
    // Mach-O's leading underscore.
    let n = d.demangle("__ZN4Rect4areaEv", Format::MachO);
    assert_eq!(n.full, "Rect::area()");
    let n = d.demangle("_main", Format::MachO);
    assert_eq!((n.full, n.ident), ("main", "main"));
    // PE import slots.
    let n = d.demangle("__imp__ZN4Rect4areaEv", Format::Pe);
    assert_eq!((n.full, n.ident), ("__imp_Rect::area()", "__imp_Rect__area"));
    assert!(n.kind.contains(Kind::IMPORT_SLOT));
    // `@` is part of MSVC names, never a version.
    assert_eq!(d.demangle("?f@@YAXXZ", Format::Pe).full, "void f(void)");
    // Plain names: kept; the identifier replaces what is not an identifier character.
    let n = d.demangle("yy_reduce.isra.0", Format::Elf);
    assert_eq!(
        (n.scheme, n.full, n.short, n.ident),
        (Scheme::Plain, "yy_reduce.isra.0", "yy_reduce.isra.0", "yy_reduce_isra_0")
    );
    assert_eq!(d.demangle("3d", Format::Elf).ident, "_3d");
}

#[test]
fn rust_names() {
    let mut d = Demangler::new();
    let n = d.demangle("_ZN4core3fmt5write17h0123456789abcdefE", Format::Elf);
    assert_eq!(
        (n.scheme, n.full, n.short, n.ident),
        (Scheme::Rust, "core::fmt::write::h0123456789abcdef", "core::fmt::write", "core__fmt__write")
    );
    assert_eq!(n.params, "h0123456789abcdef");
    // Without the hash, the same syntax is a C++ name.
    assert_eq!(d.demangle("_ZN4core3fmt5writeE", Format::Elf).scheme, Scheme::Itanium);
    // v0, with generic arguments, a trait implementation and a closure (rustc 1.100 output).
    let n = d.demangle("_RINvCshNomWfStjau_1r5totalNtB2_4RectEB2_", Format::Elf);
    assert_eq!(
        (n.full, n.short),
        ("r[cf49ea70618a10f0]::total::<r[cf49ea70618a10f0]::Rect>", "r::total::<r::Rect>")
    );
    assert_eq!(n.ident, "r__total_r_Rect");
    let n = d.demangle("_RNvXs_NtCs1234_7mycrate4implNtB4_4RectNtB4_5Shape4area", Format::Elf);
    assert_eq!(n.scheme, Scheme::Rust);
    assert!(n.ident.ends_with("__area"), "{}", n.ident);
    let n = d.demangle("_RNCNvCsgStHSCytQ6I_7mycrate4main0B3_", Format::Elf);
    assert_eq!((n.short, n.ident), ("mycrate::main::{closure#0}", "mycrate__main__closure_0"));
}

#[test]
fn msvc_names() {
    let mut d = Demangler::new();
    let cases = [
        ("?area@Rect@@QEBAHXZ", "int Rect::area(void) const", "Rect::area", "Rect__area", "function"),
        ("??0Window@@QEAA@XZ", "Window::Window(void)", "Window::Window", "Window__Window", "function,ctor"),
        (
            "??1Window@@UEAA@XZ",
            "virtual Window::~Window(void)",
            "Window::~Window",
            "Window__dtor",
            "function,dtor",
        ),
        ("??_7Window@@6B@", "const Window::`vftable'", "Window::`vftable'", "Window__vftable", "vtable"),
        ("??$g@H@@YAHH@Z", "int g<int>(int)", "g<int>", "g_int", "function,template"),
        (
            "??H@YA?AVA@@AEBV0@0@Z",
            "class A operator+(class A const&, class A const&)",
            "operator+",
            "operator_add",
            "function,operator",
        ),
        (
            "??_GWindow@@UEAAPEAXI@Z",
            "virtual void* Window::`scalar deleting destructor'(unsigned int)",
            "Window::`scalar deleting destructor'",
            "Window__scalar_deleting_destructor",
            "function,dtor",
        ),
        (
            "?Get@?$Pool@UStation@@$0BAA@@@QEAAPEAUStation@@I@Z",
            "struct Station* Pool<struct Station, 256>::Get(unsigned int)",
            "Pool<struct Station, 256>::Get",
            "Pool_struct_Station_256__Get",
            "function",
        ),
        (
            "?func@?A0x1234@@YAXXZ",
            "void `anonymous namespace'::func(void)",
            "`anonymous namespace'::func",
            "anon__func",
            "function",
        ),
        ("??_C@_05CJBACGMB@hello?$AA@", "`string'", "`string'", "string", "string"),
    ];
    for (raw, full, short, ident, kind) in cases {
        let n = d.demangle(raw, Format::Pe);
        assert_eq!(n.scheme, Scheme::Msvc, "{raw}");
        assert_eq!((n.full, n.short, n.ident, kinds(n.kind).as_str()), (full, short, ident, kind), "{raw}");
    }
    assert_eq!(d.demangle("?area@Rect@@QEBAHXZ", Format::Pe).params, "(void) const");
}

#[test]
fn rtti_class_names() {
    let mut d = Demangler::new();
    let cases: [(&[u8], &str, &str); 10] = [
        (b"9Separator", "Separator", "Separator"),
        (b"N5Godot4NodeE", "Godot::Node", "Godot__Node"),
        (b"St9type_info", "std::type_info", "std__type_info"),
        (b"N12_GLOBAL__N_15LocalE", "(anonymous namespace)::Local", "anon__Local"),
        (b"6VectorIiE", "Vector<int>", "Vector_int"),
        (b".?AVWindow@@", "Window", "Window"),
        (b".?AV?$Pool@UStation@@$0BAA@@@", "Pool<struct Station, 256>", "Pool_struct_Station_256"),
        // Plain names, read without the demangler (it refuses a name ending in a digit).
        (b".?AVI2@@", "I2", "I2"),
        (b".?AUInner@Outer@ns@@", "ns::Outer::Inner", "ns__Outer__Inner"),
        (b".?AVSpriteLoader8bpp@@", "SpriteLoader8bpp", "SpriteLoader8bpp"),
    ];
    for (raw, full, ident) in cases {
        let n = d.rtti_class(raw).unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(raw)));
        assert_eq!((n.full, n.ident), (full, ident), "{}", String::from_utf8_lossy(raw));
    }
    for bad in [&b""[..], b"9Sep", b"N5Godot", b".?AV", b".?AVWin\xffdow@@", b"\x00"] {
        assert!(d.rtti_class(bad).is_none(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn not_mangled_or_malformed_names_stay_raw() {
    let mut d = Demangler::new();
    for raw in [
        "_Z",
        "_ZN",
        "_Z3fo",
        "_ZN3fooE3",
        "_Z1fS_",
        "_Z1fT_v",
        "_ZTV",
        "_Z3fooILi",
        "?",
        "??@",
        "_R",
        "_RNv",
        "main",
    ] {
        let n = d.demangle(raw, Format::Elf);
        assert_eq!((n.scheme, n.full), (Scheme::Plain, raw), "{raw}");
    }
}

/// `S<n>_` for the substitution at index `i`.
fn seq(i: usize) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if i == 0 {
        return "S_".to_string();
    }
    let mut n = i - 1;
    let mut digits = Vec::new();
    loop {
        digits.push(DIGITS[n % 36]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    digits.reverse();
    format!("S{}_", String::from_utf8(digits).unwrap())
}

#[test]
fn long_output_is_cut_and_marked() {
    // Parameter k is `std::pair<P, P>` of parameter k - 1: 2^20 copies of `int` to print.
    let mut name = String::from("_Z1fSt4pairIiiE");
    for k in 1..20 {
        name.push_str(&format!("St4pairI{s}{s}E", s = seq(2 * k - 1)));
    }
    let mut d = Demangler::new();
    let n = d.demangle(&name, Format::Elf);
    assert!(n.kind.contains(Kind::TRUNCATED), "{}", n.full);
    assert!(n.full.len() <= 4096 + 3 && n.full.ends_with('\u{2026}'));
    assert!(
        n.full.starts_with("f(std::pair<int, int>, std::pair<std::pair<int, int>, std::pair<int, int> >")
    );
}

#[test]
fn delphi_class_names_are_sanitized() {
    let mut d = Demangler::new();
    let simple = d.delphi_class(b"TWidget").expect("simple");
    assert_eq!((simple.full, simple.short, simple.ident), ("TWidget", "TWidget", "TWidget"));

    let generic = d
        .delphi_class(b"TDictionary<System.Classes.TComponent,Vcl.Themes.TStyleHook>.TPairEnumerator")
        .expect("generic");
    assert_eq!(generic.full, "TDictionary<System.Classes.TComponent,Vcl.Themes.TStyleHook>.TPairEnumerator");
    assert_eq!(generic.short, "TPairEnumerator");
    assert_eq!(
        generic.ident,
        "TDictionary_System__Classes__TComponent_Vcl__Themes__TStyleHook__TPairEnumerator"
    );

    assert!(d.delphi_class(b"").is_none());
    assert!(d.delphi_class(b"1Invalid").is_none());
    assert!(d.delphi_class(b"Has Space").is_none());
}

#[test]
fn swift_demangling() {
    let mut d = Demangler::new();
    let cases = [
        (
            "_$s10Foundation12NotificationV36_unconditionallyBridgeFromObjectiveCyACSo14NSNotificationCSgFZ",
            "static Foundation.Notification._unconditionallyBridgeFromObjectiveC(NSNotification?) -> Foundation.Notification",
            "Foundation.Notification._unconditionallyBridgeFromObjectiveC",
            "Foundation__Notification__unconditionallyBridgeFromObjectiveC",
            "function",
        ),
        (
            "_$s10Foundation13URLComponentsV3url23resolvingAgainstBaseURLACSgAA0G0Vh_SbtcfC",
            "Foundation.URLComponents.__allocating_init(url: __shared Foundation.URL, resolvingAgainstBaseURL: Swift.Bool) -> Foundation.URLComponents?",
            "Foundation.URLComponents.__allocating_init",
            "Foundation__URLComponents__allocating_init",
            "function,ctor",
        ),
        (
            "_$s7SwiftUI12_FrameLayoutV5width6height9alignmentAC12CoreGraphics7CGFloatVSg_AjA9AlignmentVtcfC",
            "SwiftUI._FrameLayout.__allocating_init(width: CoreGraphics.CGFloat?, height: CoreGraphics.CGFloat?, alignment: SwiftUI.Alignment) -> SwiftUI._FrameLayout",
            "SwiftUI._FrameLayout.__allocating_init",
            "SwiftUI__FrameLayout__allocating_init",
            "function,ctor",
        ),
        (
            "_$s7SwiftUI13withAnimationyxAA0D0VSg_xyKXEtKlF",
            "SwiftUI.withAnimation(SwiftUI.Animation?, () throws -> A) throws -> A",
            "SwiftUI.withAnimation",
            "SwiftUI__withAnimation",
            "function",
        ),
        (
            "_$s7SwiftUI14EnvironmentKeyP12_valuesEqualySb5ValueQz_AFtFZTq",
            "method descriptor for static SwiftUI.EnvironmentKey._valuesEqual(A.Value, A.Value) -> Swift.Bool",
            "SwiftUI.EnvironmentKey._valuesEqual.method_descriptor",
            "SwiftUI__EnvironmentKey__valuesEqual__method_descriptor",
            "function,typeinfo",
        ),
        (
            "_$sScA15unownedExecutorScevgTj",
            "dispatch thunk of Swift.Actor.unownedExecutor.getter : Swift.UnownedSerialExecutor",
            "Swift.Actor.unownedExecutor.getter.dispatch_thunk",
            "Swift__Actor__unownedExecutor__getter__dispatch_thunk",
            "function,thunk",
        ),
        (
            "_$sScM6sharedScMvgZ",
            "static Swift.MainActor.shared.getter : Swift.MainActor",
            "Swift.MainActor.shared.getter",
            "Swift__MainActor__shared__getter",
            "function",
        ),
        (
            "_$s9SwiftData6SchemaC7VersionVyAESi_S2itcfC",
            "SwiftData.Schema.Version.__allocating_init(Swift.Int, Swift.Int, Swift.Int) -> SwiftData.Schema.Version",
            "SwiftData.Schema.Version.__allocating_init",
            "SwiftData__Schema__Version__allocating_init",
            "function,ctor",
        ),
        (
            "_$sBi64_WV",
            "value witness table for Builtin.Int64",
            "Builtin.Int64.value_witness",
            "Builtin__Int64__value_witness",
            "vtable",
        ),
        (
            "_$s10Calculator11AppDelegateC30applicationWillFinishLaunchingyy10Foundation12NotificationVF",
            "Calculator.AppDelegate.applicationWillFinishLaunching(Foundation.Notification) -> ()",
            "Calculator.AppDelegate.applicationWillFinishLaunching",
            "Calculator__AppDelegate__applicationWillFinishLaunching",
            "function",
        ),
        (
            "_$s10Calculator11AppDelegateCMa",
            "type metadata accessor for Calculator.AppDelegate",
            "Calculator.AppDelegate.metadata_accessor",
            "Calculator__AppDelegate__metadata_accessor",
            "function,typeinfo",
        ),
        (
            "$s4main3add1a1bS2i_SitF",
            "main.add(a: Swift.Int, b: Swift.Int) -> Swift.Int",
            "main.add",
            "main__add",
            "function",
        ),
        (
            "_TtC10Calculator11AppDelegate",
            "Calculator.AppDelegate",
            "Calculator.AppDelegate",
            "Calculator__AppDelegate",
            "",
        ),
    ];
    for (raw, full, short, ident, kind) in cases {
        let n = d.demangle(raw, Format::MachO);
        assert_eq!(n.scheme, Scheme::Swift, "{raw}");
        assert_eq!((n.full, n.short, n.ident, kinds(n.kind).as_str()), (full, short, ident, kind), "{raw}");
    }

    // ObjC-bridged Swift class helper (`_Tt...`)
    assert_eq!(
        crate::swift::demangle_objc_class("_TtC10Calculator11AppDelegate").as_deref(),
        Some("Calculator.AppDelegate")
    );
    assert_eq!(
        crate::swift::demangle_objc_class("_TtCC4App15Outer5Inner").as_deref(),
        Some("App1.Outer.Inner")
    );
    assert_eq!(crate::swift::demangle_objc_class("NSObject"), None);

    // Malformed Swift inputs stay raw without panicking.
    for bad in ["$s", "_$s", "$s999999999999999999999", "$sAA", "_$s10Foo", "_TtC", "_TtC9999"] {
        let n = d.demangle(bad, Format::MachO);
        assert_eq!(n.scheme, Scheme::Plain, "{bad}");
    }
}
