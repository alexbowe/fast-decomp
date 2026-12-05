//! The lookup rules on the embedded data: decorations, library identity, aliases, noreturn,
//! data symbols, record layouts and named constants.

use fd_libdata::{Abi, ArgRuleKind, CallConv, ConstantKind, Library, Prototype, Scalar};

fn declaration(library: &Library, prototype: &Prototype) -> String {
    library.declaration(prototype).to_string()
}

fn win64(name: &str, dll: Option<&str>) -> Option<String> {
    let library = Library::for_abi(Abi::Win64);
    library.lookup(name, dll).map(|prototype| declaration(library, prototype))
}

fn sysv(name: &str, soname: Option<&str>) -> Option<String> {
    let library = Library::for_abi(Abi::SysV);
    library.lookup(name, soname).map(|prototype| declaration(library, prototype))
}

fn darwin(name: &str, path: Option<&str>) -> Option<String> {
    let library = Library::for_abi(Abi::DarwinArm64);
    library.lookup(name, path).map(|prototype| declaration(library, prototype))
}

const LIBSYSTEM: Option<&str> = Some("/usr/lib/libSystem.B.dylib");

#[test]
fn windows_imports_resolve_by_dll() {
    let create_file = "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, \
                       LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, \
                       DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)";
    // DLL names compare without case, with or without a path or extension; `__imp_` is the
    // import pointer's decoration.
    for dll in ["KERNEL32.dll", "kernel32.dll", "Kernel32", "C:\\Windows\\System32\\KERNEL32.DLL"] {
        assert_eq!(win64("CreateFileW", Some(dll)).as_deref(), Some(create_file), "{dll}");
    }
    assert_eq!(win64("__imp_CreateFileW", Some("KERNEL32.dll")).as_deref(), Some(create_file));
    assert_eq!(win64("CreateFileW", None).as_deref(), Some(create_file));
    // The same function through the DLLs kernel32 forwards to or is reached by.
    for dll in ["KERNELBASE.dll", "api-ms-win-core-file-l1-1-0.dll", "ntdll.dll"] {
        assert_eq!(win64("CreateFileW", Some(dll)).as_deref(), Some(create_file), "{dll}");
    }
    // A DLL the data does not describe exports its own functions, whatever their names.
    assert_eq!(win64("CreateFileW", Some("game_helpers.dll")), None);
    assert_eq!(win64("CreateFileW", Some("steam_api64.dll")), None);
    assert_eq!(win64("NoSuchFunction", Some("KERNEL32.dll")), None);

    // The A and W forms are separate functions with their own string types.
    let library = Library::for_abi(Abi::Win64);
    let narrow = library.lookup("CreateFileA", Some("KERNEL32.dll")).expect("CreateFileA");
    let wide = library.lookup("CreateFileW", Some("KERNEL32.dll")).expect("CreateFileW");
    let pointee_bits = |prototype: &Prototype| {
        let types = library.types(prototype);
        let first = library.params(prototype)[0].ty;
        match types.get(types.strip_typedefs(first)) {
            fd_libdata::Type::Pointer { to, const_pointee: true } => types.scalar(to),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(pointee_bits(narrow), Some(Scalar::Int { bits: 8, signed: true }));
    assert_eq!(pointee_bits(wide), Some(Scalar::Int { bits: 16, signed: false }));
    assert_eq!(library.family(wide), "kernel32");
    assert_eq!(library.header(wide), "fileapi.h");
    assert!(library.provenance(wide).contains("mingw-w64"));
    // `long` is 32 bits on Win64: DWORD is `unsigned long`.
    let types = library.types(wide);
    assert_eq!(types.scalar(library.params(wide)[1].ty), Some(Scalar::Int { bits: 32, signed: false }));
    assert_eq!(types.display(types.strip_typedefs(library.params(wide)[1].ty)).to_string(), "unsigned long");

    // Functions of the DLLs a game imports.
    for (name, dll) in [
        ("CreateWindowExW", "USER32.dll"),
        ("SwapBuffers", "GDI32.dll"),
        ("CoCreateInstance", "ole32.dll"),
        ("SysAllocString", "OLEAUT32.dll"),
        ("SHGetFolderPathW", "SHELL32.dll"),
        ("DirectInput8Create", "DINPUT8.dll"),
        ("XInputGetState", "XINPUT1_4.dll"),
        ("DwmFlush", "dwmapi.dll"),
        ("wglCreateContext", "OPENGL32.dll"),
        ("glViewport", "OPENGL32.dll"),
        ("timeGetTime", "WINMM.dll"),
        ("WSAStartup", "WS2_32.dll"),
        ("BCryptGenRandom", "bcrypt.dll"),
        ("RegOpenKeyExW", "ADVAPI32.dll"),
        ("ImmGetContext", "IMM32.dll"),
        ("GetAdaptersAddresses", "IPHLPAPI.DLL"),
        ("SymFromAddr", "dbghelp.dll"),
        ("PathFileExistsW", "SHLWAPI.dll"),
        ("D3D11CreateDevice", "d3d11.dll"),
        ("CreateDXGIFactory1", "dxgi.dll"),
        ("WinHttpOpen", "WINHTTP.dll"),
    ] {
        assert!(win64(name, Some(dll)).is_some(), "{dll}!{name}");
    }
    assert_eq!(
        win64("XInputGetState", Some("XINPUT1_4.dll")).as_deref(),
        Some("DWORD XInputGetState(DWORD a1, XINPUT_STATE *a2)")
    );
    // A record passed by value has a size: where it goes is decidable.
    let from_point = library.lookup("WindowFromPoint", Some("USER32.dll")).expect("WindowFromPoint");
    let point = library.params(from_point)[0].ty;
    assert_eq!(library.types(from_point).scalar(point), None);
    assert_eq!(
        library.layout(library.types(from_point), point).map(|layout| (layout.size, layout.align)),
        Some((8, 4))
    );
    assert_eq!(
        library.record_of(library.types(from_point), point).map(|record| record.name),
        Some("struct tagPOINT")
    );
}

#[test]
fn windows_crt_names_with_and_without_underscore() {
    for dll in ["msvcrt.dll", "ucrtbase.dll", "api-ms-win-crt-string-l1-1-0.dll", "VCRUNTIME140.dll"] {
        assert_eq!(
            win64("memcpy", Some(dll)).as_deref(),
            Some("void *memcpy(void *Dst, const void *Src, size_t Size)"),
            "{dll}"
        );
    }
    assert_eq!(win64("_strdup", Some("msvcrt.dll")).as_deref(), Some("char *_strdup(const char *Src)"));
    assert_eq!(win64("strdup", Some("msvcrt.dll")).as_deref(), Some("char *strdup(const char *Src)"));
    // Declared under one spelling only: the other resolves to it.
    let library = Library::for_abi(Abi::Win64);
    let plain = library.lookup("_wcsnset_s", Some("msvcrt.dll")).map(|prototype| prototype.name);
    assert_eq!(plain, Some("_wcsnset_s"));
    assert_eq!(
        library.lookup("wcsnset_s", Some("msvcrt.dll")).map(|prototype| prototype.name),
        Some("_wcsnset_s")
    );
    assert_eq!(
        library.lookup("_getpid", Some("ucrtbase.dll")).map(|prototype| prototype.name),
        Some("_getpid")
    );
    // The alias is a C runtime convention: kernel32 has no `_CreateFileW`.
    assert_eq!(win64("_CreateFileW", Some("KERNEL32.dll")), None);
    assert_eq!(win64("__CreateFileW", None), None);
    // A CRT name is not a kernel32 function, but any system DLL may forward to another.
    assert!(win64("memcpy", Some("ntdll.dll")).is_some());
    // The C++ runtime DLLs of mingw-w64.
    assert!(win64("__cxa_throw", Some("libstdc++-6.dll")).is_some());
    assert!(win64("_Unwind_Resume", Some("libgcc_s_seh-1.dll")).is_some());
    assert_eq!(win64("__cxa_throw", Some("KERNEL32.dll")), None);
}

#[test]
fn elf_imports_resolve_by_version_and_soname() {
    let memcpy = "void *memcpy(void *dest, const void *src, size_t n)";
    assert_eq!(sysv("memcpy", None).as_deref(), Some(memcpy));
    assert_eq!(sysv("memcpy@GLIBC_2.14", None).as_deref(), Some(memcpy));
    assert_eq!(sysv("memcpy@@GLIBC_2.14", None).as_deref(), Some(memcpy));
    assert_eq!(sysv("memcpy", Some("libc.so.6")).as_deref(), Some(memcpy));
    assert_eq!(sysv("memcpy", Some("/lib/x86_64-linux-gnu/libc.so.6")).as_deref(), Some(memcpy));
    // A version node or a library of something else names another function.
    assert_eq!(sysv("memcpy@SOMELIB_1.0", None), None);
    assert_eq!(sysv("memcpy", Some("libfoo.so.1")), None);
    assert_eq!(sysv("crc32@ZLIB_1.2", None), None);
    // The undecorated Mach-O and PE forms are not ELF names.
    assert_eq!(sysv("_memcpy", None), None);
    assert_eq!(sysv("__imp_memcpy", None), None);

    // Fortified entry points take the extra arguments the compiler passes.
    assert_eq!(
        sysv("__memcpy_chk@GLIBC_2.3.4", None).as_deref(),
        Some("void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen)")
    );
    let library = Library::for_abi(Abi::SysV);
    let printf_chk = library.lookup("__printf_chk", Some("libc.so.6")).expect("__printf_chk");
    assert_eq!(declaration(library, printf_chk), "int __printf_chk(int flag, const char *format, ...)");
    assert!(printf_chk.variadic);
    assert_eq!(printf_chk.arg_rule.map(|rule| (rule.kind, rule.param)), Some((ArgRuleKind::PrintfFormat, 1)));
    assert_eq!(
        sysv("__snprintf_chk", None).as_deref(),
        Some("int __snprintf_chk(char *s, size_t n, int flag, size_t slen, const char *format, ...)")
    );
    assert_eq!(
        sysv("__read_chk", None).as_deref(),
        Some("ssize_t __read_chk(int fd, void *buf, size_t nbytes, size_t buflen)")
    );
    // C99 scanf and C23 strtol entry points have the plain function's prototype.
    assert_eq!(
        sysv("__isoc99_sscanf@GLIBC_2.7", None).as_deref(),
        Some("int __isoc99_sscanf(const char *s, const char *format, ...)")
    );
    assert_eq!(
        sysv("__isoc23_strtol@GLIBC_2.38", None).as_deref(),
        Some("long __isoc23_strtol(const char *nptr, char **endptr, int base)")
    );
    assert_eq!(
        library.lookup("__isoc99_vfwscanf", None).map(|prototype| prototype.name),
        Some("__isoc99_vfwscanf")
    );
    // Large-file names: declared ones as themselves, the rest as their LP64-identical base.
    assert_eq!(sysv("open64", None).as_deref(), Some("int open64(const char *file, int oflag, ...)"));
    assert_eq!(library.lookup("fopen64", None).map(|prototype| prototype.name), Some("fopen64"));
    assert_eq!(library.lookup("epoll_wait64", None).map(|prototype| prototype.name), Some("epoll_wait"));
    assert_eq!(library.lookup("no_such_function64", None).map(|prototype| prototype.name), None);
    // glibc's own declarations, not another libc's: `strerror_r` is the GNU one.
    assert_eq!(
        sysv("strerror_r", None).as_deref(),
        Some("char *strerror_r(int errnum, char *buf, size_t buflen)")
    );
    assert_eq!(
        sysv("__xpg_strerror_r", None).as_deref(),
        Some("int __xpg_strerror_r(int errnum, char *buf, size_t buflen)")
    );
    // Exported names without a declaration that share the address of a declared function.
    assert_eq!(library.lookup("__newlocale", None).map(|prototype| library.params(prototype).len()), Some(3));
    // Callbacks keep their signature.
    assert_eq!(
        sysv("pthread_create", None).as_deref(),
        Some(
            "int pthread_create(pthread_t *newthread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg)"
        )
    );
    assert_eq!(
        sysv("signal", None).as_deref(),
        Some("__sighandler_t signal(int sig, __sighandler_t handler)")
    );

    // The C++ runtime by its version nodes and sonames.
    assert!(sysv("__cxa_throw@CXXABI_1.3", None).is_some());
    assert!(sysv("_Unwind_Resume@GCC_3.0", None).is_some());
    assert!(sysv("__cxa_begin_catch", Some("libstdc++.so.6")).is_some());
    assert_eq!(sysv("__cxa_throw@GLIBC_2.2.5", None), None);
    assert_eq!(sysv("memcpy@GLIBCXX_3.4", None), None);
}

#[test]
fn macho_imports_resolve_by_install_path() {
    assert_eq!(darwin("_open", LIBSYSTEM).as_deref(), Some("int open(const char *path, int oflag, ...)"));
    assert_eq!(darwin("_open", None).as_deref(), Some("int open(const char *path, int oflag, ...)"));
    assert_eq!(
        darwin("_fopen$UNIX2003", LIBSYSTEM).as_deref(),
        Some("FILE *fopen(const char *filename, const char *mode)")
    );
    // One underscore is the linker's: `__exit` is `_exit`, `_exit` is `exit`.
    let library = Library::for_abi(Abi::DarwinArm64);
    assert_eq!(library.lookup("_exit", LIBSYSTEM).map(|prototype| prototype.name), Some("exit"));
    assert_eq!(library.lookup("__exit", LIBSYSTEM).map(|prototype| prototype.name), Some("_exit"));
    assert_eq!(library.lookup("open", LIBSYSTEM).map(|prototype| prototype.name), Some("open"));
    assert_eq!(darwin("_open", Some("/usr/lib/libz.1.dylib")), None);
    assert_eq!(darwin("_open", Some("/usr/local/lib/libfoo.dylib")), None);
    // Frameworks and runtimes by their own paths only.
    let core_foundation =
        Some("/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation");
    assert_eq!(darwin("_CFRelease", core_foundation).as_deref(), Some("void CFRelease(CFTypeRef cf)"));
    assert_eq!(darwin("_CFRelease", LIBSYSTEM), None);
    assert!(darwin("_objc_retain", Some("/usr/lib/libobjc.A.dylib")).is_some());
    assert!(darwin("___cxa_throw", Some("/usr/lib/libc++.1.dylib")).is_some());
    assert!(darwin("__Unwind_Resume", LIBSYSTEM).is_some());
    // Swift runtime entries are flagged: their convention is not the C one.
    let swift =
        library.lookup("_swift_errorRetain", Some("/usr/lib/swift/libswiftCore.dylib")).expect("swift");
    assert_eq!(swift.convention, CallConv::Swift);
    assert_eq!(
        library.lookup("_open", LIBSYSTEM).map(|prototype| prototype.convention),
        Some(CallConv::Default)
    );
}

#[test]
fn noreturn_is_known_per_import_and_per_symbol() {
    let sysv = Library::for_abi(Abi::SysV);
    for name in [
        "abort",
        "exit",
        "_exit",
        "_Exit",
        "quick_exit",
        "__stack_chk_fail",
        "__assert_fail",
        "__assert_perror_fail",
        "__chk_fail",
        "longjmp",
        "siglongjmp",
        "__longjmp_chk",
        "pthread_exit",
        "err",
        "errx",
        "verr",
        "__cxa_throw",
        "__cxa_rethrow",
        "_Unwind_Resume",
        "__cxa_pure_virtual",
        "__cxa_bad_cast",
        "_ZSt9terminatev",
        "_ZSt20__throw_length_errorPKc",
    ] {
        assert!(sysv.is_noreturn(name, None), "{name}");
        assert!(sysv.is_noreturn_symbol(name), "{name} as a symbol");
    }
    for name in ["malloc", "printf", "fork", "setjmp", "error", "__cxa_begin_catch", "no_such_function"] {
        assert!(!sysv.is_noreturn(name, None), "{name}");
    }
    assert!(sysv.is_noreturn("abort@GLIBC_2.2.5", None));
    assert!(sysv.is_noreturn("abort", Some("libc.so.6")));
    // Not glibc's `abort`: nothing is known.
    assert!(!sysv.is_noreturn("abort", Some("libfoo.so")));
    assert!(sysv.lookup("abort", None).is_some_and(|prototype| prototype.noreturn));

    let win64 = Library::for_abi(Abi::Win64);
    for (name, dll) in [
        ("ExitProcess", "KERNEL32.dll"),
        ("ExitThread", "KERNEL32.dll"),
        ("FreeLibraryAndExitThread", "KERNEL32.dll"),
        ("RaiseFailFastException", "KERNEL32.dll"),
        ("FatalAppExitW", "KERNEL32.dll"),
        ("RaiseFailFastException", "api-ms-win-core-errorhandling-l1-1-2.dll"),
        ("RtlRaiseStatus", "ntdll.dll"),
        ("abort", "msvcrt.dll"),
        ("exit", "ucrtbase.dll"),
        ("_exit", "msvcrt.dll"),
        ("_amsg_exit", "msvcrt.dll"),
        ("_CxxThrowException", "VCRUNTIME140.dll"),
        ("_invoke_watson", "ucrtbase.dll"),
        ("longjmp", "msvcrt.dll"),
        ("__cxa_throw", "libstdc++-6.dll"),
    ] {
        assert!(win64.is_noreturn(name, Some(dll)), "{dll}!{name}");
    }
    for (name, dll) in
        [("TerminateProcess", "KERNEL32.dll"), ("_assert", "msvcrt.dll"), ("ExitProcess", "mygame.dll")]
    {
        assert!(!win64.is_noreturn(name, Some(dll)), "{dll}!{name}");
    }
    // A listed name without a prototype is noreturn and still has no prototype.
    assert!(win64.lookup("_amsg_exit", Some("msvcrt.dll")).is_none());
    assert!(
        win64
            .lookup("RaiseFailFastException", Some("KERNEL32.dll"))
            .is_some_and(|prototype| prototype.noreturn)
    );

    let darwin = Library::for_abi(Abi::DarwinArm64);
    for name in [
        "_abort",
        "_exit",
        "__exit",
        "___stack_chk_fail",
        "___assert_rtn",
        "_longjmp",
        "___cxa_throw",
        "_objc_exception_throw",
        "_dispatch_main",
    ] {
        assert!(darwin.is_noreturn(name, None), "{name}");
    }
    assert!(!darwin.is_noreturn("_malloc", None));

    // Statically linked runtimes: names only.
    assert!(win64.is_noreturn_symbol("__stack_chk_fail"));
    assert!(win64.is_noreturn_symbol("abort"));
    for symbol in [
        "_RNvNtCs8uuN1nrGffB_4core9panicking9panic_fmt",
        "_ZN4core9panicking18panic_bounds_check17h0123456789abcdefE",
        "_RNvNtNtCs8uuN1nrGffB_4core9panicking11panic_const23panic_const_div_by_zero",
        "_RNvNtCs3BN1jqgSbDf_5alloc5alloc18handle_alloc_error",
        "_RNvCs5WqGp7zLRnA_7___rustc17rust_begin_unwind",
        "rust_begin_unwind",
        "runtime.throw",
        "runtime.gopanic",
    ] {
        assert!(sysv.is_noreturn_symbol(symbol), "{symbol}");
    }
    for symbol in [
        "_RNvNtCsh0g7Hz38UNf_3std9panicking12default_hook",
        "runtime.mallocgc",
        "main",
        "_ZN4core3fmt5write17h0123456789abcdefE",
    ] {
        assert!(!sysv.is_noreturn_symbol(symbol), "{symbol}");
    }
    assert!(sysv.is_fp_env_writer("fesetround@GLIBC_2.2.5") && win64.is_fp_env_writer("_controlfp"));
    assert!(!sysv.is_fp_env_writer("fegetround"));
}

#[test]
fn data_symbols_have_types() {
    let sysv = Library::for_abi(Abi::SysV);
    let text = |library: &Library, name: &str, lib: Option<&str>| {
        library.variable(name, lib).map(|variable| {
            library.variable_types(variable).display_named(variable.ty, variable.name).to_string()
        })
    };
    assert_eq!(text(sysv, "stdout@GLIBC_2.2.5", None).as_deref(), Some("FILE *stdout"));
    assert_eq!(text(sysv, "environ", Some("libc.so.6")).as_deref(), Some("char **environ"));
    assert_eq!(text(sysv, "optind", None).as_deref(), Some("int optind"));
    assert_eq!(text(sysv, "in6addr_any", None).as_deref(), Some("struct in6_addr in6addr_any"));
    assert!(sysv.variable("in6addr_any", None).is_some_and(|variable| variable.is_const));
    assert_eq!(text(sysv, "stdout", Some("libz.so.1")), None);
    assert!(sysv.lookup("stdout", None).is_none());
    let darwin = Library::for_abi(Abi::DarwinArm64);
    assert_eq!(text(darwin, "___stdoutp", LIBSYSTEM).as_deref(), Some("FILE *__stdoutp"));
    assert_eq!(text(darwin, "_environ", LIBSYSTEM), None); // not declared by the SDK headers
    let core_foundation =
        Some("/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation");
    assert_eq!(
        text(darwin, "_kCFAllocatorDefault", core_foundation).as_deref(),
        Some("CFAllocatorRef kCFAllocatorDefault")
    );
}

#[test]
fn records_have_layouts_per_abi() {
    let sysv = Library::for_abi(Abi::SysV);
    let stat = sysv.record("struct stat").expect("struct stat");
    assert_eq!((stat.size, stat.align, stat.is_union), (Some(144), Some(8), false));
    let fields: Vec<(&str, u32)> = sysv.fields(stat).iter().map(|field| (field.name, field.offset)).collect();
    assert_eq!(&fields[..4], [("st_dev", 0), ("st_ino", 8), ("st_nlink", 16), ("st_mode", 24)]);
    assert!(fields.contains(&("st_size", 48)));
    assert!(sysv.record_header(stat).ends_with("struct_stat.h"));
    // A typedef of a record finds the record.
    assert_eq!(sysv.record("FILE").map(|record| record.name), Some("struct _IO_FILE"));
    // Packed: 12 bytes, not 16.
    assert_eq!(
        sysv.record("struct epoll_event").map(|record| (record.size, record.align)),
        Some((Some(12), Some(1)))
    );
    let timespec = sysv.record("struct timespec").expect("struct timespec");
    let types = sysv.record_types();
    let nsec = sysv.fields(timespec)[1];
    assert_eq!((nsec.name, nsec.offset), ("tv_nsec", 8));
    assert_eq!(types.scalar(nsec.ty), Some(Scalar::Int { bits: 64, signed: true }));

    let win64 = Library::for_abi(Abi::Win64);
    let point = win64.record("struct tagPOINT").expect("POINT");
    assert_eq!((point.size, point.align), (Some(8), Some(4)));
    let overlapped = win64.record("struct _OVERLAPPED").expect("OVERLAPPED");
    assert_eq!(overlapped.size, Some(32));
    // Members of anonymous unions are flattened into the record.
    let names: Vec<&str> = win64.fields(overlapped).iter().map(|field| field.name).collect();
    assert!(
        names.contains(&"Offset") && names.contains(&"Pointer") && names.contains(&"hEvent"),
        "{names:?}"
    );
    let msg = win64.record("struct tagMSG").expect("MSG");
    assert_eq!(msg.size, Some(48));
    // `long` fields are 4 bytes on Win64, 8 on the others.
    let x = win64.fields(point)[0];
    assert_eq!(win64.record_types().scalar(x.ty), Some(Scalar::Int { bits: 32, signed: true }));

    let darwin = Library::for_abi(Abi::DarwinArm64);
    let stat = darwin.record("struct stat").expect("Darwin struct stat");
    assert_eq!(stat.size, Some(144));
    assert_ne!(darwin.fields(stat)[1].name, "st_ino"); // another layout than Linux
    assert!(darwin.record("__darwin_pthread_mutex_t").is_some());
    assert!(sysv.record("struct no_such_record").is_none());
}

#[test]
fn constants_spell_argument_values() {
    let spell = |abi: Abi, function: &str, param: usize, value: u64, bits: u32| {
        let library = Library::for_abi(abi);
        let set = library.constant_set(function, param)?;
        let mut text = String::new();
        set.write(value, bits, &mut text).expect("writing to a String").then_some(text)
    };
    // The same call, different values per platform.
    assert_eq!(spell(Abi::SysV, "open", 1, 0x241, 32).as_deref(), Some("O_WRONLY | O_CREAT | O_TRUNC"));
    assert_eq!(
        spell(Abi::DarwinArm64, "open", 1, 0x601, 32).as_deref(),
        Some("O_WRONLY | O_CREAT | O_TRUNC")
    );
    assert_eq!(spell(Abi::SysV, "open", 1, 0, 32).as_deref(), Some("O_RDONLY"));
    assert_eq!(spell(Abi::SysV, "open", 2, 0o644, 32).as_deref(), Some("0644"));
    assert_eq!(spell(Abi::SysV, "open", 2, 3, 32), None);
    assert_eq!(spell(Abi::SysV, "mmap", 2, 3, 32).as_deref(), Some("PROT_READ | PROT_WRITE"));
    assert_eq!(spell(Abi::SysV, "mmap", 3, 0x22, 32).as_deref(), Some("MAP_PRIVATE | MAP_ANONYMOUS"));
    assert_eq!(spell(Abi::SysV, "lseek", 2, 2, 32).as_deref(), Some("SEEK_END"));
    assert_eq!(spell(Abi::SysV, "lseek", 2, 77, 32), None);
    assert_eq!(spell(Abi::SysV, "kill", 1, 9, 32).as_deref(), Some("SIGKILL"));
    // Bits without a name stay a number; a value with no named bit has no spelling.
    assert_eq!(spell(Abi::SysV, "mmap", 2, 0x103, 32).as_deref(), Some("PROT_READ | PROT_WRITE | 0x100"));
    assert_eq!(spell(Abi::SysV, "mmap", 2, 0x100, 32), None);
    assert_eq!(
        spell(Abi::Win64, "CreateFileW", 1, 0xc000_0000, 32).as_deref(),
        Some("GENERIC_READ | GENERIC_WRITE")
    );
    assert_eq!(spell(Abi::Win64, "CreateFileW", 4, 3, 32).as_deref(), Some("OPEN_EXISTING"));
    assert_eq!(spell(Abi::Win64, "VirtualAlloc", 2, 0x3000, 32).as_deref(), Some("MEM_COMMIT | MEM_RESERVE"));
    assert_eq!(spell(Abi::Win64, "MessageBoxW", 3, 0x14, 32).as_deref(), Some("MB_YESNO | MB_ICONERROR"));
    // A negative constant compares at the argument's width.
    assert_eq!(spell(Abi::Win64, "GetWindowLongPtrW", 1, 0xffff_ffeb, 32).as_deref(), Some("GWLP_USERDATA"));
    assert_eq!(spell(Abi::Win64, "CreateFileW", 0, 1, 32), None); // no set for that parameter
    assert_eq!(spell(Abi::SysV, "CreateFileW", 1, 1, 32), None); // no such constants on Linux

    let sysv = Library::for_abi(Abi::SysV);
    let set = sysv.constant_set("mmap", 3).expect("mmap flags");
    assert_eq!(set.kind(), ConstantKind::Flags);
    // Two names of one value: both are possible spellings.
    let names: Vec<&str> = set.names_for(0x20, 32).collect();
    assert_eq!(names, ["MAP_ANONYMOUS", "MAP_ANON"]);
    assert_eq!(set.names_for(0x1234_5678, 32).count(), 0);
    assert_eq!(sysv.constant("O_CREAT"), Some(0x40));
    assert_eq!(Library::for_abi(Abi::Win64).constant("O_CREAT"), Some(0x100));
    assert_eq!(sysv.constant("NO_SUCH_CONSTANT"), None);
    assert!(sysv.constant_set("memcpy", 0).is_none());
}

#[test]
fn hostile_names_do_not_panic() {
    let long = "x".repeat(4096);
    for abi in Abi::ALL {
        let library = Library::for_abi(abi);
        for name in [
            "",
            "_",
            "@",
            "@@",
            "$",
            "__imp_",
            "a@",
            "@GLIBC_2.2.5",
            "é",
            "\0",
            "a|b",
            "a\nb",
            "64",
            "__isoc99_",
            long.as_str(),
        ] {
            for lib in [None, Some(""), Some(name), Some(".dll"), Some("/"), Some(long.as_str())] {
                let _ = library.lookup(name, lib);
                let _ = library.variable(name, lib);
                let _ = library.is_noreturn(name, lib);
            }
            let _ = library.is_noreturn_symbol(name);
            let _ = library.lookup_c_name(name);
            let _ = library.record(name);
            let _ = library.constant(name);
            let _ = library.constant_set(name, usize::MAX);
            let _ = library.is_fp_env_writer(name);
        }
    }
}

#[test]
fn crlf_sources_parse_identically_to_lf() {
    let text = "!fd-libdata 1\r\n!headers processthreadsapi.h synchapi.h\r\n!family kernel32 win64 dll\r\nExitThread|v|dwExitCode:m|n|0\r\nSleep|v|dwMilliseconds:m||1\r\n!noreturn kernel32\r\nExitProcess\r\n";
    let library = Library::build(Abi::Win64, &[fd_libdata::Source { path: "crlf.txt", text }]);
    let errors = library.validate();
    assert!(errors.is_empty(), "{errors:?}");
    assert!(library.is_noreturn("ExitThread", Some("kernel32.dll")));
    assert!(library.is_noreturn("ExitProcess", Some("kernel32.dll")));
    assert!(!library.is_noreturn("Sleep", Some("kernel32.dll")));
    assert!(library.lookup("ExitThread", Some("kernel32.dll")).is_some());
}
