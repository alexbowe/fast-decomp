# C++ classes: the class model

What a modder of a C++ game thinks in: classes, their bases, their virtual methods and which
class overrides which. `crates/fd-classes` builds one `ClassIndex` per program from what the image
says (the vtables `fd-data` finds, RTTI) and from a scan of the machine code of the functions
around the vtables; `fd-pipeline` names functions with it, writes it into headers and the export,
and `fast-decomp classes | class | xrefs --class` query it ([CLI.md](../reference/CLI.md)).

The model is **index and naming**: it changes no IR, no `Summary`, nothing the C text means.
What the binary's own metadata (RTTI, symbols) states is `rtti`; everything inferred is `likely`,
with its evidence, in the API, `classes.tsv`, `methods.tsv`, headers and the CLI.

Code: `crates/fd-classes/src/` (`lib.rs` the model and its API, `rtti.rs` the RTTI readers,
`code.rs` the code scan, `tables.rs` vtables found from code, `build.rs` tables to classes,
hierarchy, slots, constructors, sizes and names, `infer.rs` the hierarchy without RTTI and its
evaluation), `crates/fd-pipeline/src/classes.rs` (names, headers, files, reports).

```rust
fd_classes::add_code_evidence(&view, program, image, &mut statics.vtables); // section 4
let index = ClassIndex::build(&Input { view: &view, vtables: &statics.vtables, program, image, options });
for role in index.roles(entry) { /* Slot { class, table, slot } | Structor(i) */ }
let (class, table) = index.table_at(address_point)?;        // vtable address -> class, subobject
for (c, f) in index.implementations(class, 0, 12) {}       // what `obj->vt[12]` can reach
```

`Session::statics()` adds the code evidence to fd-data's vtable runs; `Session::class_index()`
builds the model on first use (after the data statics; a run builds it before the function phase,
beside the name table), on the session's pool. `Options::no_class_metadata` (CLI
`--no-class-metadata`) builds both from the code alone, ignoring RTTI, `_ZTV` symbols and vtable
headers: what an MSVC `/GR-` game without symbols gets, on any image.

## 1. The model and its API (the contract for the next stages)

Dense ids, flat arrays, no per-class heap graph. `ClassId(u32)`; classes ordered by their primary
vtable's address, then the classes RTTI names only as bases, by type record: the order of a run
does not depend on threads.

| Item | Fields |
| --- | --- |
| `Class` | `name` (demangled: `Godot::Node`, `Box<int>`; else `class_<hex of the primary vtable>`), `ident` (C identifier, unique among classes: `anon__Same`, `anon__Same_2`), `raw` (`N5Godot4NodeE`, `.?AVWindow@@`), `name_source` (`rtti`, `symbol` for a `_ZTV` symbol, `address`), `type_info` (the Itanium `type_info` / MSVC type descriptor that *is* the class; 0 without RTTI), `hierarchy` (`rtti`, `likely`, `unknown`), `size` (`likely`), `is_abstract` |
| `Base` | `class`, `offset` (of the base subobject; `None` for an MSVC virtual base, whose offset is a run-time one), `is_virtual`, `public`, `status`, `evidence` (inferred edges: `store-order`, `structor-call`, `destructor`, `shape`, `subobject`; section 5) |
| `ClassTable` | `class`, `address` (the address point a constructor stores), `offset` (the subobject it is for: Itanium minus offset-to-top, MSVC the locator's offset), `vtable` (fd-data's table), its slots |
| `Slot` | `function` (0: a pure-virtual import or a null slot), `owner`, `kind` (`introduced`, `override`, `inherited`, `pure`, `destructor`, `deleting-destructor`, `thunk`, `unknown`), `status`, `target`/`adjust` (thunks), `folded` |
| `Structor` | `function`, `class`, `kind` (`constructor`, `destructor`, `deleting-destructor`), `evidence` (`installs`, `slot`, `called-by-dtor`, `frees`, `returns-this`, `after-alloc`, `symbol`), `number` |
| `Role` | `Slot { class, table, slot }` or `Structor(index)`: a function has several (inherited slots, folded code, a destructor slot) |
| `DerivedName` | `Virtual { class, offset, slot }`, `Structor { class, kind, number }`, `Method { class, name }`, `Thunk { target, adjust }` |

Queries (all binary searches or ranges; `subtree`, `implementations`, `base_offset` walk the
graph):

| Query | Answer |
| --- | --- |
| `roles(entry)` | every role of the function: (class, table, slot) and constructor / destructor candidacies |
| `slot(class, table, slot)` | the slot's function, owner, kind, thunk adjustment |
| `bases(c)`, `derived(c)`, `subtree(c)` | direct bases with offsets and flags; direct derived classes; the class and every descendant |
| `tables(c)`, `primary(c)`, `table(c, offset)` | the class's vtables by subobject offset |
| `table_at(address)` | the class and table of a vtable address point (what a constructor stores, what an object's vptr holds) |
| `implementations(c, offset, slot)` | the distinct functions a call through that slot of an object of static type `c` can reach in `c`'s subtree (each derived class's table for the same subobject; thunks as their targets) |
| `base_offset(c, b)` | where base `b` sits in `c` |
| `structors(c)`, `references(table)` | constructor and destructor candidates; the functions whose code refers to the table |
| `derived_name(entry)` | the name the model gives the function |

**What the type stage uses it for.** Typing `this`: every function's roles give the class of
its first argument (a slot of class `C`'s table at subobject `k` receives `C*` adjusted to `k`;
a thunk receives the subobject; a constructor or destructor candidate `C*`). Class layouts:
`bases` with offsets give the base-class prefixes, `size` the size when known. Virtual calls
(`load vptr; load slot k; call`): when the receiver's class is known, `table(c, offset)` and
`slots` name the slot (`c.vf12` or the owner's method name) and `implementations` lists what it
can reach; when only the loaded vptr is a constant, `table_at` gives class and subobject.

## 2. Tables to classes

1. **Tables used**: `fd-data`'s vtables with evidence `symbol`, `rtti`, `msvc`, `delphi`, `layout` or
   `code` (section 4; `stored` exists only after a run). A table with only `code` evidence has
   no type record (its class is the table, named `class_<hex>`) and the subobject offset its
   stores give (0, or a secondary table's). Delphi VMTs may have 0 user virtual slots (e.g.
   `TObject`) and are still kept. The ABI of an image without RTTI: MSVC when it is a
   PE whose exception handling is `__CxxFrameHandler3/4`'s, that imports or exports
   MSVC-decorated names or the MSVC C++ runtime, or that Microsoft's linker wrote (the `Rich`
   record of the PE headers); else Itanium (ELF, mingw).
2. **Construction vtables** (Itanium virtual inheritance) are left out: a `_ZTC` symbol covers
   them, or a VTT names them: a run of at least two words pointing at address points (or at the
   null slots just before one) whose first entry is a class's primary table and among which is
   one of that class's own secondary tables; the other groups it names are construction groups.
3. **Tables split by null slots are joined.** gcc leaves an abstract class's destructor slots
   null, and some entries point into code discovery made no function of: `fd-data`'s run of
   function pointers ends there, and what follows reads as another table (two zero words look
   like an RTTI-less header) or as nothing. A table extends over the following words that are
   null or point into code, through tables whose only evidence is an RTTI-less header that no
   code refers to and no symbol names, up to the next table's header; in an RTTI image or behind a
   `_ZTV` symbol. Godot: 818 such fragments (CanvasItem's 87 slots were found as 36 + 20 + 16 + 8);
   OpenTTD: `Blitter_32bppBase`'s 21 slots were 8 + 1 + 12. A table found from code extends the
   same way over words that point into code, but takes no null word (MSVC writes none) and stops
   where the code refers to the next address (a split, section 4); so does a table with MSVC's
   locator, whose words behind the address point are candidates of the code evidence too (an
   array of function pointers the code refers to may follow a vftable with nothing between
   them: GZDoom's `FMaterial` had 122 slots for 2, and 94 free functions of GZDoom were
   `FMaterial::vfN`).
4. **Grouping.** Itanium: a table with offset-to-top 0 starts a group, the tables right after it
   with a negative offset-to-top and the same `type_info` (or none) are its secondaries; the
   groups of one `type_info` are one class (the group whose primary some code refers to, else
   the one a `_ZTV` symbol names, else the first; the others are duplicates, left out). MSVC: one
   class per type descriptor, one table per locator offset. From code: a secondary table joins
   the class of its primary table (section 4), every other table is a class of its own. The class's identity is the
   `type_info` / type descriptor, never its name: the two `(anonymous namespace)::Same` of two
   translation units are two classes.
5. **Classes only RTTI knows**: every type record reached through base lists becomes a class
   without tables (abstract bases whose vtable the linker dropped: Godot 256, among them
   `StreamPeer`, `MethodBind`, `CommandQueueMT::CommandBase`).

## 3. RTTI (status `rtti`)

**Itanium** (`rtti.rs`): `__class_type_info {vptr, name}`, `__si_class_type_info {.., base}`,
`__vmi_class_type_info {.., u32 flags, u32 count, count × {base, i64 offset_flags}}`
(`offset_flags`: bit 0 virtual, bit 1 public, offset from bit 8; a virtual base's "offset" is the
position of its offset in the vtable, read from the class's primary table). Which kind an object
is: its vptr points into one of the three `__cxxabiv1` vtables, named by an import or a symbol;
in a stripped image with the runtime linked in (mingw: Godot) the objects are grouped by vptr
value and a group's kind is the layout more than half of its members read as. gcc writes the
name of a type with internal linkage as `*N12_GLOBAL__N_14SameE`: the `*` is skipped.

**MSVC** (x64, image-relative): the locator `{1, offset, cd, td, chd, self}` (self must match);
the hierarchy `{0, attributes, n, bca}`; the base class array lists the class itself, then its
bases depth first, each descriptor `{td, contained, mdisp, pdisp, vdisp, attributes, chd}`; the
direct bases are entry 1 and each next entry past the previous one's `contained` subtree. A base
with `pdisp ≥ 0` is virtual (offset `None`). Each base's own hierarchy is read through its
descriptor's `chd`.

**Delphi** (x64 VMT): each validated VMT address point `vmt` (`vmtSelfPtr` at `self_va = vmt - 0xc8`
on Delphi 10.4+ or `vmt - 0xb0` on XE2–10.3 equals `vmt`) serves as its class's `type_info`. All
metadata and built-in `TObject` slots sit at fixed positive offsets from `self_va`: its ShortString
class name at `*(self_va + 0x40)`, its exact object instance size at `self_va + 0x48`, its single
non-virtual base at offset 0 via `**(self_va + 0x50)` (null for root classes), the 10 built-in
`TObject` virtual slots (`Equals`, `GetHashCode`, `ToString`, `SafeCallException`,
`AfterConstruction`, `BeforeDestruction`, `Dispatch`, `DefaultHandler`, `NewInstance`,
`FreeInstance`) at `self_va + 0x58 ..= 0xa0` and `Destroy` at `self_va + 0xa8` (recorded on classes
that introduce or override each slot), its published method table at `*(self_va + 0x30)`
(`DerivedName::Method`), its published object-reference field table at `*(self_va + 0x28)`
(`ClassIndex::fields`, feeding field names into `ClassTypes` and field target classes into
`classflow`), its `vmtTypeInfo` published property table at `*(self_va + 0x20)` (direct/virtual
`Get<Prop>` / `Set<Prop>` methods and direct backing fields), and its `vmtDynamicTable` at
`*(self_va + 0x38)` (Windows/VCL `WM_*`/`CM_*`/`CN_*` message and dynamic handlers).

**Robustness.** Every pointer, count and RVA is checked; a record that does not read is
`Unknown` (its class's hierarchy is `unknown`), never guessed. Base lists of more than 4,096
entries are refused; each type record is read once (cycles terminate); the class graph's cycles
(a malformed base list) are broken by dropping the edge that closes one (`cycles_broken`). Tests:
hand-built records with a self-referencing `si`, a `vmi` claiming 2^31 bases, pointers outside the
image, hierarchy counts of 4,000,000, base arrays pointing outside, inconsistent `contained`
counts; 20,000 mutants each of the compiled fixture's data (`.data.rel.ro`, `.rodata`,
`.rela.dyn`) and of the hand-built MSVC image's `.rdata` (release; 3,000 each with overflow
checks): no panic, at most 10 s per mutant (measured: 1.4 ms and 0.6 ms on average).

## 4. The code around the tables (`code.rs`)

The model must exist before the function phase (names, headers and the next stages use it), so
it reads machine code, not the IR:

1. **Prescan**: every function's bytes are searched for `lea r64, [rip+d]` resolving to an
   address point, `mov r64, [rip+d]` of a pointer slot holding one or the start of its Itanium
   group 16 bytes before it (mingw reaches a vtable through `.refptr._ZTV…` and adds 16), and,
   in an image whose absolute addresses are not relocated (node), any 32-bit immediate equal to
   one. Godot: 92 MB in 48 ms.
2. **Walk** of the functions that refer to a table, the slot functions of at most 48
   instructions (deleting destructors, thunks), and the callers of at most 1,024 instructions
   of the former (allocation sites): decoded once, block by block over the function's graph,
   with one abstract value per general register: unknown, `this + k` (the first argument
   register at entry), an address point, another address of the image (a slot's target, a
   `lea`; moved onto an address point by `add`, it is that table), a constant, `new + k` (the
   result of the function's call number n). Block entry states are the meet of the
   predecessors' (equal or unknown), iterated to the fixpoint (a single pass without loops).
   Recorded in reverse postorder: stores of an address point (8 bytes, to `this + k`, `new + k`
   or through any other register but `rsp` at its displacement, with the block's number in a
   preorder of the dominator tree and the end of its subtree, so that "this store's block
   dominates that one's" is two comparisons), address points loaded into a register
   (references), calls and tail calls (target, first two argument values), returns (whether
   `rax` is `this`). Calls clobber the
   ABI's volatile registers; an instruction not modelled makes what it writes unknown (iced's
   instruction information for the few that write registers implicitly). Values through memory,
   the stack or vector registers are not followed: an event can be missed, never invented.
   Functions over 2,048 blocks or 40,000 instructions are skipped (Godot: 20 of 45,281).

**Vtables from code** (`tables.rs`, before the model, on fd-data's runs): what an MSVC `/GR-`
image (no RTTI, no symbols) has instead of metadata. A *candidate* is a word of a run of
function pointers in read-only or RELRO data that no metadata explains (relocated pointer slots
where the image has relocations), or one of up to two zero words right in front of such a run
(an Itanium abstract class's null destructor slots, where its address point is). The prescan
above finds the functions referring to candidates, the walk decodes them, and:

| The code does with the candidate's address | Result |
| --- | --- |
| stores it as 8 bytes into `this + 0`, `new + 0`, `[r]` (any register but `rsp`) | installed: `code` evidence |
| stores it at `this + k` / `new + k` (k > 0) of an object that gets a table at offset 0 in the same function, never at offset 0 anywhere, every such function agreeing on (primary, k), and the table holds a thunk adjusting `this` by `-k` | installed, a secondary table of the primary's class at subobject `k` |
| anything else: loads it (`lea`, slot), passes it, compares it, indexes through it, stores it into a global, the stack, another word of an object | referenced only: no evidence, but the run is split there |

A run without metadata evidence is split at every referenced address (MSVC writes `/GR-`
vftables back to back: the next class's table starts where the code refers to it) and starts at
an installed null word in front of it; a table is the run from its address point to the next
referenced address or the run's end. Refused by these rules: a table of callbacks stored into a
global, a jump table (indexed; its targets are no function entries), a pointer member set to a
constant array of callbacks (OpenTTD stores 18 such arrays at `this + 0xe8` beside the object's
vtable: stored at a non-zero offset, no thunk), V8's member-function pointer tables
(`kOpcodeHandlers`: indexed), libstdc++'s `std::function` (its manager and invoker are function
pointers, not a table's address). Not found: a member object's vtable whose class is never
stored at offset 0 (its constructor always inlined), a secondary table holding no adjusting
thunk, virtual-base vftables stored through vbtable offsets (`mov [rcx+rax], …`), a table only
vector stores install. A C structure of function pointers whose address is stored into an
object's first word is taken (it is a vtable in all but name).

**Measured** (`classes_bench FILE --eval-tables`): recognition with every metadata evidence off
(no symbols, RTTI, headers) against the tables the metadata gives (the model built from them:
after joining, without duplicates and construction tables). Before this rule an image without
metadata had no table at all.

| Binary | Metadata tables | Found from code | Of them metadata tables (exact length / shorter / longer) | Not a metadata table | Precision | Recall | Secondary tables found (right) / the model's |
| --- | ---: | ---: | --- | ---: | ---: | ---: | --- |
| `small/cpp-gcc-O2` | 2 | 2 | 2 (2 / 0 / 0) | 0 | 100 % | 100 % | 0 / 0 |
| `big/node` | 4,066 | 2,974 | 2,971 (2,959 / 11 / 0) | 3 | 99.9 % | 73.0 % | 18 (18) / 210 |
| `big/godot-win64.exe` | 8,582 | 8,182 | 8,180 (8,095 / 84 / 0) | 2 | 100 % | 95.3 % | 0 / 96 |
| `big/openttd-msvc.exe` | 1,158 | 1,145 | 1,145 (1,144 / 1 / 0) | 0 | 100 % | 98.9 % | 24 (24) / 33 |

The tables code finds that the metadata does not name are 3 in node (a 4-slot table and two
2-slot ones of C structures stored into objects) and 2 in Godot. The shorter ones end at a word
the class model joins in an RTTI image (a pointer into code that is no function) but not from
code, or at a referenced address inside them. Node's misses are mostly member objects' and
secondary bases' tables (stored only at non-zero offsets) and tables whose classes are never
constructed in the image; OpenTTD's 13 are `std::basic_iostream`'s virtual-base tables (stored
through the vbtable) and secondaries without thunks. **Lengths without the locators**: in an
MSVC image with RTTI the locator word ends every table; without RTTI the tables follow each
other, and a table runs on into the next one when no code refers to the next: 5 of OpenTTD's
1,145 would. **There is no MSVC `/GR-` binary in the corpus and none can be built here** (no
MSVC): these numbers come from switching the metadata off on images that have it, and from the
hand-built `/GR-` image of `tests/msvc.rs`. A real one, `ninja.exe` 1.12.1 (the official
release, built by MSVC with `/GR-`; its static C++ runtime has RTTI for 25 `std` classes), gets
10 tables from code for its own classes (none before), whose slot counts and sizes match the
source's `CommandRunner` (6 slots, 8 bytes) with `DryRunCommandRunner` (48) and
`RealCommandRunner` (96) below it, `Status` (11 slots) with `StatusPrinter` (256), and
`RealDiskInterface` (6 slots; its abstract bases' tables are gone).

**Allocation and deallocation functions**: by name (imports and symbols: `_Znwm`, `malloc`,
`??2@YAPEAX_K@Z`, `_ZdlPvm`, `free`, `??3@YAXPEAX_K@Z`, …), else inferred (`likely`): a callee that
at least 8 slot functions call last with `this` (on Itanium images not counting slot functions
that return their first argument: a method returning a class by value through a slot that comes
first, ICU's `toString()` ending in `setToBogus()`), that is in no vtable and stores no vtable into its
argument, is a deallocation function, *sized* when every such call passes a constant of at least
8 in the second argument and the constants take at least 3 values (Godot's `Memory::free_static(p,
false)` passes a flag); a callee whose result, for a constant first argument, gets a vtable stored
or is passed to an installer at 8 or more sites with at least 3 sizes is an allocation function.

## 5. The hierarchy without RTTI (status `likely`) and its measured accuracy

Used for every class RTTI says nothing about (all of them in an `-fno-rtti` image; in node, V8's
and node's own classes, built `-fno-rtti`; in Godot, `glslang` and a few others). Evidence
(`infer.rs`):

1. **Store order** (`store-order`): a function storing several vtables into one object slot
   (`this + k`, or `new + k` after an allocation) runs inlined constructors (base first) or
   destructors (own first). A destructor is a slot function that stores a vtable into `this`, a
   function that frees `this`, or what such a slot function calls on `this`; anything else is
   taken for a constructor. Each store is paired with the latest earlier store into the same
   slot *whose block dominates its own* (on every path to it that one came first; the same block
   included): distinct tables give "the earlier (constructor) / later (destructor) table's class
   is a base of the other's", at the difference of their subobject offsets. Stores on different
   paths (an object built in one of several ways in one buffer — V8's stack frame iterator) are
   no sequence; the dominance rule replaces "within one basic block", which missed the stores a
   destructor makes before and after a branch.
2. **Structor call** (`structor-call`): a function storing class X's table at `this + j` and
   calling, on `this + j`, a function that installs class B's primary table into its own `this`
   calls B's constructor or destructor: B is X's base at X's table offset. A constructor never
   calls a derived class's; a member object at `this + j` gets no vtable of X there. Also on an
   allocation's result: `p = new(n); B::B(p); p->vptr = X` (a constructor inlined into the
   allocation site, calling its base's), when the call comes before the store.
3. **Destructor** (`destructor`): a function in a class's primary table that frees `this` (its
   deleting destructor; on Itanium images not one returning its first argument) runs the
   destructors of the class and its bases; the table it stores into `this + 0` last, counting the
   stores of what it calls on `this` (two levels, where it calls them), is the table of the
   most-base class whose store survived: when it is another class's primary table, that class is
   an ancestor. Compilers remove the vptr stores of the derived destructors as dead (OpenTTD's
   `ScriptObject` deleting destructor stores only `SimpleCountedObject`'s table), so this is an
   ancestor, often not the direct base: measured below, never wrong, direct in a third of the
   edges it alone gives on OpenTTD, two thirds on Godot and node.
4. **Resolution**: an edge proposed in both directions is dropped; of several bases proposed at
   one offset, an ancestor of another candidate is dropped, and of the rest the one with the most
   votes is kept when it has at least twice the next one's; otherwise none.
5. **Descent** (`shape` added to the evidence): code shows an ancestor when the constructor
   inlines its direct base's constructor, whose vtable store the compiler dropped, and calls the
   grandparent's. An edge D → A (not one only a destructor gives: moving down from a far ancestor
   lands on siblings) moves down to a class B whose primary table is at least as long as A's and
   no longer than D's, that holds one of A's *distinctive* functions (one slot number everywhere,
   at least 16 bytes of code, not `noreturn`: folded trivial bodies are no evidence), differs
   from A only in slots where D differs from A too, and shares with D at least one, and at least
   half, of its own distinctive functions (those A does not have there; siblings share a few
   through identical-code folding: gcc's `-fipa-icf` in Godot); with tables of one length
   (`Train`, `GroundVehicle<Train>`, `SpecializedVehicle<Train>`: 23 slots each) only below a
   class whose own edge to A comes from its constructors' calls or stores, and differing from A
   in more slots than B. The one sharing the most, if unique; repeated.
6. **Secondary tables** (`subobject`): the class whose primary table has the same length and
   shares the most distinctive functions, when unique.

A purely shape-based parent (the longest shorter table sharing the most) was measured and
dropped: 48 % precision on Godot (siblings that share inherited functions; folded code), most of
its mistakes wrong rather than merely too high. Shape is used only to move an edge code gives.

**Measured** (`cargo run --release -p fd-classes --example classes_bench -- FILE --eval`): the
model built without RTTI against the RTTI hierarchy of the same image, over the classes RTTI
describes (class identities are kept, so the edges compare). Without RTTI a class without a
vtable of its own does not exist, so the reference is the *visible* hierarchy: each RTTI edge to
a base with a table, and for an edge to a base without one, the edges to its nearest ancestors
with tables. Before → after this rework:

| Binary | visible edges | inferred | correct (precision) | another true ancestor | wrong | base is a true ancestor | recall (visible) |
| --- | ---: | ---: | --- | ---: | ---: | ---: | --- |
| fixture (`tests/fixture.cpp`, `-O2`) | 2 | 1 → 2 | 1 → 2 (100 %) | 0 | 0 | 100 % | 50 → 100 % |
| `big/node` (RTTI part: libstdc++, ICU, node's RTTI classes) | 336 | 146 → 185 | 140 (95.9 %) → 171 (92.4 %) | 5 → 14 | 1 → 0 | 99.3 → 100 % | 41.7 → 50.9 % |
| `big/godot-win64.exe` | 2,337 | 822 → 2,114 | 621 (75.5 %) → 1,905 (90.1 %) | 195 → 206 | 6 → 3 | 99.3 → 99.9 % | 26.6 → 81.5 % |
| `big/openttd-msvc.exe` | 901 | 400 → 562 | 329 (82.2 %) → 395 (70.3 %) | 70 → 166 | 1 → 1 | 99.8 → 99.8 % | 36.5 → 43.8 % |

(`small/cpp-gcc-O2`: no visible edge.) "Correct" is an edge of the visible hierarchy; of them
direct RTTI edges: node 169, Godot 1,819, OpenTTD 395. By evidence (correct / inferred; an edge
can have several): node store order 27 / 29, structor call 127 / 131, destructor 138 / 152, shape
1 / 1; Godot 817 / 868, 1,441 / 1,585, 619 / 684, 7 / 7; OpenTTD 97 / 114, 288 / 337, 261 /
407, 6 / 6. The edges only a destructor gives (direct / another ancestor / wrong): node 18 / 10 /
0, Godot 59 / 28 / 0, OpenTTD 28 / 102 / 0; without them the precision is node 97.5 %, Godot
91.1 %, OpenTTD 85.0 % (recall 45.5, 79.0, 40.7 %). They are kept: an ancestor at the right offset
makes the owners of inherited slots and the fields of the base right, where no edge makes the
class own everything. Godot's jump comes from mingw's `.refptr` (section 4: its constructors load
`.refptr._ZTV…` and add 16, which the walk did not follow, so most of its stores were missed).
**Reading:** an inferred base is a true ancestor in more than 99.8 % of the edges; it is the
direct base in 70 to 92 % (OpenTTD's destructor-only edges name `SimpleCountedObject`, the root of
its script classes, for 102 classes whose direct bases' destructors are empty); the classes
without an edge have nothing in their code that shows one (constructors inlined everywhere with
the base's store removed, destructors that install nothing). No edge is claimed without code
evidence.

## 6. Methods

**Owner** of the function `f` in slot `s` of class C's table at subobject `k`: walk the chain of
bases the table inherits from (for `k = 0` the primary bases; else the base subobject at offset
`k` and its primary bases) and take the most-base class whose table has `f` at `s`. A base
without a table of its own (RTTI knows it, its vtable is gone) has *phantom* slots: a function two
of its direct children hold at the same slot is taken for its; a slot such a base does not show is
looked for further up. **Kind**: `inherited` (owner is a base), `override` (owner is C, a base has
the slot), `introduced` (owner is C, no base has it; `likely` when the base has no table),
`thunk` (a secondary table's `add/sub/lea this, k; jmp f` (rcx or rdi), Itanium's virtual thunk
`mov r10, [rdi]; add rdi, [r10+d]; jmp`, or a `_ZThn<k>_` symbol: `target`, `adjust`), `unknown`
(an Itanium secondary table's entry whose subobject has no table: a thunk the compiler merged
with a copy of its target looks like any function), `pure` (a pure-virtual import, a function
named `__cxa_pure_virtual` / `_purecall`, a null slot, or a `noreturn` function in slots of three
or more tables at different slot numbers: `likely`). MSVC enters overrides of a secondary base
with `this` at the subobject, without a thunk: a non-thunk entry that differs from the
subobject's is an override.

**Folded** (identical-code folding): a function whose owners differ between its occurrences
(`return 0;`, `ret`, template instances of identical code) gets `folded`; each occurrence keeps
the owner its own chain gives, the function gets no derived name, and headers list the classes.
Godot: 41,082 slots (of 193,675).

**Destructors.** Evidence per class, then per *introducer* (the most-base class of the primary
chain whose table has the slot: a slot's meaning is fixed along the chain): symbols (`D0`/`D1`/
`D2`, `??_G`/`??_E`/`??1`: status `rtti`); else code (`likely`): Itanium, the pair (s, s+1) where
s+1 calls s on `this`, or frees `this` and one of them stores a vtable into `this`, or both store
one; MSVC, a slot function that frees `this` and stores the class's vtable into `this` or calls a
function that does. The best-scored pair (slot) per introducer wins: a class has one virtual
destructor. Proven: nothing (a `free(this)` after storing the vtable is strong evidence, not proof).

## 7. Constructors, destructors, sizes

A walked function that stores one of the class's tables into `this + 0` is a candidate
(`likely`): in a destructor slot → that destructor; in another slot → nothing claimed (a
virtual method that re-installs a vtable); called on `this` by a destructor slot's function, or
freeing `this` → a destructor (of the class it stores first); else a constructor candidate (of the
class it stores last), with `returns-this` (MSVC constructors return `this`) and `after-alloc`
(some caller passes it the result of an allocation) as further evidence. Numbered by address
within (class, kind).

**Sizes** (`likely`): the constant a deleting destructor passes, with `this`, to a sized
deallocation function; else the size of an allocation that is the object of the class: its
result is passed to the class's constructor candidate *and no table is stored into it
afterwards* (`p = new(1272); CanvasItem::CanvasItem(p); p->vptr = Node2D` is a `Node2D`, whose
inlined constructor called its base's: before this rule Godot's `CanvasItem` got 1,352 bytes
that way, more than its derived `Node2D`'s 1,272), or it gets the class's primary table stored
at offset 0 last; the most frequent when they disagree. A base's size larger than a class's
derived from it at offset 0 is dropped (its evidence is a derived object's). Godot `Control`
2,360 bytes, `HSeparator` 2,384, `CanvasItem` none (every allocation that feeds its constructor
is a derived class's); OpenTTD `Window` 192.

## 8. Names

A function without a name of its own (symbol, export, import, PDB, DWARF) gets the model's
(`NameSource::Vtable`, trusted below every other source, above `sub_<hex>`):

| Role | Shown as | C identifier |
| --- | --- | --- |
| a virtual method with one owner and slot | `Window::vf12` (`Multi::vf1_off8` for a function only a secondary table holds) | `Window__vf12` |
| destructor / deleting destructor (slot or candidate) | `Label::~Label`, `Label::~Label (deleting)` | `Label__dtor`, `Label__deleting_dtor` |
| constructor candidate | `Label::Label` (`(2)`, …) | `Label__ctor`, `Label__ctor_2`, … (by address) |
| thunk | `<target>_thunk` | the same |
| folded, or a pure slot | none (`sub_<hex>`): the header lists the classes | |

Class identifiers come from the RTTI or `_ZTV` name (`fd_names::Demangler::rtti_class`, NAMES.md),
else `class_<hex of the primary vtable>`; equal ones get `_2`, `_3` in id order. A function
identifier already taken gets `_2`, `_3` in address order. **Stability**: a derived name depends
on its owner class's name and the slot number only; the slot number stays while the class and its
bases keep their virtual functions (a new virtual function in a base renumbers the slots after
it); unrelated classes never change it; `class_<hex>` changes with the vtable's address.

Functions named by the model (they had no name; before, they printed as `sub_<hex>`): Godot
62,062 of 137,813 (all but two had `sub_<hex>` names before: 75,749 now), OpenTTD 7,208 of
112,712, node 0 (unstripped: every function the model names has a symbol, which it keeps).

## 9. In the pipeline

Headers ([PIPELINE.md](PIPELINE.md)): ` * class: Control (slot 35, overrides Node::get_argument_options…;
also inherited by 1,422 classes)`, ` * class: thunk in slot 1 of the table of Multi for its subobject at
+0x10: adds -0x10 to this, then Multi::a2()`, ` * constructor candidate of Label [likely: installs,
after-alloc]`, ` * destructor of Label (deleting) [likely: installs, slot, frees]`, ` * class: one
body in the slots of unrelated classes (identical code; owner ambiguous): …`; at most 4 roles. The
export writes `classes.tsv` and `methods.tsv`, and `vtables.tsv` gains `class_id` ([CLI.md](../reference/CLI.md)).
`fast-decomp classes`, `class`, `xrefs --class` and `--function Window::vf12` read the model
without decompiling anything.

## 10. Measured

`classes_bench FILE --threads 6 --repeat 5` (release; the image loaded and
discovered first, not counted):

| Binary | Classes (RTTI / only bases) | Tables | Edges rtti / likely | Slots: intro / override / inherited / pure / dtor / deleting / thunk / unknown | Folded | Ctor / dtor candidates | Sizes | Build | Model RSS |
| --- | --- | ---: | --- | --- | ---: | --- | ---: | ---: | ---: |
| `small/cpp-gcc-O2` | 3 (3 / 1) | 2 | 2 / 0 | 4 / 0 / 0 / 0 / 2 / 2 / 0 / 0 | 0 | 0 / 0 | 2 | 0.4 ms | – |
| `big/node` before | 4,300 (403 / 6) | 4,459 | 431 / 2,005 | 16,577 / 4,608 / 6,982 / 2,278 / 3,493 / 3,486 / 562 / 160 | 14,305 | 2,230 / 2,254 | 1,508 | 0.36 s | +9 MB |
| `big/node` after | 3,865 (403 / 6) | 4,069 | 431 / 2,230 | 13,743 / 4,886 / 7,448 / 1,768 / 3,493 / 3,487 / 651 / 94 | 12,923 | 2,244 / 2,243 | 1,481 | 0.32 s + 76 ms | +9 MB |
| `big/godot-win64.exe` before | 8,743 (8,606 / 256) | 8,582 | 8,523 / 0 | 21,839 / 40,422 / 112,597 / 7,303 / 5,656 / 5,659 / 60 / 300 | 41,082 | 1,149 / 9,025 | 7,744 | 0.46–0.49 s | +5 MB |
| `big/godot-win64.exe` after | 8,745 (8,606 / 256) | 8,584 | 8,523 / 0 | 21,141 / 40,374 / 112,597 / 7,303 / 6,031 / 6,034 / 60 / 300 | 41,082 | 1,348 / 11,374 | 7,743 | 0.53 s + 73 ms | +5 MB |
| `big/openttd-msvc.exe` (before = after) | 1,163 (1,163 / 31) | 1,158 | 1,101 / 0 | 1,635 / 2,800 / 8,004 / 0 / 0 / 736 / 29 / 0 | 255 | 2,142 / 380 | 1,103 | 47 ms + 9 ms | +1 MB |
| `big/openttd-msvc.exe`, metadata ignored | 1,121 (0 / 0) | 1,145 | 0 / 562 | 3,768 / 1,689 / 7,026 / 0 / 0 / 652 / 27 / 0 | 1,678 | 2,142 / 380 | 1,099 | 80 ms | – |

("+ N ms": the code evidence, `add_code_evidence`, best of 5 on 6 threads; it runs with the data
statics.) Tables by evidence after: node `symbol|layout` 3,659, `symbol|rtti` 407, `layout` 1,
`symbol` 1, `code` 3; Godot `rtti` 8,450, `layout` 1,215, `code` 2; OpenTTD `msvc` 1,158 (with the
metadata ignored: `code` 1,145). Node has 435 classes fewer: 495 `layout`-only "tables" were
OpenSSL's C method structures (two zero fields, then function pointers; they lie inside data
symbols such as `aes_256_ocb`, `ext_defs`) and V8's `kOpcodeHandlers` arrays (behind a `_ZTV` or
two words of padding), and 39 secondary tables with null destructor slots inside a `_ZTV` group
were read as primary tables of classes of their own (DATA.md); Godot finds more destructor slots
and constructor candidates through `.refptr` (section 4). With every metadata ignored, OpenTTD
end to end (`fast-decomp bench --no-class-metadata`): 1,121 classes (none before), 6,760
functions named by the model (7,208 with RTTI), 4,804 functions with `this` typed by a class
(5,863), 643 virtual calls through a known class (830). `fast-decomp classes --tree
--no-class-metadata` shows `Vehicle` (`class_140bdb930`, 23 slots, 568 bytes) with its 13
descendants, `Train` (664 bytes) below `GroundVehicle<Train>` (608) as in the source, the
`GroundVehicle`s and `SpecializedVehicle`s directly below `Vehicle` (the source has
`SpecializedVehicle` in between: an ancestor edge).

`big/bun` (stripped, C++ built `-fno-rtti`, and showing C++ neither by symbols nor by imports, so
that the header layout is no evidence there): 0 classes before, 1,735 now from code (1,738
tables, 1,440 of them behind an Itanium `[0][0]` header; 401 likely edges); its code evidence
costs 0.64 s (best of 3), `big/zig`'s 0.39 s for no table (its 9,070 `layout` tables already
explain the runs code refers to). Neither has a truth to measure against.

Godot's build, by phase (thread 0's wall time, before the optimisations of section 11): tables 9 ms, prescan 48,
RTTI 28, walk 175 (45,281 functions, 5.2 M instructions; thread time 0.68 s), hierarchy 62
(inference over the 137 classes without RTTI), slots 91, constructors and sizes 34, names 34. The
walk now covers 50,782 functions (the `.refptr` loads make more installers). The code evidence
(Godot 73 ms): its prescan over every function, the walk of the 20 functions that refer to a
candidate word (17,013 candidates), the decisions; on node 2,232 functions walked (49,833
candidates with the metadata ignored: 11,390 functions, 114 ms). Deterministic for any thread
count: `classes_bench --fingerprint` (the model and the vtables hashed) is equal for 1 and 6
threads on Godot, node and OpenTTD without metadata. Peak RSS of `classes_bench` on Godot 406 →
438 MB (+32 MB, the build and the code evidence together).

**Against the sources** (Godot 4.3-stable and OpenTTD 14.1 headers, read by hand and with a small
counting script over the class bodies, `#ifdef TOOLS_ENABLED`/`DEBUG_ENABLED` taken as on):

- Godot, slot counts equal for all 27 classes checked: `Object` 38 (19 virtual functions, 17
  `MTVIRTUAL` ones, the destructor pair at 36/37), `RefCounted` 38, `Resource` 53, `Node` 51 (+13
  new), `CanvasItem` 87 (+36), `Control` 102 (+15), `Separator` 102, `HSeparator` 102,
  `Container` 104, `BoxContainer` 104, `HBoxContainer` 104, `BaseButton` 104, `Button` 105,
  `Label` 102, `Node2D` 87, `Node3D` 55, `Sprite2D` 87, `Timer` 51, `Viewport` 63, `Window` 70,
  `Range` 103, `Slider` 103, `ScrollBar` 103, `TextureRect` 102, `Panel` 102, `LineEdit` 102,
  `Popup` 71; bases all equal (RTTI). Own slots (owner = the class) equal to the source's
  overrides + new virtuals + the 12 `GDCLASS` overrides + the destructor pair for `HSeparator`
  14, `Separator` 15, `Container` 20, `BoxContainer` 17, `BaseButton` 20, `Button` 17, `Label`
  16, `Range` 16, `Slider` 16, `TextureRect` 15, `LineEdit` 24; 2 to 7 fewer for `Node`,
  `CanvasItem`, `Node2D`, `Node3D`, `Sprite2D`, `Timer`, `Viewport`, `Window`: overrides whose
  code is identical to the base's (the `GDCLASS` `_validate_propertyv`-style forwarders collapse
  to the parent's code and are folded into it), pure and null slots of `CanvasItem`.
- OpenTTD, slot counts equal for all 24 classes checked: `Window` 48, `Vehicle` 23,
  `BaseStation` 8, `Station` 8, `Waypoint` 8, `Train`/`RoadVehicle`/`Ship`/`Aircraft`/
  `EffectVehicle`/`DisasterVehicle` 23, `ChunkHandler` 5, `PoolBase` 2, `ScopeResolver` 5,
  `ResolverObject` 5, `NetworkSocketHandler` 1, `NetworkTCPSocketHandler` 4, `Blitter` 21,
  `VideoDriver` 31, `Driver` 4, `MusicDriver` 8, `SoundDriver` 6, `FontCache` 13,
  `TextfileWindow` 51. Own slots equal to overrides + the scalar deleting destructor for `Train`
  20, `RoadVehicle` 20, `Ship` 19, `Aircraft` 18, `EffectVehicle` 3, `DisasterVehicle` 3,
  `Station` 8, `Waypoint` 8, `TextfileWindow` 10 (its 5 `MissingGlyphSearcher` overrides are in
  its table at +0xc0).
- Multiple inheritance: `ClientNetworkContentSocketHandler` (`NetworkContentSocketHandler` at 0,
  `ContentCallback` at +0x50, `HTTPCallback` at +0x58; tables of 11, 6 and 4 slots, as the
  source's 10 + 5 + 3 virtual functions and destructors), `NetworkContentListWindow` (`Window`
  at 0, `ContentCallback` at +0xc0; 48 + 6), `Blitter_32bppSSE2` (`Blitter_32bppSimple` at 0,
  `Blitter_32bppSSE_Base` at +8; 21 + 1); the fixture's `Multi` (`I1` at 0, `I2` at +0x10, the
  override of `I2::a2` a thunk adding -0x10) and `Diamond` (`VL`, `VR` with the virtual base `VB`).

**Method ownership against node's symbols** (`classes_bench --truth`: each primary-table slot
whose function has a C++ symbol: is the class of the symbol the slot's owner?), before → after
the change: 20,791 of 30,560 slots agree (68.0 %) → 21,410 of 30,513 (70.2 %); 5,865 → 5,648
name a class unrelated to the slot's class in the model, and the function is folded (template
instances of identical code, `ReqWrap<…>::Cancel`, or a base edge the inference missed); 3,367 →
3,334 name a class the model does not have (abstract bases without a vtable in an image without
RTTI: `v8::ArrayBuffer::Allocator`, and lambda classes whose demangled forms differ); 499 → 36
name an unrelated class without folding (the 256 slots of each `kOpcodeHandlers` array were
taken for a class's); 26 → 73 name an ancestor the owner should have been (a slot match missed
through a base without a table); 12 → 12 name a class below the owner. Inherited slots showing
the base's name count as agreement (that is the owner).

**Pipeline cost** (`fast-decomp bench` on Godot, 6 jobs, two alternating pairs against `main`,
with a 6 GB memory cap): the model 0.53–0.57 s before the function phase (beside the name
table's demangling; the names' share grows from 2–6 ms to 76–92 ms for the 62,062 derived
names), total +0.25 to +0.8 s of 17.5–17.7 s; peak RSS 1,007–1,053 → 1,020–1,106 MB; C text +11.6
MB (845.0 → 856.6 MB, the header lines). Export: `classes.tsv` 2.2 MB, `methods.tsv` 21.6 MB.

## 11. Limits

- **No real MSVC `/GR-` input was measured end to end with a truth**: the corpus has none and
  none can be built here. What a `/GR-` game gets is measured by switching the metadata off on
  images that have it (sections 4, 5, 10) and on the hand-built image of `tests/msvc.rs`; the one
  real `/GR-` executable found (`ninja.exe`, section 4) has no symbols to check against beyond
  the source's slot counts and sizes.
- Without RTTI, tables follow each other in an MSVC image: a table runs on into the next one
  when no code refers to the next (5 of OpenTTD's 1,145 would, measured with the locators
  present). A member object's table whose class is never stored at offset 0, a secondary table
  without an adjusting thunk, virtual-base tables (stored through the vbtable) are not found.
- In an image with neither RTTI nor symbols, a table split by null slots stays split (a fragment
  cannot be told from a class nothing constructs).
- Without RTTI, 44 to 82 % of the visible base edges are found; 70 to 92 % of the found ones are
  the direct base, the others a further ancestor (destructor-only edges mostly; section 5).
  Classes whose vtable the linker dropped do not exist.
- Owners through a base without a table rest on its children (phantom slots); with one child the
  child owns what it inherited (`introduced`, `likely`).
- Destructor slots, pure virtuals found by shape, constructor and destructor candidates, sizes,
  allocators found by shape: all `likely`. A virtual `release() { delete this; }` frees `this` but
  installs nothing: not taken for a destructor.
- The code walk follows registers only: a `this` spilled to the stack, vtable pointers stored
  through vector registers (`movq xmm0, rax; punpcklqdq; movups [rdi], xmm0`) are missed.
- MSVC virtual base offsets are run-time ones (`None`); Itanium's are read from the class's own
  primary table (the complete object's layout).
- Derived names use the model built before the run; slot numbers change when a base gains a
  virtual function.

# Part 2: classes in the text

The class model of part 1 is used by the type stage, the emitter and the cross references: a
method takes `struct Control *this`, every method, constructor and destructor of a class adds to
one layout per class in `types.h`, a virtual call prints `this->vt->vf35(this, a, b)`, and
`fast-decomp xrefs --function Control::vf35` lists the sites that can reach it. Everything here
is presentation (ARCHITECTURE.md): no IR, no `Summary` and no sound set changes, every fact derived
from the class model is `likely`, and the text stays byte-exact (the AST check and the compiled
tests below).

Code: `crates/fd-analysis/src/types/` (`shapes.rs` class views, `vcalls.rs` recognition,
`unify.rs` the class rule of the merge), `crates/fd-analysis/src/interface/present.rs` (virtual
call arguments), `crates/fd-pipeline/src/` (`classtypes.rs` C names, `this`, vtable types;
`classdecl.rs` layouts; `facts.rs`, `typedecl.rs`; `vcalls.rs` the site index, arguments,
header lines; `data.rs` cross references; `run.rs`), `crates/fd-emit/src/print/expr.rs`
(printing), `crates/fd-data/src/vcalls.rs` (`VcallIndex`).

## 12. `this`

`ClassTypes::this_class(entry)` (before the function phase, from the roles): a slot of class
`C`'s table for subobject `k` gives, for `k = 0`, the slot's **owner** (the class whose
implementation it is: `Node::vf35` inherited by 300 classes is a `Node` method); for `k ≠ 0`
the base subobject's class at `k` (`subobject_class`: the most derived base at that offset; a
this-adjusting thunk's target is in the primary table and gets the full object); a constructor
or destructor candidate its class; pure slots nothing. `this` arrives in the first integer
argument register, except that on an Itanium image (System V, mingw: no MSVC RTTI) a method
that returns its first argument's entry value returns a class or structure by value through a
hidden slot that comes first: its `this` is the second argument (`TypeContext::
return_slot_first`; before this rule Godot printed about 3,000 `this->vt = (void *)0x3f800000;`
stores of results, and `Object` collected 394 fields). Not for a constructor or destructor
candidate: the object it builds is its first argument, returned or not (node's
`DecimalQuantity::toScientificString` builds the `UnicodeString` it returns in its hidden
slot, is a constructor candidate of `UnicodeString`, and its `DecimalQuantity` was typed a
`UnicodeString`, which the flow carried to nine parameters of ICU's number formatting). With several roles, the class every other
role's class derives from at offset 0; when the roles disagree beyond that (folded code shared
by unrelated classes), nothing. The type stage gets it as `TypeContext::this_class`: the entry
value of the first integer argument (`rdi`, `rcx`) gets `PTR_LIKELY` and its view the class tag
`Tag::class(id)` (bit 63 set: no function or library tag has it), even without field accesses.
It composes with the lattice: a `this` the code proves to be a float is a conflict and stays an
integer. The parameter is named `this` (reserved in `cnames.rs`), and the text names the class:
`uint64_t Control__vf35(struct Control *this, uint64_t a2)`.

Two more sources give an object its class (`shapes.rs`): an object whose vtable pointer
(offset 0) the function stores a constant address point into (an inlined constructor:
`ClassFacts::vtable_class`; of several, the most derived one, none when unrelated), and a value
passed as `this` to a method or structor of a class (its summary's tag), when the value has no
field of its own or all its fields lie inside that class's known size. The last one is a lower
bound: a derived class's destructor passes `this` to its base's, and before the size rule
OpenTTD's `Window` (192 bytes) collected 307 fields of derived windows; a value with fields
beyond the class keeps its own structure, and the merge decides (it may join the class's
component; a structure of a component with a class is named after the class:
`#define s_1408_0 Control`).

## 13. One layout per class

**Collecting.** Every function's views with a class tag have that tag, so the whole-program
merge (TYPES.md section 3) unions them like any tag's views; merges with other tags pass its
compatibility test, and **two classes are never one structure** (`refused_classes`: a derived
method passing `this` to a base method would otherwise glue `Control` and `CanvasItem`).

**Ownership** (`classdecl.rs`). A field of class `C` at offset `o` belongs to `C`'s primary base
`B` (its non-virtual base at offset 0) when `o` lies inside `B`'s macro: `B`'s known size, else
the end of `B`'s fields (grown by what moved into it). Fields move up to a fixpoint, one level per
round; a move only grows a base, so the result does not depend on the order of the classes,
and every class derived from `B` sees the same fields of `B`. A field inside a base subobject
at a non-zero offset (multiple inheritance) is copied into that base, relative to it, and kept in
`C`. Risks: with sizes unknown, a field of a derived class that no method of the base touches,
below the end of the base's evidence, is the base's; with Itanium's reuse of a base's tail
padding (a derived class's first member inside the padding of its non-POD base), a derived member
below the base's size is the base's. Measured below (section 18).

**Where a class's layout ends.** An object typed with a class is often of a derived one
(`this` of an inherited method, a value the flow gives its common base, an object passed to a
base's method), so three rules keep a derived class's members out of the base:

- A view typed with a class of known size has no field that starts at or beyond the size
  (`shapes.rs`): the access prints by offset, `*(uint64_u *)((void *)this + 88)`.
- The whole-program merge (TYPES.md section 3) joins a structure that is no class to a class's
  component only when its fields end inside the class's known size, or, for a class of unknown
  size, inside the end of the class's own views' fields (fixed before the merges, so that
  their order does not matter). Before, a function that received a `DThinker` and used it as
  an `AActor` merged its structure into `DThinker`: GZDoom's `DThinker` (64 bytes) had 280
  fields, which each of its 46 derived classes inherits.
- A base of unknown size owns the fields of its derived classes that start below the end of
  its own evidence; the fields that move into it do not extend that (a vector store over two
  members reached past the end and the next field moved in).

Measured in section 18c. The cost: a structure that reaches beyond the class but also holds
true fields of it stays a structure of its own (`struct s_…`), and the class loses those
fields (exact fields: -1.6 to -3.6 %).

**Sizes.** The model's sizes (`likely`) bound a class's macro: a field that starts beyond it is
counted (`beyond_size`, it measures how wrong a size or an ownership is) and declared in the
class's own structure only (the `_beyond_size` lane), so derived classes still start their own
members at the size. No field a function's text prints is ever dropped.

**Declarations** (`types.h`, classes first, bases before derived classes). Choice: macro chains.
The plan-9 / Microsoft extension (`struct Control { struct CanvasItem; ... }`) needs
`-fms-extensions` (the dialect has none) and still types `vt` with the root class's vtable type;
explicit nesting makes every access `ctl->base.base.f0x18_64` and needs a cast at every upcast;
flattening repeats every inherited field in every class (Godot: 8,743 classes, chains of 10).
A macro of a class's *own* members that starts with its base's keeps names short and the same
along the chain, compiles in plain gnu17, and keeps `types.h` small:

```c
#define FD_SLOTS_Rect \
    fn_t vf0_dtor; \
    fn_t vf1_deleting_dtor; \
    fn_t vf2_area; \
    fn_t vf3_name;
struct Rect_vtbl { FD_SLOTS_Rect } __attribute__((packed));
_Static_assert(sizeof(struct Rect_vtbl) == 32, "");

/* class Rect: Shape at +0; 24 bytes; 2 own fields */
#define FD_FIELDS_Rect FD_FIELDS_Shape \
    union { uint64_t f0x8_64; double f0x8_f64; }; \
    union { uint64_t f0x10_64; double f0x10_f64; };
struct Rect { struct Rect_vtbl *vt; FD_FIELDS_Rect } __attribute__((packed));
_Static_assert(sizeof(struct Rect) == 24, "");
```

Every structure is packed, gaps are padding members, overlapping fields are union lanes, sizes
are asserted (TYPES.md section 4). The vtable pointer is the first member, typed with the
class's own vtable type (`ctl->vt->vf35`); the vtable type is again a macro chain whose slot `k`
is at byte `8 * k`. A base at a non-zero offset is an overlaid member: `union { struct { vt;
FD_FIELDS_Multi }; struct { uint8_t _at_Other_base[40]; struct Other Other_base; }; }`, so
`&w->Other_base` is `(char *)w + 40` and `w->Other_base.vt` its vtable pointer. A class the
model knows only from RTTI base lists (MSVC lists non-polymorphic bases too) that is no class's
base at offset 0 has no `vt`. Upcasts at offset 0 are plain casts (the same address); the text
casts a method's object to its class when it passes another type
(`Base__Base((struct Base *)v1)`, `CallFact::this_cast`). Field names stay offset-based.

A function's own text declares no class layout: a one-line reminder,
`struct Control; /* likely: a class, its layout is in types.h; fields used here: f0x18_64, … */`.
Fields that overlap a vtable pointer are no fields (the text reads and writes it through `vt`).

## 14. Virtual calls

**Recognition** (`vcalls.rs`, on the SSA form after the analysis): a call or tail call whose
target is `load(load(object + d) + 8·k)` (64-bit loads, `k` below 16,384) with the object, or
`object + c`, in the first argument register. The vtable pointer's value gets no structure view
(it is a table, not an object). Without the type stage (`--no-types`) the calls are recognised
too, without classes. The receiver's class is its view's class tag.

**Printing** (the emitter checks the shape on its own expressions, so the text is exact whatever
the facts say):

| Case | Text |
| --- | --- |
| the object is a class pointer, the vtable pointer loaded in the call | `this->vt->vf35(this, a2)`; a secondary table `w->Other_base.vt->vf2(..)` |
| the vtable pointer in a variable (read before a store), class known | `((struct Derived_vtbl *)v2)->vf2_get(this, a2)` |
| the class is not known | `VCALL(p, 35)(p, ..)`, `VTCALL(v, 35)(..)` (prelude macros: the same two loads) |
| a slot read into a variable (gcc's speculative devirtualization compares it) | `v5 = (uint64_t)this->vt->vf34;` then `((fn_t)v5)(this)` |
| a vtable pointer stored (constructors, destructors) | `this->vt = (void *)&vtable_Label;` |
| a proven receiver | `Label__vf35(this, a2) /* virtual call, resolved: the receiver's vtable is stored above */` |

Slot members are named `vf<k>`, with the method's name when the introducing class's function
has one (`vf2_area`, `vf12_MemoryInfo`, `vf0_dtor`, `vf1_deleting_dtor`).

**Arguments.** An indirect call's list is the prepared-register guess (INTERFACE.md section 3),
which drops an argument the caller passes on untouched; the receiver is always added. For a call
whose class is known, the implementations in the receiver's subtree (`Descendants::
implementations`: the slot of every class whose primary chain contains it) have summaries, but
the schedule is bottom-up over *direct* calls: whether an implementation's summary exists when
its virtual caller runs depends on the threads. So the decision waits for the end of the
bottom-up pass: a site whose printed argument registers differ from the union of its
implementations' parameters gets its function reprocessed in the second pass (with return and
kind demand), printing those registers (`InterfaceContext::virtual_args`, presentation only).
Measured (section 18): few sites have a class, so it is cheap.

**Exact receivers.** The vtable pointer was stored by this function, in the same block, with a
constant address point, and between the store and the load only pure operations, loads, stores
to other bytes of the same object and stores to the frame (premise P6) happen: no call (a
constructor *call* proves nothing), no unknown effect, no store through another pointer. The call
then reaches exactly the function in that slot of that table (read-only memory, premise P5): it
prints by name and the cross references record a direct call. Compilers usually devirtualize
these themselves (gcc `-O2` even with `-fno-devirtualize`), so they are rare in optimized code.

## 14a. The class flow

A value's class from its own function (`this`, a stored vtable, a value passed as `this`) is
what sections 12 and 13 give. The class flow (`fd-analysis/src/types/flow.rs`, the evidence;
`fd-pipeline/src/classflow.rs`, the solve) gives classes to what the program moves objects
through: parameters, results, fields, globals, frame slots and what a pointer parameter points
to. Presentation only and `likely`, like every class.

**Evidence records** (first pass, type stage: `Types::flow_locals`, `Types::flow`). The
*locals* of a function are its lattice classes (TYPES.md section 1) that may hold an object
(64 bits, not a frame address, not decided an integer or a float), named by their smallest
instruction id (the same value in the second pass). Per local, where its class comes from:
a parameter slot (the flow's slots: the six integer argument registers, then the first two
stack arguments, slots 6 and 7), a direct call's result (`Result`), a virtual call's result
(`VResult`: the object and the slot), the result of a call through a global's code pointer
(`CodeResult`, below), a library or allocation function's result (`Fresh`: memory of no
class yet, a source of nothing), a 64-bit load at a constant offset of another local
(`Load`), from a frame slot (`FrameLoad`, or `Copy` of the local the store reaching it stored,
below) or a global (`GlobalLoad`), and objects known to be of a class (`Built`: a vtable stored
into it, the most derived per object value; passed as `this` to a constructor candidate; the
result of a `dynamic_cast`, below; an object of the function's own frame, below); and where it
goes: an argument of a direct call (`Arg`) or of a virtual call (`VArg`), a store into a
field, a frame slot or a global (a constant stored into a global: `GlobalStoreConst`, a code
pointer when it is a function's entry), the result (`Return`, or `Forward` for a tail call). An address passed as an
argument names a *cell*: `&local` (`ArgFrame`), `&obj->member` (`ArgField`), `&global`
(`ArgGlobal`). Something else reaching a parameter, a cell or the result (a constant, a number,
a value with no source) is recorded too (`…Other`): it makes them unknown. So is a local
one of whose values comes from where no fact says (`Unknown`, with why: a load from memory no
cell names, an array element, the caller's part of the frame, a field of an object without a
source, an indirect call's result, a register's entry value): measured on OpenTTD before the
rule, `GetLogData` picked `Game::instance` (a `GameInstance`) or a company's AI instance from
a pool, and the value was typed `GameInstance`; a library or allocation function's result is
no such source (fresh memory gets its class from the constructor called on it) but no class
either: what it reaches without one is unknown at the end like any value without a class (a
factory whose constructor the model does not know returns an object of unknown class).

**Frame loads by their reaching store** (`reaching_store`). A 64-bit frame load takes what
the store reaching it stored (`Copy`): the last store to the same 8 bytes back through its
block and then the chain of blocks with one predecessor (at most 512 instructions, 16
blocks); a store over part of the slot, a call given the address of a frame byte within 256
bytes below the slot (an object there it may fill; for a slot of the caller's part, any
address of that part below it: an object of the function's own frame does not reach above the
entry stack pointer), such an address stored, an unknown effect or a non-removable intrinsic
end the walk. A store through a pointer not derived from the stack pointer does not touch the
frame (premise P6); the call's own stack pointer is no address it is given. A load the walk
does not explain reads the flow-insensitive frame cell (the function's own frame) or is unknown
(the caller's part). A load above the entry stack pointer that reaches the entry is a **stack
argument**: the first two (Win64 `entry sp + 0x28`, `+ 0x30`; System V `+ 8`, `+ 16`) are the
flow's parameter slots 6 and 7, and the callers' arguments there (`Loc::Stack` of the
interface) flow in. So a parameter spilled to its home slot and read back after a call
(MSVC and mingw spill the parameters around calls in large functions: Godot's
`MethodBind*::call` reload `p_object` from the home area) is the parameter, and OpenTTD's
`WindowDesc::WindowDesc` storing `this` into its fifth argument's home slot after reading it
no longer needs the caller's part to be no cell.

**Objects of the frame** (`frame_objects`). A frame address `entry sp + o` (`o < 0`) whose 8
bytes get a constant address point (or that is passed as `this` to a constructor candidate) is
an object of that class, the most derived of several (none when two are unrelated): its
address values are locals with a `Built` source, passed, stored and returned like any object
(Godot's `OS_Windows os(hInstance);` in `main`, whose inlined constructor stores `this` into
`OS::singleton`; MSVC's `std::function` callables built in the frame and their `_Impl`
pointer; ANGLE's traversers built on the stack and passed to `traverse`). A frame slot that
also gets anything other than an address point or an address of the image over its vtable
pointer is none: the compiler reuses slots for other variables on other paths (OpenTTD's
nlohmann `parse_error::create` callers keep an exception object and a source position in one
slot).

**Code pointers** (`code_pointers`). A call through a code pointer a global holds
(`call [rip + g]`) returns the join of the results of the functions stored into the global
(`GlobalStoreConst` facts whose constant is a function entry, and the value the image holds
there before the program runs); anything else stored there, or the global's address passed
to a callee, leaves the result unknown. Godot registers its rendering compositor factories in
`RendererCompositor::_create_func`. Each record also
says which locals the text shows (a view, a parameter, the result, a virtual call's object),
how far their accesses and slots reach, and `TypeShape::points` (the parameter slots whose
pointee the function reads or writes, itself or through its callees) lets callers leave out
address arguments nobody reads through. The pipeline keeps a compact copy per function
(`FlowRecord`: 16 bytes per local, 12 per fact; arguments and results that are no object are
one bit per callee slot, not facts) until the solve.

**Cells and the join.** The solve's unknowns are per function its parameter slots and its
result, and the cells: `Field(owner, offset)` (the class whose layout holds the offset: the
most-base class of the object's primary chain whose known size the field starts in, as
`classdecl.rs` attributes fields; none beyond the object's own known size), `Global(address)`,
and per function and slot `DerefIn` (what the callers' cells hold where the parameter points:
read by the function) and `DerefOut` (what it stores there: given back to every caller's
cell). A frame slot is private to its function's record. A load through a parameter's entry
value reads `DerefIn ⊔ DerefOut` there, a store writes `DerefOut`; a call passing a cell's
address links the callee's offsets (`derefs`: those it reads or writes through the parameter,
transitively through the callees it passes the pointer to, at most 32 per slot) with the cell
at the same offsets. So `Ref<T> f()` returning through a hidden slot types the caller's frame
slot, `fill(&p)` types `p`, and a setter's `this->m = v` types the field from the setter's
callers. Two classes meet as their nearest common ancestor through primary bases; unrelated
classes give the lattice's top, no class.

**The solve** runs on one thread beside the second pass (PIPELINE.md). Its cells: fields and
globals in a hash map; what the parameters point to (`DerefIn`, `DerefOut`) in two arrays over
each function's (slot, offset) list (`derefs`), with a map for the offsets beyond it; a record
keeps the facts a local's class comes from apart from those saying where it goes, and a
record without a local reading another local or the frame needs one round of its local
fixpoint. None of this changes the order of the evaluations.

**Unknown evidence leaves no class.** The solve runs to a fixpoint in rounds (a round
evaluates the records whose inputs changed in the round before; a record's locals are a small
local fixpoint over its loads and frame slots), then a second phase gives every value still
without a class the top where it flows: a parameter one caller passes an object of unknown
class, a field one function stores an unknown value into, a result one return gives an unknown
value, have no class. A conflict flows on as well (a local reading a top cell is a top). Only
null constants are no evidence. Measured on the fixture, the lenient join (ignoring unknown
values) typed `cast_width(Shape *s)` as `Square *` because its other caller passes an untyped
field: a wrong class, which the rule removes; on Godot the lenient join gave 14,230 receivers
a class at an earlier state of the class flow, the strict one 12,391 (about 13 % fewer).

**Parameters** take the flow only when their callers are all known (demand's rule: not
exported, not an entry point, not address-taken, a direct caller) or the function is a virtual
method: its parameters then come from its direct callers and from the virtual calls through its
slot whose receiver's class is known (`implementations`: the slot is the contract of every
override). A virtual call's result is the join of its implementations' results. A slot past
the end of the receiver's class's own table reaches no implementation in the solve: the object
is of a more derived class the solve does not know (a downcast), not of every class of the
subtree whose table is that long (on node it gave ICU's unrelated `operator==` overrides the
`UnicodeString` a call through a `UObject` passed).
**`dynamic_cast`**: a call passing two RTTI records of classes (`__dynamic_cast(p, &typeid(A),
&typeid(B), hint)`, Itanium; `__RTDynamicCast(p, delta, &A, &B, ref)`, MSVC) returns a `B` or
null: the type stage gives its result the class at once (first pass; `ClassFacts::
type_info_class`), Godot's `Object::cast_to<T>` among them (8,617 calls).

**Downcasts are not proven.** A value the flow types `B` whose own accesses or virtual calls
reach beyond `B` (offsets past its known size, slots past its table) is used as a more derived
class: it gets the one class of `B`'s subtree they fit when there is exactly one (counted,
`narrowed`), else no class (`downcasts`). A class whose vtable the image lacks (an abstract
base: `Shape` in the fixture) says nothing about slots.

**The second pass.** A function is processed again (with return and kind demand, PIPELINE.md)
when the flow gives a class to a virtual call's object or to a parameter or the result; the
other values' new classes change only the name of their declared structure and wait for a
rerun that happens anyway. The worker hands the type stage the (value, class) list
(`TypeContext::flow`; the class of the result as the entry for `Inst::NONE`): the values become
`likely` pointers whose views are the classes' layouts (after `this`, a stored vtable and a
`dynamic_cast`, before the lower bound of a value passed as `this`), a result whose returned
objects all derive from the result's class points to it (`make()` returning a `Rect` or a
`Circle` is `struct Shape *make(..)`), and the vcalls print through the class when the slot is
in the class's table. Rounds of reruns are not needed: the solve's rounds run on the records.

**`types.h`.** A field the flow gives a class is a pointer member over the same bytes:
`union { uint64_t f0x10_64; struct Square *f0x10_p; };` (on the class whose layout declares the
field; the join of what the flow says of the classes it is attributed from). The texts keep
the integer member and their casts (`v3 = (struct Square *)this->f0x10_64;`): which class
declares a field is known only once every text exists.

## 15. Cross references

Each function's sites (`fd_data::VcallSite`: site, class, vtable pointer offset, slot, resolved
target, printed argument slots) are indexed after the bottom-up pass (`VcallIndex`, by caller and
by (class, offset, slot)). `xrefs.tsv` gets a row per site with a class: kind `vcall`, address
the class's vtable, target `Control::vf35` (`Multi::vf2_off40` through a secondary table); a
resolved site a `call` row. `fast-decomp xrefs FILE --function Control::vf35` lists, after the
direct callers, the sites that can reach the function (`from … vcall … (likely)`): for each slot
it holds in class `D`'s table at subobject `o`, the sites through that slot of a class of `D`'s
primary chain at `o`, and for `o ≠ 0` of the subobject's class and its chain at 0. A method's
header lists up to 8 of them (` * virtual caller (likely): Derived::put(long) at 0x1330, through
Derived::vf2 (vf2_get)`): known only after every function ran, they are added by the sink at the
end of the run (`Sink::annotate`); `decompile` of one function does not show them.

## 16. Constructors and destructors

A vtable store prints through the layout (`this->vt = (void *)&vtable_Label;`), base
constructor calls by their derived names (`Base__Base(this)`), and the header's
` * constructor candidate of Label [likely: installs, after-alloc]` line is part 1's.

## 17. Validity

- The AST check (EMIT.md section 7) is unaffected by construction (printing only) and stays at
  zero failures (selfcheck below).
- `fd-pipeline/tests/classes.rs`: the C++ fixture `classes_fixture.cpp` (single and multiple
  inheritance, overrides, calls through `this`, a base pointer and a secondary base, an object
  constructed inline, constructors and destructors) built with and without RTTI: the expected
  texts (structural), `types.h` compiled with `-Wall -Werror`, the same output for 1 and 4
  threads, and the typed texts compiled against the prelude and `types.h` and run against the
  untyped ones on objects in an arena whose vtable pointers point to recording functions:
  results, memory and the log of virtual calls (slot, receiver) equal.
- `fd-analysis/tests/classes.rs`: `this` typing, the conflict rule, stored vtables, recognition
  with and without a class, proven receivers and the barriers that cancel them, the merge's class
  rule. `fd-emit/tests/shapes.rs`: every printed form, AST-checked.

## 18. Measured

Counters (`fast-decomp bench --jobs 6`; `class_types` of `--json`):

| Binary | typed `this` | class views | layouts with fields / fields | moved to a base / copied to a subobject / beyond a known size | virtual calls: with class / proven | printed through the class / generic | argument lists redone (functions) |
| --- | ---: | ---: | --- | --- | --- | --- | --- |
| `big/godot-win64.exe` | 49,176 | 74,401 | 7,682 / 74,362 | 34,357 / 4,652 / 1,945 | 53,637: 4,822 / 0 | 1,890 / 35,899 | 1,213 sites (917) |
| `big/openttd-msvc.exe` | 5,852 | 9,805 | 653 / 4,734 | 3,653 / 0 / 428 | 7,262: 832 / 0 | 809 / 6,665 | 330 sites (311) |

Most virtual calls go through an object that is not `this` (a parameter, a field): their class
is unknown, they print `VCALL`. The calls printed neither way are calls of a slot read into a
variable first (`v5 = (uint64_t)this->vt->vf34; … ((fn_t)v5)(this)`: gcc's speculative
devirtualization compares the slot with a known function). No receiver was proven in the two
optimized programs (the compilers devirtualize those calls themselves); the IR tests cover the
rule. Argument lists: of the class-known sites whose implementations all have summaries,
Godot 3,549 agreed with the union of the implementations' parameters and 1,213 did not
(OpenTTD 429 / 330); their 917 functions (311) are reprocessed in the second pass: 1.9 s of
thread time on Godot (about 2 % of the function phase), 94 ms on OpenTTD (0.6 %). Measured
before deciding; a pass over every function with a virtual call (22,612 on Godot) was not
considered further.

**Layouts against DWARF** (`scripts/class_layouts.py BIN EXPORT`, `readelf --debug-dump=info`;
`tests/classes_fixture.cpp`, `corpus/small/cpp.cpp` and `scripts/twenty_classes.cpp`, 21
classes in a game-object shape with two secondary interfaces, `g++ -g -O2`, with and without
RTTI; own fields of each class against the members the class itself declares):

| Binary | classes | own fields | exact | inside a member | owner: a base's member | owner: a derived class's | wrong | beyond the size |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fixture (RTTI / none) | 5 / 5 | 7 / 8 | 7 / 7 | 0 / 0 | 0 / 1 | 0 / 0 | 0 / 0 | 0 / 0 |
| `cpp.cpp` | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| twenty classes (RTTI / none) | 21 / 21 | 89 / 88 | 44 / 44 | 25 / 25 | 3 / 5 | 12 / 9 | 5 / 5 | 8 / 6 |

79 % of the recovered fields are exact or inside a member. Every "derived class's" field is
Itanium's tail-padding reuse (section 13): `Spatial` is 88 bytes with its data ending at 0x54,
and `Entity`, `Camera` and `Light` place their first members at 0x54, so the size rule gives them
to `Spatial` (and its structure grows to 92 bytes: beyond its size). A base's *data* size instead
of its object size would fix it; neither image says it. The "base's member" fields are the
copies kept in a class for a secondary base (intended) and, without RTTI, a secondary base the
model does not know. The wrong ones are compiler-merged accesses (two adjacent members stored as
one word), none in padding. Sizes agree with DWARF for every class with a vtable.

**`this` against node's symbols** (`big/node`, unstripped, no RTTI; `node_agree.py` of the vcalls
package on an export): of 11,102 functions with a class-typed `this` and a qualified C++ name,
the class is the symbol's for 10,333 (93.1 %), a base of it for 151 (115 at another offset:
non-virtual thunks, which do receive the secondary base), not in the model for 150, unrelated
for 468: 367 from one false vtable (V8's `kOpcodeHandlers`, a table of 256 member-function
pointers in read-only data that fd-data took for a vtable), 73 a return slot (a method
returning a class by value has its result's address in `rdi`, passed to that class's
constructor: typed, no longer named `this`), 24 thunks whose base link the model lacks, 2
integer constants read as one-slot vtables, 2 others. Measured again on `main` before the
MSVC class work: 9,670 of 10,251 (94.3 %), unrelated 376; after it: 10,081 of 10,454
(96.4 %), a base at another offset 287 (the secondary tables with null destructor slots are now
read as secondaries: their thunks receive the subobject), not in the model 70, a base at +0 9,
unrelated 7 (ICU methods returning a class by value through a slot passed to its constructor).
The false tables are gone by rule (DATA.md): a run ends where a sized `_ZTV` symbol ends, and no
`layout` evidence is given to a run that a data symbol other than a vtable group starts or
contains.

**Against the sources, by hand** (Godot 4.3-stable and OpenTTD 14.1 headers; offsets worked out
from the members). OpenTTD, 10 classes (`Window`, `Vehicle`, `Train`, `RoadVehicle`,
`BaseStation`, `Station`, `Blitter_32bppAnim`, `VideoDriver`, `ScriptInstance`,
`NetworkTCPSocketHandler`): all good (`Window`'s 38 fields are 24 of its 25 members; `Vehicle`'s
split from `BaseConsist` exact; `Station`'s `goods[64]` array not recovered, as expected).
Godot, before the return-slot rule: good from `Viewport` down the GUI chain (`Viewport`,
`Window`, `Label`, `Button`, `BaseButton`: members where the source puts them, `GDVIRTUAL`
triples at their stride), partly right for `Node`, `CanvasItem`, `Control` (exact tails, wrong
starts), wrong at the root (`Object`, `RefCounted`, `Resource`, `Node2D`): the return slots taken
for `this` (fixed: `Object` 394 → 109 own fields, constant stores into `this->vt` 3,048 → 18) and a
field straddling a size that chained the macro on (fixed: a straddler extends the macro, the
fields after it go beyond the size). `CanvasItem`'s size (1,352 bytes, from a derived class's
allocation, larger than `Node2D`'s 1,272, so that `Node2D`'s members were `CanvasItem`'s) is gone
since the size rules of section 7. Virtual calls: 13 Godot and 16 OpenTTD functions with class-typed calls, every
slot the method the source calls there (`Control::get_combined_minimum_size` calls
`get_minimum_size` as `this->vt->vf90(this)`, `Window::popup` five calls, OpenTTD's
`Window::Close` `OnFocusLost(true)` as `vf16(this, 1)`, MSVC's reversed order of overloaded
virtuals included).

**Text** (`scripts/noise.py` on single-file exports, before → after):

| Binary | raw `((fn_t)*(uint64_u *)(*(uint64_u *)` calls | through the class / generic | `p->field` | raw accesses | casts | declaration bytes |
| --- | --- | --- | --- | --- | --- | --- |
| `small/cpp-gcc-O2` | 5 → 0 | 0 / 5 | 111 → 110 | 129 → 118 | 370 → 370 | 6,012 → 6,706 |
| `big/openttd-msvc.exe` | 2,689 → 12 | 809 / 6,665 | 339,373 → 331,798 | 263,470 → 252,050 | 423,193 → 430,699 | 7,835,749 → 7,793,256 |
| `big/godot-win64.exe` | 15,374 → 2,142 | 1,834 / 35,955 | 1,629,727 → 1,544,487 | 2,016,930 → 1,988,751 | 3,501,756 → 3,543,979 | 44,509,916 → 44,653,387 |
| `big/node` | 11,552 → 357 | 1,507 / 19,086 | 1,239,308 → 1,218,916 | 1,207,281 → 1,177,433 | 2,575,278 → 2,606,319 | 27,507,535 → 29,959,421 |

(Before the return-slot rule for Godot and node.) Fewer field accesses: a field of a class
overlapping a vtable pointer is none, and values that used to have one function's structure now
have a class whose fields may be elsewhere. More casts: `(uint64_t)this->vt->vf34` and
`(struct Base *)` upcasts. `types.h` does not shrink: the class section (every class's vtable
type and macro) replaces nothing in it, the per-function texts' declarations shrink (Godot's
directory export 20 MB smaller).

**Cost** (`fast-decomp bench --jobs 6`, with a 6 GB memory cap, two alternating pairs
against `main`, machine at load 1.5 to 3): Godot process CPU time of the function phase
88.0–89.9 s → 91.4–91.9 s (+3 %), its wall time 15.2–15.5 s → 15.8 s, peak RSS 1,049–1,108 MB →
1,020–1,024 MB (within the noise); OpenTTD 14.7–15.8 s → 15.5–15.6 s CPU, 314–321 → 323–324 MB.
The class types are built once (milliseconds); the second pass grows by 917 functions on Godot.

**Validity.** `fast-decomp selfcheck`: 0 failures on the 6 x86-64 binaries of `small/` and the
11 of `bin/`, and on 20,000-function samples of Godot and OpenTTD; node's sample has the 2
failures `main` has too (an AST difference in `RecordVirtualExternalStringDetails`, a
structuring condition in ICU's `doLoadFromCommonData`). OpenTTD exported with 1 and 6 threads:
112,723 files identical.

## 18a. The class flow, measured

`fast-decomp bench --jobs 6 --json` (`class_flow`, `class_types`), merged `main` (09fb04e)
against the change, two alternating pairs with a 6 GB memory cap on a machine at load 12
to 15 (two other selfchecks):

| Binary | virtual calls | with the receiver's class | printed through the class | pointer fields in `types.h` | functions processed again for the flow (only for it) |
| --- | ---: | --- | --- | ---: | --- |
| `big/godot-win64.exe` | 53,637 | 4,812 (9.0 %) → 12,305–12,332 (23.0 %) | 1,888 → 6,571–6,582 | 4,125 | 4,991 (3,791) |
| `big/openttd-msvc.exe` | 7,262 | 830 (11.4 %) → 1,078 (14.8 %) | 805 → 998 | 42 | 843 (599) |
| Godot `--no-class-metadata` | 53,637 | 4,345 → 9,350 | 1,665 → 4,903 | | 4,205 |
| OpenTTD `--no-class-metadata` | 7,262 | 643 → 853 | 622 → 794 | 133 | 744 |
| `big/ninja-msvc-nortti.exe` | 180 | 13 → 14 | 12 → 13 | | 9 |

Godot's solve, of 133,117 records (1.59 M locals, 4.39 M facts, 78 MB): 416,125 record
evaluations in 28 rounds (18 in the first phase), 4,454 parameters, 1,463 results, 4,198
fields, 239 globals and 7,735 parameter pointees with a class (79,215, 60,629, 36,462 conflicting
or unknown); 31,084 printed values typed (1,227 refined from a lower bound, 94 results joined
over their returns), 1,054 downcasts left untyped, 2 narrowed to the one fitting class.
**Rounds** (the virtual calls whose object has a class at the end of each round of the first
phase, before the second phase's unknown rule and the final checks): 7,630, 13,882, 13,971,
14,134, 14,201, 14,214, 14,221: a second round gives 98 % of the fixpoint's gain, the rest
moves 2 %. Rounds run on the records, so their cost is the solve's (one rerun per function
whatever their number).

**Where the untyped receivers come from** (`untyped_receivers` of `--json`, Godot): a
parameter 13,656 (its callers pass an object of unknown class, or it has none in the image:
the methods ClassDB binds and calls through pointers), a field of a structure 8,499 (a plain
structure, a `Ref<T>`, a container, or a field some function stores an unknown value into), a
frame slot 7,668, a merge 3,894, a global 2,454, a field of an untyped object 2,192, a computed
address 1,553 (array and container elements: no cell), a virtual call's result 858, a direct
call's result 437. OpenTTD: a field of a structure 1,870, a parameter 1,282, a frame slot 548,
a computed address 342 (its pools: `Vehicle::Get(i)` is an element), a global 292.

**Against DWARF** (`tests/classflow.rs`, `classflow_fixture.cpp`, `g++ -O2 -g`): with RTTI every
parameter and result the source declares a pointer to a class of the model is typed (12 of
12: 9 the declared class, 3 the class derived from it that all callers pass, e.g. `level1(Rect
*)` called with a `Square` and a `Rect` is `Rect`, `set_rect(Rect *)` called only with
`Square`s is `Square`), and the three pointer members: `Holder::shape` (a `Rect` and a
`Circle` stored) is `Shape`, `Holder::rect` `Square`, `Holder::next` `Holder`, `Holder::any`
(`void *`: a `Circle` and an `Unrelated`) none. Without RTTI the model has neither `Shape`
(its vtable is dropped) nor `Square : Rect`: what meets there is untyped, nothing is wrong
(3 of 6 parameters and results typed, 2 of 3 members). Precision counts the declared class or
one derived from it as right: what flows is what objects are there.

**By hand** against the sources (OpenTTD 14.1, Godot 4.3-stable; offsets worked out from the
members). OpenTTD, 15 of its 42 pointer fields: `Window::nested_focus` (+0x68, `NWidgetCore`)
and `shade_select` (+0x98, `NWidgetStacked`), `ResolverObject::default_scope.ro` (+0x10), the
resolvers' scope back-references (`AirportResolverObject` +0x58: the object itself, declared
`ResolverObject &`) and town scopes (`std::unique_ptr<TownScopeResolver>`), `WaypointWindow::
wp`, `GameSettingsWindow`'s four `SettingEntry *`, `NWidgetSmallmapDisplay::smallmap_window`:
all right. One was wrong before the caller's-frame rule (`WindowDesc` +0x20, `ini_key`, typed
`WindowDesc` from the home slot `this` was stored into) and one receiver before the unknown
rule (`GetLogData`'s `Game::instance` or an AI instance, typed `GameInstance`); both are tests
now. Godot: `AcceptDialog`'s `bg_panel`, `message_label`, `buttons_hbox`, `ok_button` (`Panel`,
`Label`, `HBoxContainer`, `Button`), `ScrollBar`'s theme cache (5 `Ref<StyleBox>`, 6
`Ref<Texture2D>` at their offsets) right; `ScrollBar::drag_node` (`Node *`) is `Control`, the
class every visible store gives it.

**Cost** (Godot, `bench --jobs 6`, two alternating pairs at load 3.6 to 4.4 after the merges
of `msvc-classes` and `strnames`): process CPU of the function phase 89.9–90.8 s → 102.4–103.2 s
(+14 %), total wall time 18.3–18.4 s → 22.6–23.9 s, peak RSS 1,085–1,098 → 1,230–1,283 MB;
OpenTTD (loaded runs) 16.0–16.9 → 18.1 s CPU (+10 %), 351–358 → 383–387 MB. With the phase
timers (`--profile`, thread time): the evidence `types.flow` 3.3 s, the driver's records 0.6 s,
the second pass 14.5 → 20.6 s (11,453 → 15,324 functions), the solve 2.7–3.2 s of wall time
on one thread; resident memory after the bottom-up pass +108 MB (the records, 78 MB), after
the second pass +177 MB (its type records, the records' freed memory not returned). Over the
budget set for it (+10 % time, +100 MB): PERF.md section 5a has the candidates. OpenTTD
exported with 1 and 6 threads: byte-identical.

## 18b. More cells for the class flow, measured 

What the flow gained from frame loads by their reaching store, stack arguments, objects of the
frame, code pointers and allocation functions (section 14a), and from two fixes (a structor's
`this` with a hidden result slot, section 12; no implementations past a class's table, section
14a). `fast-decomp bench --jobs 6 --json`, before (012c918) against after; each lever's
gain is what switching it off in the final build loses.

| Lever | Godot receivers typed | OpenTTD receivers typed | Wrong classes found by the checks | Cost |
| --- | ---: | ---: | --- | --- |
| frame loads by their reaching store, stack arguments (slots 6, 7) | +61 | +5 | none | within the noise |
| objects of the frame | +584 | +208 | 1 field (OpenTTD, a reused slot): fixed by the rule on other stores | within the noise |
| calls through a global's code pointer | +52 | 0 | none | within the noise |
| allocation functions' results fresh | +8 | +19 | none (its lenient form typed a factory result; not kept) | within the noise |
| no implementations past a class's table; a structor's `this` | −24 | 0 | node: 9 of 15 wrong parameters were these; ICU's `operator==` | — |
| **all** | 12,333 → 13,014 (23.0 → 24.3 %) | 1,078 → 1,310 (14.8 → 18.0 %) | | process CPU +2.8 %, peak RSS within the noise |

Printed through the class: Godot 6,582 → 6,819, OpenTTD 998 → 1,207, node 2,964 → 3,103 (with
a class 3,889 → 4,001). Pointer fields in `types.h`: Godot 4,125 → 4,163, OpenTTD 42 → 55.
Without the class metadata (`--no-class-metadata`): Godot 9,352 → 9,964, OpenTTD 853 → 1,067,
ninja 13 → 14. Functions processed again for the flow: Godot 4,991 → 5,388, OpenTTD 843 → 984.

**Measured and not kept.** *Results that follow an argument* (a function returning its
argument, or a field of it, gives each call its own argument's class): Godot has 16,493 such
functions (mostly methods returning a class through their hidden slot, which return it) and
1,524 field accessors, OpenTTD 29,286 (MSVC constructors return `this`) and 5,353; per call
it typed 3 receivers fewer on Godot and none more on OpenTTD (a call whose argument the flow
does not know lost the class the other calls give the result), for 74,000 more facts. *Fresh
memory as a leniency* (a library or allocation function's result without a class makes
nothing it reaches unknown): +115 / +9 receivers, but Godot's `RasterizerGLES3::_create_current`
returns such an object (its constructor is no candidate the model knows), and the join with
`RendererCompositorRD`'s factory would have typed the compositor singleton the RD class on a
machine that runs GLES3. *A unique fit for parameters with unknown callers* (the classes whose
known size and table hold the parameter's accesses and slots, when exactly one subtree's root
fits): no untyped receiver of Godot has fewer than 141 fitting roots, 145 or more for nearly all
(classes of unknown size fit everything; restricted to classes of known size, still five or
more for all but 279 receivers): no class.

**Where the untyped receivers come from** (`untyped_by_cause` of `--json`: the first source
of the object that gives the top, else the first giving nothing; the virtual calls through
each). Godot: a parameter with no caller giving a class 10,654 (9,800 of them in Godot's 3,300
`MethodBindT*`/`MethodBindTR*`/`MethodBindTRC*` instances: `p_object->get_class_name()` in their
`call`, `ptrcall` and `validated_call`, which only virtual calls through `MethodBind *`s taken
from `ClassDB`'s hash maps reach), a parameter some caller passes an unknown object 5,066, a
field holding an unknown or conflicting value 3,466, a field of an object without a class
3,411, a frame slot 3,255, a parameter's pointee none 2,539, an array or container element
2,160, a parameter of a function with unknown callers 1,390, a virtual call's result through an
untyped object 1,349, a downcast without one fitting class 1,066, a global 1,034. OpenTTD: a
parameter's pointee 1,488 (its `shared_ptr` control blocks and `std::function` impls passed by
reference to functions with unknown callers), a parameter of a function with unknown callers
678 (Squirrel's script callbacks), a field of an object without a class 546, a frame slot 502,
a parameter 471, a call's result 376, an element 343 (the pools). The unknown sources are not
what limits it: letting every one of them give nothing instead of the top types 6 more
receivers on OpenTTD and 55 on Godot. What limits it is the paths the flow does not model at all: containers
(`HashMap`, `Vector`, pools), fields of plain structures, and parameters reached only through
data.

**Precision.**

- DWARF fixture (`tests/classflow.rs`, now also with an object on the stack made the singleton,
  a function returning its argument, a non-virtual accessor, a seventh argument and callbacks
  through a table): with RTTI every parameter and result declared a class pointer is typed
  except the callbacks' (no known caller, by design) and the seventh argument (gcc pushes it:
  no prepared argument), 15 of 15 the declared class or one derived from it; members 3 of 3;
  without RTTI nothing unrelated. `use_app`'s singleton is `App`, `via_accessor`'s result
  `Square`.
- node, parameters against the demangled signatures (`scripts/class_params.py`): `main` 75
  typed, 15 unrelated to the declared class by the model's hierarchy; now 80 typed, 7
  unrelated by the model, none of them wrong by hand: 9 of the 15 came from the structor's
  `this` (section 12) and are gone; `ImportJWKEcKey`/`ImportJWKRsaKey` return a `KeyObjectData`
  by value and `DateIntervalFormat::create` is static (the script misaligns the parameters:
  the classes are right), `EmbedderGraphImpl` and `BackReferenceNode` derive from the
  declared classes in V8 (no RTTI: the model lacks the edges), `CreatePlatform`'s
  `v8::TracingController` is an ancestor of the declared `node::tracing::TracingController`
  through a level the model lacks, and `FormatToJSArray`'s `UMemory` is a base of every
  object passed but not of the declared interface `FormattedValue` (multiple inheritance at
  offset 0: weak, not wrong). Precision by the model 73 of 80 (91 %; `main` 80 %), by hand 80
  of 80 true, 2 weak.
- By hand against the sources, receivers typed by the new levers (the functions whose text
  gains a `->vt->` call; named functions sampled): Godot 37 receivers in 37 functions, all
  right: 19 through `OS::singleton`, the `OS_Windows` on `main`'s stack (the slot names its
  method: `get_entropy` vf10, `set_low_processor_usage_mode` vf19, `get_process_id` vf32,
  `shell_open` vf36, `has_environment` vf39, `get_main_loop` vf51, `delay_usec` vf56,
  `get_ticks_usec` vf58, `move_to_trash` vf77, `get_processor_count` vf80,
  `get_default_thread_pool_size` vf82, `is_sandboxed` vf84, each at its call in the source),
  4 through `ProjectSettings::singleton` typed `Object` (weak: its constructor is no candidate
  of the model, `this` is `Object` from the base constructor call), 10 of ANGLE's traversers'
  node parameters (`TIntermDeclaration`, `TIntermTraverser`; the traversers are built on the
  stack), `WSLPeer`, `DTLSServerMbedTLS`,
  `NetSocketPosix` behind `Ref<>` members, a `shared_ptr` control block reloaded from the
  frame. OpenTTD 30 receivers in 30 functions, all right: MSVC `std::function` impls of the
  windows' `IntervalTimer` lambdas built in the frame, `fmt::basic_memory_buffer`s in the
  frame passed as `fmt::detail::buffer &`, `TileIterator`s from `TileIterator::Create`'s
  hidden result slot, `SQInstance`s. Fields: Godot all 40 new pointer fields read against the
  members (38 right, 6 of them weak: `ProjectSettings *` typed `Object`, `Ref<NetSocket>`
  `RefCounted`, a `CallableCustomMethodPointer`'s instance typed the base of its class; 2 in
  ANGLE not checked: no source in the tree); `EditorProperty`'s subclasses start at 0xac0 and
  each typed member is the source's (`assign`, `property`, `locale_edit`, `warning`, `edit`),
  `AnimationTrackEdit::timeline` at 0x938, `Control`'s size. OpenTTD has 13 new pointer fields,
  all right: the `_Impl` pointers of the windows' `IntervalTimer` callbacks and
  `SelectStationWindow`'s `std::function` (typed `_Func_base`). One was wrong before the rule
  on other stores (a `size_t` member of nlohmann's `parse_error` typed `parse_error`: a frame
  slot reused for a position and an exception object); a Godot field (`Node3DEditor`'s
  popups) lost by the dropped per-call results came back.

**Cost** (Godot, `bench --jobs 6`, two alternating pairs at load 5 to 6): process CPU of the
function phase 98.8–99.0 s → 101.7–101.8 s (+2.8 %: 397 more functions processed again),
total 19.56–19.60 s → 19.86–20.13 s, peak RSS 1,067–1,082 → 1,034–1,064 MB (within the noise);
the solve 2.4 s → 2.5–2.8 s; `sqlite-gcc-O2` 0.279–0.282 → 0.275–0.276 s; facts 4.39 M → 4.33 M (a
`Copy` replaces a frame load's facts). The frame walks run only for 64-bit frame loads and stop
after 512 instructions or 16 blocks. Deterministic: Godot exported with 6 and 3 threads, node
with 6 and 3, OpenTTD with 6 and 1: identical.

## 14b. Several classes in one variable; methods by their callers' objects

**One variable, several classes.** The type lattice joins nothing at a block parameter whose
value only reaches exits (unrelated values left in the result register on different paths),
but the text coalesces such values into one variable. The variable took the structure of its
first value: GZDoom's `Wiper::Create` (`new Wiper_Melt`, `new Wiper_Burn` or `new
Wiper_Crossfade`) declared `struct Wiper_Crossfade *v1` for all three objects. A variable's
structure is now the join over every value it holds (`fd-emit`, `Facts::pointee_join`): for
classes their nearest common base through primary bases (`struct Wiper *v1`; the base is an
entry without fields when the function has no view of it, so the members print by offset and
the vtable store as `v1->vt = …`), no structure for unrelated classes or for a class and a
structure that is no class; structures that are no classes keep the first, as before (their
names say nothing of what the objects are). The pipeline lists the pairs' joins for functions
with 2 to 32 class structures (`Facts::class_structs`, `Facts::class_joins`). Declarations
changed: 24 functions of GZDoom (`FxConstant`, `FxArrayElement`, `FxPreIncrDecr` → `FxExpression`;
`FLumpPatchSetReader` → `FSoundFontReader`; `FColorCVar` → `FBaseCVar`), 3 of OpenRCT2, 4 of
OpenTTD. Parameters keep their own type. Test: `fd-emit/tests/shapes.rs`,
`a_variable_of_sibling_classes_is_their_base`.

**Non-virtual methods.** The class model knows a method by its vtable slot or as a
constructor or destructor candidate; a non-virtual method has no role. The flow's solution
for a function's first parameter slot is the join of what every caller passes when the
callers are all known (section 14a): such a function is a method of that class `C` *or of one
of its bases* (a base's method is called with derived objects). It is attributed to `C`
(`FlowSolution::methods`, `likely`) when its own use of the object is `C`'s: `C` has no base
at offset 0, or the accesses reach beyond the base's known size, or its virtual calls use
slots past the base's table. On an Itanium image a function that returns its first argument
is left out (a class returned by value through a hidden slot). The function is processed
again with `TypeContext::this_class` set: the parameter is `this`, the header says
` * class: Vehicle (likely: every caller passes an object of the class as the first argument,
used as the class's own: a non-virtual method of it, or a function taking one)`, and a
function without a name is listed as `Vehicle::sub_1407bdee0` in `index.tsv`'s `demangled`
and `short` columns (its identifier and file name stay `sub_…`). **A free function whose
first parameter is the class looks the same in the machine code** (`AgeVehicle(Vehicle *)`):
the header says both, section 18c counts them. Measured and not used as evidence: the
function's own lower bound (it passes the object to a method of `C`) agreeing with its
callers found, on OpenTTD, 5 more methods, 13 in a base's class and 61 functions that are no
method or another class's. Counters: `class_flow.methods`, `methods_or_base` (one class by the
callers, the function's use does not tell it from its bases: not attributed) of `--json`.
Test: `fd-pipeline/tests/classflow.rs` (`Holder::rect_of`).

## 18c. Classes against the PDBs

`FD_CORPUS=… python3 scripts/bench/msvc_classes.py NAME --export DIR` (NAME `openttd`,
`gzdoom`, `openrct2`; DIR an export of the executable without its PDB; MSVC-GROUND-TRUTH.md
describes the inputs; the numbers are on `main` at 3c7ce5f, after the string-name rule of
`expr-idioms`). The PDB's prototypes give each own member function its class; a class
is *with a vtable* when it or a base has a vtable pointer, else *plain*; a function is virtual
when a vftable of the PDB holds it.

**Own member functions** (in the class the PDB says / in a base / in another class / in none;
in parentheses before the method rule of section 14b):

| Class, function | OpenTTD | GZDoom | OpenRCT2 |
| --- | --- | --- | --- |
| with a vtable, virtual | 2,890 / 0 / 0 / 7 | 1,445 / 11 / 2 / 37 | 1,602 / 5 / 1 / 157 |
| with a vtable, constructor | 961 / 0 / 0 / 2 | 201 / 0 / 0 / 1 | 59 / 0 / 0 / 3 |
| with a vtable, destructor | 946 / 123 / 0 / 601 (913 / 123 / 0 / 634) | 340 / 34 / 0 / 61 | 149 / 9 / 0 / 33 |
| with a vtable, static | 8 / 0 / 1 / 1,062 (8 / 0 / 0 / 1,063) | 99 / 0 / 0 / 95 | 12 / 0 / 0 / 67 |
| with a vtable, other (non-virtual) | 249 / 0 / 0 / 1,468 (0 / 0 / 0 / 1,717) | 51 / 8 / 0 / 710 (0 / 0 / 0 / 769) | 237 / 0 / 0 / 658 (15 / 0 / 0 / 880) |
| plain, constructor | 0 / 0 / 4 / 3,736 | 0 / 0 / 2 / 337 | 0 / 0 / 0 / 210 |
| plain, destructor | 0 / 0 / 4 / 453 | 1 / 0 / 0 / 243 | 0 / 0 / 2 / 121 |
| plain, static | 0 / 0 / 0 / 4,710 | 0 / 0 / 2 / 237 (0 / 0 / 0 / 239) | 1 / 0 / 0 / 1,145 |
| plain, other | 0 / 0 / 0 / 8,595 | 0 / 0 / 0 / 2,480 | 0 / 0 / 0 / 1,489 |
| **all**: right class | 4,772 → 5,054 | 2,086 → 2,137 | 1,838 → 2,060 |
| **all**: no class | 20,917 → 20,634 | 4,263 → 4,202 | 4,105 → 3,883 |
| own free functions put in a class | 12 → 48 | 50 → 67 | 11 → 22 |

**Reading.** Of the functions in no class, 85 % (OpenTTD), 78 % (GZDoom) and 76 % (OpenRCT2)
belong to plain classes, which have no name in the image: no rule that names classes after
vtables reaches them. Of the functions the method rule attributes that the PDB calls member
functions, 282 of 283 (OpenTTD), 59 of 61 (GZDoom: 51 right, 8 in a base, 2 static functions
of a plain class) and 222 of 222 (OpenRCT2) are in their class or a base of it; counting the
free functions that take the class as their first parameter (36, 17, 11) as wrong, 88.4 %,
75.6 % and 95.3 %. Recall of the rule over the non-virtual methods of classes with a vtable:
14.5 %, 7.7 % and 26 %; `methods_or_base` (one class by the callers, not told from its bases)
is 181, 382 and 339 functions.

**At the direct call sites of own non-static member functions**, what the caller's text knows
of the first argument:

| Class of the callee | Knowledge | OpenTTD | GZDoom | OpenRCT2 |
| --- | --- | ---: | ---: | ---: |
| with a vtable | the class | 5,686 | 4,136 | 2,113 |
| | a base of it | 407 | 143 | 126 |
| | a class derived from it (true of the object) | 1,969 | 620 | 833 |
| | an unrelated class | 32 | 3 | 4 |
| | a recovered structure only | 1,419 | 2,188 | 398 |
| | nothing | 1,532 | 1,271 | 827 |
| plain | a class (unrelated: a wrong statement) | 9 | 40 | 61 |
| | a recovered structure only | 9,340 | 8,957 | 4,415 |
| | nothing | 10,391 | 17,759 | 7,420 |

Where the object comes from when the right class is not known (read off the text of the first
argument: approximate), classes with a vtable: a parameter of a caller attributed to a class
1,682 / 334 / 742 (mostly the callee's class is a base of the known one or derived from it), a
parameter of a caller that is a member function in no class 840 / 719 / 335, of a caller that
is no member function 346 / 622 / 146, a pointer field 422 / 550 / 105, a call's result 286 /
526 / 165, loaded from memory (an element, a computed address) 320 / 402 / 81, a global object
483 / 192 / 0, a global pointer 81 / 334 / 0, a member object 49 / 49 / 261, a stack object
103 / 78 / 75, an allocation's result 117 / 6 / 0. Plain classes: a stack object 3,230 / 7,406
/ 2,831, a parameter of a caller in no class 3,727 / 4,086 / 2,827, of a caller that is no
member function 4,977 / 2,959 / 403, a member object 2,140 / 2,874 / 1,643, a global object
2,027 / 3,450 / 203, a pointer field 801 / 1,997 / 985, a call's result 677 / 306 / 1,105.

**Printed classes against the prototypes** (parameters by position, `this`, results; the
PDB's locals are not read, so the variable rule of section 14b is not in this table):

| | OpenTTD | GZDoom | OpenRCT2 |
| --- | ---: | ---: | ---: |
| the declared class | 5,336 | 2,182 | 2,336 |
| a base of it (weak, true) | 356 | 114 | 12 |
| a class derived from it | 129 | 187 | 52 |
| an unrelated class | 36 | 15 | 18 |
| derived or unrelated, of the comparable ones | 2.82 % | 8.09 % | 2.89 % |
| unrelated only | 0.61 % | 0.60 % | 0.74 % |
| the prototype declares no class there | 850 | 460 | 143 |

A derived class is what the flow prints when every object that reaches the parameter is of
it (`FSerializer &` receives only `FDoomSerializer`s; `SoundEngine::…` only the
`DoomSoundEngine`): true of the program, not the declaration. The unrelated ones are bodies
shared by identical-code folding (`FTeam::GetLogo` in a slot of `FLumpPatchSetReader`),
constructors of a member taken for the class's (`PPPresent::PPPresent` typed `PPTexture`) and
return slots. "No class there": mostly results of functions that return `this` or the object
of a deleting destructor (`void *` or `void` in the prototype).

**Layouts** (`msvc_measure.py`, class layouts of `types.h` against the PDB's members; fields
at no member that start beyond the PDB's size of the class; before → after the three rules of
section 13):

| | OpenTTD | GZDoom | OpenRCT2 |
| --- | --- | --- | --- |
| fields | 17,910 → 16,571 | 32,564 → 17,372 | 16,164 → 15,297 |
| exact | 13,493 → 13,012 | 9,279 → 8,965 | 10,522 → 10,354 |
| beyond the class's size | 599 → 296 (−51 %) | 16,130 → 3,147 (−80 %) | 615 → 352 (−43 %) |

(The flattened layout of a derived class repeats its bases' fields, so one polluted base
counts once per derived class.) What remains: classes whose `likely` size is an allocation
of a larger object that starts with the class (`swrenderer::SWPalDrawers`, 96,448 bytes in
the model), template classes' bases, glslang's traversers (objects of the frame typed with
their base).

**Virtual calls of own code printed through a named class / by slot**: OpenTTD 969 / 3,198,
GZDoom 1,298 / 2,530 → 1,297 / 2,531, OpenRCT2 626 / 13,222: unchanged by the method rule (a
method attributed by the flow had its parameter's class from the flow before; the rule names
it). What blocks the rest is section 18b's list.

## 18d. Plain classes against the PDBs: structures and groups

`FD_CORPUS=… python3 scripts/bench/msvc_classes.py NAME --export DIR [--identity-only]`,
sections `identity` (from the texts: the structure each first parameter prints, through the
aliases of `types.h`) and `plain` (from the `structure group:` header lines of
[TYPES.md](TYPES.md) section 3b). The PDB's plain classes with at least three printed
non-static member functions: 1,135 (OpenTTD), 211 (GZDoom), 115 (OpenRCT2), with 9,946 /
2,407 / 1,537 functions. A structure or group is **mixed** when the functions with a known
prototype in it do not share one object type: a member function's class, else the type its
first parameter (or hidden result slot) points to; two types share one when one type is in
both their closures over bases with data and members at offset 0. A function at an address
with several names (identical-code folding) has no known type, and a function of a class
without data that the group's leading type has as a base (its allocator, its comparator) counts
as working on that object.

**The identity on `main`** (e5af3e1 and 44a988b alike, before this section's rules):

| | OpenTTD | GZDoom | OpenRCT2 |
| --- | ---: | ---: | ---: |
| member functions whose first parameter prints a structure / none | 3,697 / 6,249 | 1,936 / 471 | 699 / 838 |
| classes whose functions fall into 0 / 1 / 2 / 3–5 / 6–10 / more structures | 650 / 59 / 57 / 214 / 109 / 46 | 15 / 27 / 53 / 77 / 30 / 9 | 21 / 18 / 32 / 34 / 6 / 4 |
| classes by the largest structure's share of their functions: none / below 25 % / 25–50 % / 50–75 % / more | 650 / 197 / 232 / 51 / 5 | 15 / 33 / 79 / 44 / 40 | 21 / 13 / 38 / 22 / 21 |
| functions in a structure with at least two other functions of their class | 706 (7.1 %) | 1,070 (44.5 %) | 430 (28.0 %) |
| structures that are the first parameter of at least three functions (with a known type) | 727 (726) | 265 (221) | 352 (349) |
| of them mixed | 12 (1.65 %) | 18 (8.14 %) | 19 (5.44 %) |

So the merge was both too fragmented (a class's functions in 3 to 10 structures) and, on the
two builds linked with identical-code folding, mixed. Why 6,249 functions of OpenTTD have no
structure at all (read off their texts): 3,080 do not use the first parameter (stateless
classes: `DefSQClass<…>`, fmt's checkers, lambdas; the PDB also gives every `<lambda_N>` of
the program one class name), about 870 use it as a number (lambda invokers), about 1,980 read
one word at offset 0 or pass the pointer on.

**With the groups** (member and global objects, groups by parameter-to-parameter merges,
functions by their callers' objects):

| | OpenTTD | GZDoom | OpenRCT2 |
| --- | ---: | ---: | ---: |
| functions in a group with at least two other functions of their class (target 40 %) | 831 (8.4 %) | 1,342 (55.8 %) | 473 (30.8 %) |
| classes with one group / two / more / none | 162 / 43 / 15 / 915 | 126 / 24 / 15 / 46 | 52 / 18 / 6 / 39 |
| classes with at least half / three quarters of their functions in one group | 71 / 19 | 120 / 83 | 54 / 28 |
| groups of at least three functions (with a known type) | 724 (724) | 295 (243) | 407 (402) |
| all groups (of at least two functions): groups, functions, of them by their callers | 1,037, 7,857, 362 | 597, 4,037, 290 | 715, 9,383, 343 |
| mixed (target at most 3 %) | 28 (3.87 %) | 17 (7.0 %) | 25 (6.22 %) |
| mixed, with a function that folding shares between several names | 2 | 13 | 18 |
| mixed, the types are instances of one template only | 3 | 7 | 7 |
| mixed, neither | 23 (3.2 %) | 4 (1.6 %) | 7 (1.7 %) |
| structures of the texts, mixed (the merge itself, as in the first table) | 16 of 693 (2.31 %) | 20 of 233 (8.58 %) | 23 of 368 (6.25 %) |

**Reading.** The 40 % target is reached on GZDoom only. On OpenTTD 63 % of the functions
counted have nothing a structure could come from (above), and of the 3,697 with one, most are
the only function of their structure: their objects are elements of containers and call
results, which connect nothing here. The purity target is missed by the strict count on all
three; on GZDoom and OpenRCT2 most mixed groups hold code the linker folded for several
classes (`TMap<K,V>::SetNodeVector` is one body for every instance, `ZBUFFv05`/`v06`/`v07`,
the GL and GLES `FShaderManager`): such a group is what the image has. What else mixes:
instances of one template that share a helper (`std::vector<A>`, `std::shared_ptr<A>` through
`_Ref_count_base`), a wrapper and what it wraps at offset 0 behind a cast (`std::exception_ptr`
and `std::shared_ptr<_EXCEPTION_RECORD>`, `std::mutex` and `_Mtx_internal_imp_t`), one stray
function in a large group (`AActor` 315 functions and one of `FLevelLocals`). On OpenTTD 12
of the 28 are groups of a container with a function of its allocator or comparator that the
measure could not relate (by their callers' objects: the empty class is at the container's
address), found by name; the functions grouped by their callers are where OpenTTD's groups are
less pure than its structures. The merge of
member and global objects without a common field made the structures of the texts slightly
less pure than on `main` (1.65 → 2.31 %, 8.14 → 8.58 %, 5.44 → 6.25 %).

## 19. Limits

- A non-virtual method is attributed only when every caller is known, passes one class, and
  the function uses what a base does not have (section 14b); a free function taking the class
  as its first parameter is attributed too (it looks the same). Plain classes (no vtable)
  have no name and no methods: 76 to 85 % of the member functions in no class (section 18c).
  Their functions are grouped by the structure of their first parameter (TYPES.md section
  3b; section 18d: 8 %, 56 % and 31 % of them in a group of at least three of their class).
- A variable of several classes is their common base only through primary bases; its fields
  print by offset when the function has no view of the base. A variable of a class and of a
  value with no structure at all keeps the class (only values with a structure are joined).
- A class of unknown size ends where its own views end: a structure with one field beyond
  that is not merged into it, and its true fields of the class are not declared in the class.

- Only the receivers whose class the type stage or the class flow knows print through the
  class: 24 % of Godot's virtual calls have one, 18 % of OpenTTD's (sections 18a and 18b for
  what blocks the rest). The flow is context-insensitive: a generic function's parameter that callers give
  unrelated classes has none, and nothing it returns or stores from it has one either.
- The flow leaves no class where one contributor is unknown; the exceptions are leniencies:
  a library function's result (fresh memory), a null constant, and a virtual method's
  parameters, which come from its direct callers and the virtual calls through its slot whose
  receiver's class is known (calls through receivers of unknown class are not seen).
- Array and container elements are no cells: `Vector<Node *>`, OpenTTD's pools, Godot's
  `HashMap`s (its `MethodBind`s come out of `ClassDB`'s: section 18b).
- Fields of plain structures (a non-class tag) have cells only where they are what a pointer
  parameter points to (`DerefIn`/`DerefOut`).
- Frame loads are flow-sensitive only along one path (the chain of single predecessors);
  after a merge, or past a call given an address near the slot, they read the
  flow-insensitive frame cell. A stack argument a caller pushes (`push`, gcc) is no prepared
  argument of the interface: its class does not reach the callee.
- An object of the frame is one class per offset for the whole function; a slot reused for
  two objects of unrelated classes is none, one reused for a non-object is none only when the
  function itself stores the other bytes (a callee filling the slot is not seen).
- Parameters of functions called only through data (script bindings, callbacks, `MethodBind`)
  get nothing: the evidence that needs no caller (a unique fit of the parameter's accesses and
  slots among the classes) was measured and fits more than a hundred unrelated roots for every
  untyped receiver on Godot (section 18b).
- The texts keep the integer member of a pointer field and cast it (`(struct Square
  *)this->f0x10_64`); only `types.h` declares the pointer member. A flow-typed argument
  passed to a callee whose parameter has another class prints without a cast (the texts
  declare no prototypes of their callees; a method's object keeps `this_cast`).
- Without RTTI, a secondary base the model does not find is no overlay: its vtable pointer is
  an ordinary field, its calls generic.
- Tail-padding reuse attributes a derived class's first members to its base (section 18).
- A wrong `likely` size gives a derived class's members to the base (Godot's `CanvasItem` had
  `Node2D`'s allocation before the size rules of section 7; a base larger than a derived class
  is dropped now, an equal one is not).
- A pointer field holding an unknown value somewhere is not typed (`Window::parent`): calls
  through it stay generic.
- A return slot passed to a constructor: wrong classes, measured on node (7 functions).
- A method's object passed to a base method that the text calls with a prototype in scope
  gets a cast to the base (`this_cast`); other pointer mismatches between structures are
  `types.h` and the texts' own (TYPES.md).
- Virtual callers in headers need a run over the whole program (`decompile` of one function
  has none); so do the argument lists from the implementations.
- Multiple-inheritance downcasts (`static_cast` from a secondary base back to the class)
  print as pointer arithmetic, not as class casts.
