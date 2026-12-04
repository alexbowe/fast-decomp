# fd-analysis: types and structures

`fd_analysis::types` runs after the interface stage, once per function, and says what each
value is (an integer, a pointer, a float), which structures pointers reach and where their fields
are. It is **presentation only**: it changes no IR and no sound summary set, and the emitter keeps
the text exact whatever the types say (EMIT.md: every declared type prints the conversions its
uses need). A whole-program pass after the bottom-up run merges the structures of connected
functions into one declaration per structure (`types.h`).

Code: `crates/fd-analysis/src/types/` (`mod.rs` data model, `infer.rs` the per-function lattice,
`shapes.rs` structures from accesses, `unify.rs` the whole-program merge);
`crates/fd-pipeline/src/facts.rs` (conversion to `fd_emit::Facts`), `typedecl.rs` (C
declarations), `resolver.rs` (library C types for the stage), `run.rs` (the merge in a run).

```rust
let ctx = Context { stack, interface, types: TypeContext { facts: Some(&resolver), records: Some(&records), own, disabled: false, address: Some(&is_image_address) } };
fd_analysis::analyze(&mut func, abi, &ctx, &mut facts, &mut scratch);   // stack, interface, types
// facts.types: Types (values, params, result, views, fields, merges, links, passes)
// facts.summary.types: TypeShape (what callers read)
let table = fd_analysis::types::unify::unify(records, |callee| shape_of(callee));   // after the run
```

## 1. The lattice (`infer.rs`)

**Classes.** Values that are copies of each other are one class (union-find, the smaller id is
the root, so the result does not depend on the order of unions): a block parameter and its
non-constant arguments, a scalar `select` and its non-constant arms. Constants never join (one
`const 0` is a null pointer here and an integer there). A block parameter whose value reaches only
exits and call snapshots (a register merged at a join and then returned unchanged: unrelated
values left in `rax` on different paths) joins nothing; "used" is a backward marking from every
operand other than an exit snapshot, through parameters (8 rounds at most; what is not reached
stays apart, which only loses evidence).

**Evidence** is a set of flags per class:

| Flag | Set by | Evidence |
| --- | --- | --- |
| `ADDR` | the base of a `Load`/`Store` address (below) | proven |
| `PTR` | passed to a pointer parameter of a prototype bound by identity or of a callee whose shape says pointer; a pointer result of either; pointer arithmetic; compared for equality with a pointer | proven (a chain of proven facts) |
| `PTR_LIKELY` | the same from a name-only prototype or a `likely` callee kind | likely |
| `FLOAT` / `FLOAT_LIKELY` | operand or result of a scalar float operation (`fadd`, `fcmp`, `fconvert`, `sitof` result, `ftosi` operand...), a float prototype parameter | proven / likely |
| `SIGNED` / `UNSIGNED` | signed / unsigned comparisons, divisions, `ashr`/`lshr`, `sext`, `sitof`/`uitof`, `smin`..., the signedness of a prototype's integer parameter | |
| `NOT_PTR` | a product, quotient, shifted value; `p - q` of two pointers; a 64-bit integer prototype parameter (`size_t`) | |
| `FRAME` | derived from the stack pointer: the emitter names frame locations itself | |
| `ORIGIN` | an entry value, a call result, a 64-bit load, a block parameter: where a structure may be anchored | |
| `INIT_CONST`, `STEPPED` | a block parameter receiving a constant that is no address of the image (`TypeContext::address`); a class that adds a constant to itself | (counters) |

**Addresses.** An address is decomposed into `base + offset (+ index * stride)` through `add` of
constants and of index terms (`x * c`, `x << c`, extensions, and values whose class is an integer:
a counter that starts at a constant and steps, or a class with `NOT_PTR`/`SIGNED`; a cursor that
starts at an address of the image, `lea rdi, [table]` before a `rep stos`, is no counter); in `a + b`
with neither an index, the side with pointer evidence is the base, else the sum itself is the
address and neither side gets evidence. An index with a constant base (a global table) has no
base. The base's class gets `ADDR`.

**Pointer arithmetic** to a fixpoint (6 rounds; real code settles in 2): forward, `p ± int` and
`p & mask` are pointers; backward, a pointer `x + c` (or `+ index`) makes `x` a pointer; `p - q`
of two pointers is an integer; anything derived from a frame address is a frame address; `a == b`
with one side a pointer makes the other one.

**Decision** per class, for a value of `w` bits: frame or 1 bit → no type (the emitter prints
`bool`); pointer evidence, 64 bits, no float and no `NOT_PTR` → **pointer** (proven if `ADDR` or
`PTR`, else likely); float evidence without pointer evidence, 32 or 64 bits → **float**; pointer
and float, or pointer and `NOT_PTR` → **integer** (a conflict, counted: never invented); integer
evidence → integer, **signed** when only signed uses. A 128-bit vector value is never a float here
(INTERFACE.md's `double` parameters keep their class); a `double` in a vector register becomes a
64-bit value where the simplifier shows that only its low part is read (OPT.md: the low part of a
128-bit mask or negation, 128-bit parameters read only as their low part), and the emitter then
declares it `double`. A value that also reaches a call or a return snapshot keeps its 128 bits
(`uint128_t a3` read as `as_f64((uint64_t)a3)`): on `sqlite-pe-O2.exe` 124 such parameters of
133 remain.

**Parameters and result.** A parameter's type is its entry value's class; a parameter narrower
than its register (INTERFACE.md) takes the class of its truncation (`int32_t a1` when used
signed). The result is the meet of the returned values (constants aside): one kind when they all
agree. A returned register of a narrow integer result is typed by the narrow value it is extended
from (the `int` in `eax` is zero-extended into `rax`; a sign extension reads it as signed), and
its sign is signed when some returned value has signed evidence and none unsigned evidence (a
value without either does not cancel it; `Types::result_sign` records the evidence).

**The `rax`/`xmm0` tie** (INTERFACE.md section 3; in `decide_result`): when both are written at
every exit, `xmm0` is the result if every return gives it a float (a float operation's result in
the low lane, a constant or a loaded value), at least one is computed by a float operation, and
`rax` holds at every exit a non-constant value nothing but the returns reads (a leftover: a
flags word tested and then left there); otherwise `rax` (`node_new` stores through its `calloc`
result in `rax` while a `double` is left in `xmm0`; `return 0;` is a result). A callee's result in `xmm0` is no evidence
(a call leaves something there whatever it returns). `likely`, like the rule it refines.

## 2. Structures (`shapes.rs`)

**Accesses.** Every `Load`/`Store` through a decomposed base: (base class, offset, width 8–128,
read or write, the value, the index stride or 0).

**Pointer fields (Steensgaard, per function).** Two 64-bit pointer values read from or written to
the same offset of the same class are one class; repeated until nothing merges (8 rounds). So
`p = p->next` through a loop parameter makes the field point to its own structure, and a pointer
read twice from one field has one structure.

**Views.** A pointer class with an origin gets a structure view when it has *field-like* accesses
(two distinct constant offsets, or one other than 0), a tag from a callee, or a library record.
Not a structure: a cursor that steps through an array of one element width (the unrolled `v[i]`,
`v[i+1]` with `p += 16`); bytes read at several offsets (a varint, a header: a byte buffer far
more often than a structure of bytes); a base that is also indexed with stride `w` and read
only at constant multiples of `w` (4 or 8 bytes), none of them a pointer to its own class
(`argv[1]` next to `argv[i]`: an array). The broader rule "every element read is a pointer" was
measured and not kept: it removed about 1,000 of SQLite's 12,000 views and lost real fields.
Fields: one per distinct (offset, width) of constant offsets in `[0, 1 MiB)`, with their kind
(the decision of every accessed value's class: pointer, float, integer, unknown when they
disagree), read/written, and the view their pointer values reach. A stored constant is no
evidence, except a 64-bit one that `TypeContext::address` says is an address of the image (in a
section, and materialised as an address by the instruction it comes from, the data scan's rule:
a `lea`, or a load of a pointer slot the simplifier folded): that field is a pointer field. So
an object's vtable pointer at offset 0 (`v5->field_0x0 = (uint64_t)&vtable_6Circle;`) is a
pointer field (`cpp-gcc-O2`: Circle is {vtable pointer, double}); an object with only its vtable
pointer accessed at offset 0 is a plain pointer, like any single access at offset 0. Indexed accesses are recorded as arrays (`offset`, `stride`, width) but not printed as
fields (the emitter keeps the pointer arithmetic).

**Tags.** A tag is (owner function's entry address, index): the argument slot of a parameter,
16 for the result, 32 + n for other bases in id order; printed `s_<owner hex>_<index>`.
Deterministic for any thread count and stable under changes elsewhere in the program. A class
with no field of its own whose value is passed to (or returned by) a callee whose shape gives a
tag *adopts* that tag (a wrapper prints its callee's structure); a class with fields has its own
tag and records the pair (own, callee's) in `merges` for the whole-program pass. A class with a
prototype's record pointer (`struct tm *`) is that library record: the record's name, size and
field names.

**Field names** depend on the offset and width only, so that every function's view of one
structure agrees with every other's, and have one form: `f0x<offset>_<bits>` (`p->f0x20_64`,
`p->f0x0_32`, `p->f0x2e_8`). Library fields keep their names. Stack frame addresses passed to
library prototypes expecting a pointer to a concrete library record (`Types::frame_records`,
non-conflicting and non-overlapping inside the local frame) are passed to the emitter as
`Facts::frame_structs` so the stack buffer coalesces into one typed `struct` local with named
field accesses.

## 3. The whole-program merge (`unify.rs`)

Each function contributes a `TypeRecord` (its views with their fields, its merges, and its
*links*: tags passed to, or returned by, direct callees whose facts were unknown, i.e. inside its
own call-graph cycle). After the run (and return demand), links are resolved against the callee's
published shape. Union-find over tags, candidates in sorted order then the pointer fields their
merges connect (Steensgaard), but **a merge happens only when the layouts are compatible and
related**: every pair of overlapping fields is nested, and a narrower field may lie only inside an
integer one (a byte test of a flags word; a byte inside a pointer or a float is another
structure); fields at one place agree in kind; and the two share a field (same offset and width)
or one has none (a value only passed on). The pointees of one field need only compatibility (the
field says they are one type). Without these tests a polymorphic parameter (`sqlite3DbFree(db,
p)`, a generic list) glued 1,353 of SQLite's tags into one structure; with compatibility alone
`Mem`, `Index`, `Table` and `sqlite3_context` were still one component (438 tags). A merge moves
the smaller component's fields into the larger one's (union by size; a sorted list up to 32
fields, an ordered map beyond): `O(n log² n)`. A component is named by its smallest tag; its other
tags are aliases (`#define s_1500_0 s_14d0_0` in `types.h`). Return demand's second texts
contribute their records too (a function whose result became `void` numbers that structure as a
local one). A library record keeps its name (`struct tm`), its size and, as comments, the names of
its members at the recovered fields.

**Classes** (CLASSES.md part 2). A class tag (`Tag::class(id)`, bit 63 set) names the layout of
a C++ class: the view of a method's `this`, of an object whose vtable pointer the function
stores, and of a value passed as `this` to a method whose fields fit the class's known size. The
merge treats it like any tag, except that two classes are never merged (`refused_classes`) and
a component with a class is named after it. The pipeline turns class components into class
layouts (`classdecl.rs`: ownership by the primary chain, sizes, macro chains).

**The class flow** (CLASSES.md section 14a). The type stage also records, per function, which
of its values may hold an object and where their class comes from and goes to
(`Types::flow_locals`, `Types::flow`: parameters (the integer argument registers and the first
two stack arguments), call results, calls through a global's code pointer, fields, frame slots
(a load explained by the store reaching it copies the stored value), globals, what a pointer
parameter points to, objects of the function's own frame, `dynamic_cast` results). The pipeline solves the whole
program's records after the bottom-up pass and processes again the functions whose virtual
calls or signature get a class, with `TypeContext::flow`: the listed values are `likely`
pointers whose views are the classes' layouts, and the result points to the class every
returned object derives from. A `dynamic_cast` (a call passing two classes' RTTI records) gives
its result the target class in the first pass.

## 3a. Kind demand (`demand.rs`, `infer.rs`)

Results are typed bottom-up, but a loaded field returned unchanged (`return p->db`) is a pointer
only for its callers. The mirror of return demand: each function records, per direct call of a
callee with a summary, the argument slots it passes a *proven* pointer in, those it passes a
value it decides is an integer or a float in, and whether it uses the result as a proven pointer
or as an integer/float (`Types::calls`, `CallKinds`; constants say nothing). After the bottom-up
pass (`demand::kinds`) a function's result is demanded a pointer when some caller uses it as
one and none as an integer or a float, a parameter slot when some caller passes a pointer there
and none passes something else (`KindDemand`). Where the function's own evidence decided nothing
(its published `TypeShape` says `Unknown` for that result or slot, `demand::new_kinds`), it is
processed again in return demand's second pass with `TypeContext::demand`, which adds
`PTR_LIKELY` to the returned values and the entry values (`demand_evidence`): `likely`, like
every name-only fact, and a conflict with integer evidence still makes an integer. The summary
does not change (callers were lifted with it). Callers outside the image are not seen.
Measured in section 6; on sqlite-gcc-O2 the second pass runs 301 functions (327 before: fewer
`likely` results to reconsider, section 3 of INTERFACE.md, and the kind reruns).

**Classes and their extent.** Two classes are never one structure, and a structure that is no
class joins a class's component only when its fields end inside the class's layout: the
class's known size, else the end of the fields of the class's own views (`unify_classes`,
fixed before the merges; [CLASSES.md](CLASSES.md) section 13). An object typed with a class is
passed to functions that use it as a more derived class; their structures are not the class's.

## 3b. Objects passed to callees; groups (`unify.rs`, `fd-pipeline/src/structgroups.rs`)

Functions of one class without a virtual table often share no field (a setter and a getter of
two members) and are called on objects no pointer value carries: a member object
(`&this->edit`), a global, an object of the caller's frame. So the type stage records, per
direct call of a function of the image, **the object passed as the first argument**
(`Types::passes`, `ObjectPass { key, callee }`): `Frame(offset)` (the address of a slot of the
function's own frame), `Member { tag, offset }` (a non-zero constant offset from a pointer
whose view is the structure or class `tag`), `Global(address)` (a constant the data scan's
rule calls an address), `Struct(tag)` (a pointer with a structure, recorded where the callee's
own parameter has no structure or the callee's facts were unknown: the other case is a
`merge`). The whole-program pass resolves each callee's first-parameter tag from its
published shape and uses the passes three ways:

- **One global object, one member object** (the object at one offset of one merged structure;
  the member pairs are recomputed after the merges, 4 rounds at most): the callees' structures
  are merged when their layouts are compatible, **without the field in common** that other
  candidates need: the object is the evidence. (`UnifyStats::object_pairs`.)
- **No merge for one frame slot.** Measured on `sqlite-gcc-O2`: with the callees of one frame
  slot merged as ordinary candidates (compatible, a field in common), `Mem` went from 12 exact
  and 1 wrong field to 10 and 8 (a slot holds different objects over time and arrays of
  objects; MSVC reuses the slots of temporaries too: `shared_ptr<SlCompanyEconomy>` and
  `shared_ptr<SlCompanyLiveries>` in one slot of OpenTTD). Without them the ELF builds'
  structures are those of `main` (section 6).
- **Groups.** A group is a set of tags that *parameter-to-parameter* merges connect: both tags
  are structures of parameters (index below 16: an object passed on from a function's
  parameter to its callee's, two callees of one member or global object). A merge through
  the structure of a local value (loaded from memory, a call's result, a join) makes one
  layout but no group: a function's value classes put together what Steensgaard's rule and
  the joins give them (GZDoom: `PClass` and `sector_t` were one structure through five local
  values of four functions). A group is named by its smallest tag, which `types.h` declares
  (the merged structure's name or an alias of it); `TypeTable::groups`, `TypeTable::group`.
- **By its callers.** A function whose first parameter has no structure of its own (one word
  read at offset 0, a pointer only passed on) is in a group when every object it receives
  is of that one group: a pointer with a structure of the group, or an object (frame slot,
  member, global) whose callees with a structure are all of the group
  (`TypeTable::by_callers`). A function that receives objects of two groups is in none: that
  is what keeps `free`-like and `memcpy`-like functions out.

**A rule measured and not kept**: leaving out every pair of a structure whose candidate
partners conflict with it or with each other *k* times ("takes unrelated structures").
Functions of plain classes in a group of at least three of their class, and mixed groups,
GZDoom / OpenRCT2: off 57.3 % and 19 / 31.4 % and 23; k = 1: 55.3 %, 17 / 26.4 %, 26; k = 2:
56.5 %, 17 / 28.8 %, 27; k = 4: 57.2 %, 17 / 30.1 %, 23 (with the frame pairs, which were
dropped after). On `sqlite-gcc-O2` k = 4 split `Expr` (the structure most `Expr *` parameters
print: 86 of 137 to 57) and k = 8 and 16 changed nothing: the layout tests of section 3 already
refuse the conflicting partners one by one.

**The pipeline** (`structgroups.rs`) puts each function in the group of its first
parameter's tag (its published shape), or in the group its callers give it; not the functions
a class already has (a role in the class model, a method by its callers' objects), and no
group named by a class or a library record (a record is typed by a prototype, not by what the
functions share). Groups of at least two functions are printed: one header line per function,
`structs.tsv`, the same line in a session ([CLI.md](../reference/CLI.md#data-files),
[reading the output](../guide/reading-output.md)). `Types::first_role` marks a function that
stores to at least two fields of its first parameter's structure, reads none and returns the
object: **constructor-like** in the header and the index. Against the PDBs the marked
functions are constructors in 142 of 566 cases on OpenTTD, 38 of 45 on GZDoom, 55 of 159 on
OpenRCT2; the others are functions returning a structure by value through the hidden pointer
(OpenTTD: 257 static functions) and setters returning `*this`: the line says what was seen,
not "constructor". Destructor-like functions are not marked, and an allocation's size is not
tied to the structure (section 8).

Everything here is `likely` and presentation only: the merges change `types.h` and the names
of structures, never a text's computation. Measured against the PDBs in
[CLASSES.md](CLASSES.md) section 18d; cost in section 7.

## 4. Text (`facts.rs`, `typedecl.rs`)

`Facts` gets: per parameter `TypeHint::Ptr { pointee }`, `Float`, `Int { signed: true }` (narrow
ones `Int`/`Bits` of their width); the result's hint (a narrow integer result without any sign
evidence prints signed, like C's `int`: a presentation default, not evidence, so the summary's
`result_signed` that callers read stays evidence only); a `ValueFact` per pointer, float or signed
value; a `StructFact` per view with its fields' names. The emitter prints `p->field` only for an
access of the field's width at its offset through a pointer variable of that structure.

**Exactness.** A declaration makes every field byte-exact, so `p->field_0x10` means exactly
`*(uint32_t *)((char *)p + 0x10)`: the structure is `__attribute__((packed))` (no padding the
compiler chooses), gaps are explicit `uint8_t _pad_0x<offset>[n]` members, overlapping fields go
into different members of an anonymous union of packed structures (each padded from offset 0),
a `_Static_assert` checks the size, and every field has the **unsigned integer type of its width**
(the type the emitter reads and writes it as; a pointer or float field says so in a comment:
declaring it `struct s *` would make `p->f + 1` pointer arithmetic). Every declaration is marked
`likely` (a recovered layout is a presentation fact).

**Float fields.** A field that a function reads and writes as a float (its view's kind is
`Float`, 32 or 64 bits, no library name) has a second member over the same bytes:
`union { uint64_t f0x20_64; double f0x20_f64; };` (a packed member of the packed structure). The
function's `FieldFact::float` tells the emitter, which reads the float member where it wants a
float and stores a float value through it (`a1->f0x20_f64 = v1 + v1 + (double)v2;`), and uses
the integer member elsewhere. The merge keeps the float member when any view had it
(`MergedField::float`), so every text that uses it finds it declared.

Where declarations go: a function's text (`decompile`, directory exports) declares the views it
uses, with the fields it accesses, before the function; a view without fields (a structure the
function only passes on, its tag from a callee) is declared, not defined
(`struct s_ff40_1; /* likely: accessed elsewhere (types.h) */`): it used to be an empty
structure asserted to have size 0. The merged structures go once per image
to the sink (`Sink::types`): `types.h` in a directory export, after the prelude in a single-file
export (whose function texts then declare nothing: `Sink::inline_declarations`). In `types.h`
a structure whose layout (members and size, not names) equals an earlier one's is not declared
again but named after it (`#define s_b s_a /* same layout */`: different components the merge
kept apart, often one field at one offset), and the size assertion has an empty message. Godot:
88.4 MB of declarations (296,268 structures, 212,000 of them repeating one of 84,319 layouts)
become 44.3 MB (84,372 definitions).

**Validity checks.** `fd-pipeline/tests/types.rs` decompiles the functions of a fixture with and
without the type stage (`Options::no_types`), compiles both texts with `gcc`, runs both on the same
memory (an arena of null and pointer words) and requires equal results and equal memory; a
mutated declaration (one padding byte) is caught. `fast-decomp selfcheck` (AST against IR) passes
on `m-gcc-O2`, `sqlite-gcc-O2`, `sqlite-pe-O2.exe`, `lua-gcc-O2`. `tests/types.rs` in
`fd-analysis` covers every inference rule and conflict, gaps, overlaps, negative offsets, arrays,
nested pointer fields, the `p = p->next` loop, array cursors, adoption, prototypes and library
records, results, links, the merge's compatibility test, Steensgaard across functions and its
order independence, field names, kind demand. The fixture's `bump` (`p->w = p->w * 2 + p->key`)
checks the float member end to end (declared, written as a `double`, compiled and run). `types.h`
of SQLite compiles (`gcc -fsyntax-only -Wall`).

**Virtual calls** (`vcalls.rs`): `Types::vcalls` lists the calls through a vtable slot (object,
vtable pointer offset, slot, the object's class, a proven receiver); a function's text declares
no class layout, only a one-line reminder of the fields it uses (CLASSES.md section 13).

## 4a. The project's structures

A project ([PROJECT.md](../reference/PROJECT.md)) declares structures in C (`types.h`, field records) and
anchors them to values (a `sig` parameter or result typed `struct Player *`, a global, a structure
named like a class). After the type stage, `fd-pipeline/src/project.rs` (`anchor_views`) decides
which views of the function are a project's structure (its own anchors, its callees' published
anchors, `sig` tags, merges whose fields fit, pointer members of anchored structures); the facts
then name the view's accesses by the structure's leaves (`p->pos.x`), keep the recovered names in
its gaps and print the rest raw. After the whole-program merge, the components some text printed
as a project structure are printed so everywhere (the project's pass, PROJECT.md section 6), and
`types.h` begins with the project's types declared byte-exact under the same rule as this
section's (packed, scalars as the unsigned integer of their width, floats as a union with their
bits, gaps padded with the recovered fields the texts use, the size asserted). Nothing of it
changes a view, a tag, a type record or the merge.

## 5. `Summary` additions

`Summary::types: TypeShape` (72 bytes): 2 bits of `Kind` per argument slot, the slots used signed
and the slots only `likely`, the result's kind, signedness and evidence, the tags of the
pointer parameters in the six integer slots and of the result, and `points`: the integer slots
whose pointee the function reads or writes 64-bit values in, itself or through the callees it
passes the pointer to (a caller records the cells whose address it passes there, for the class
flow). Callers read kinds for their
arguments and call results, and adopt or pair tags. Within a call-graph cycle nothing is known:
links carry the pairs to the whole-program pass.

## 6. Accuracy against the source

`scripts/types_check.py SOURCE EXPORT` (the functions `scripts/sig.py` compares; parameters by
position where the printed list has the source's length; the C declarations of the function files
are read). Before = `main` without the type stage (no pointer was ever printed).

| Build | params: pointer recall | precision | results: pointer recall | precision | before kind demand (results) |
| --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 2,275 / 2,599 (87.5 %) | 2,275 / 2,275 (100 %) | 107 / 187 (57.2 %) | 107 / 132 (81.1 %) | 20.3 % / 59.4 % |
| `sqlite-clang-O2` | 2,496 / 2,837 (88.0 %) | 99.8 % | 99 / 201 (49.3 %) | 80.5 % | 14.4 % / 55.8 % |
| `sqlite-gcc-O0` | 3,101 / 4,507 (68.8 %) | 100 % | 160 / 335 (47.8 %) | 79.6 % | 15.8 % / 55.2 % |
| `lua-gcc-O2` | 924 / 979 (94.4 %) | 98.6 % | 53 / 83 (63.9 %) | 91.4 % | 30.1 % / 80.6 % |

Before kind demand the parameters read 85.3 %, 86.8 %, 61.9 % and 91.7 % (precision unchanged).
Integer widths of known type agree, `sqlite-gcc-O2`: parameters 749 of 1,018 (707 before the
narrow arguments, section 4 of INTERFACE.md), results 576 of 705 (19 before narrow results: every
integer result was declared 64 bits wide).

open-decomp: 2 of 195 pointer results printed as pointers on x86-64 SQLite. Integers of a known
source type (`sqlite-gcc-O2` parameters): signedness agrees 427 (235 before the narrow
parameters). The result tie: `sqlite3_value_double` is now a
`xmm0` result on `sqlite-gcc-O2` (no tie decision went wrong on the four builds at `-O2`); on
`-O0`, `unixCurrentTime` (an `int` result loaded from the frame and only returned, next to a
`double` in `xmm0`) went wrong; `sqlite3MemRealValueNoRC` and `sqlite3_column_double` stay
integer (one exit forwards a callee's `xmm0`, which is no evidence).

Why pointers are missed: parameters only passed to indirect calls or not used
(`sqlite3_mutex_enter(p)` → `xMutexEnter(p)`, `UNUSED_PARAMETER`), and results of API functions
whose callers are outside the image (`sqlite3_db_handle`: `return p->db`): kind demand sees
only the image's callers.

**Result signedness.** Printed signedness agreed with the source for 30 of 705 integer results of
known type on `sqlite-gcc-O2` (677 of them signed, 2 printed signed): results defaulted to
unsigned, and a returned value is signed only from evidence in the function itself, which an
`int` result rarely has (`return rc;` of callee results and constants; callers test it with `!=
0`, sign-agnostic, so even caller demand would decide few). The evidence through the extension
in `rax` and the sign meet that ignores values without evidence took it to 36; the default of
C's `int` for a narrow result without evidence to 574 of 705 (the misses are mostly results whose
width differs from the source's: `u8` results printed 32 bits wide). `lua-gcc-O2` 307 of 330,
`minigzip-gcc-O2` 72 of 77. Parameters keep their evidence-only signedness (427 of 1,018 on
`sqlite-gcc-O2`).

**Structures** (`--structs`, DWARF of the amalgamation built `-g` with the corpus's defaults;
the recovered structure is the merged one printed most often for parameters declared `T *`):

| Structure | size | scalar members | recovered fields | exact | inside a member | wrong | missing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Mem` | 56 | 15 | 16 | 12 | 4 | 0 | 0 |
| `Vdbe` | 312 | 45 | 34 | 27 | 1 | 6 | 15 |
| `Btree` | 72 | 15 | 15 | 15 | 0 | 0 | 0 |
| `BtCursor` | 296 | 22 | 31 | 22 | 6 | 3 | 0 |
| `Pager` | 312 | 63 | 72 | 61 | 8 | 3 | 0 |
| `sqlite3` | 800 | 117 | 138 | 108 | 28 | 2 | 7 |
| `Parse` | 440 | 73 | 70 | 66 | 3 | 1 | 6 |
| `Expr` | 72 | 22 | 25 | 15 | 5 | 5 | 1 |
| `Table` | 120 | 25 | 22 | 19 | 2 | 1 | 2 |
| `Token` | 16 | 2 | 2 | 2 | 0 | 0 | 0 |
| total | | 399 | 425 | 347 | 57 | 21 | 31 |

With the compatibility test alone (no shared field required, narrower fields allowed inside
pointers, 128-bit copies as fields) the same table read 358 exact, 137 inside, 103 wrong, 24
missing: over-merged structures (`Mem` with 66 fields, most beyond its 56 bytes).
"Inside" fields are narrower reads of a member (a byte test of a flags word) or parts of arrays
and nested structures; "wrong" ones straddle members (a compiler's merged store of two adjacent
members) or lie beyond the size (a pointer that also walks an array of the structure).

**After the rules of section 3b** (`--structs` reads the fields again: it had read none since
they are named `f0x<offset>_<bits>`; the table above is of an earlier `main`): on
`sqlite-gcc-O2` the ten structures have 350 exact, 61 inside, 22 wrong and 28 missing fields on
`main` and the same with the rules; pointer recall and precision of parameters and results,
and `scripts/sig.py`, are unchanged on `sqlite-gcc-O2`, `sqlite-clang-O2`, `sqlite-gcc-O0`,
`lua-gcc-O2` and `minigzip-gcc-O2`; the function texts differ by the header lines only;
`types.h` changes on `sqlite-gcc-O0` (15 lines), `lua-gcc-O2` (14) and `minigzip-gcc-O2` (54):
structures of callees of one member or global object, now one. Groups: `sqlite-gcc-O2` 71
with 956 functions (the largest: 234 functions of `Parse`, 160 of `sqlite3`), `lua-gcc-O2` 21
with 607.

## 7. Cost

| Binary | types stage (thread time) | share of the function phase | merge (wall) | tags → structures | fields |
| --- | --- | --- | --- | --- | --- |
| `sqlite-gcc-O2` | 102 ms | 6.3 % | 9 ms | 6,980 → 3,840 | 9,524 |
| `godot-win64.exe` | 4.8–6.4 s | 6.5 % | 0.6 s | 381,046 → 296,368 | 811,940 |

(`fast-decomp bench --jobs 6`, Godot with a 6 GB memory cap; shared machine, ±30 %.) On
Godot against `--no-types` (same binary, two pairs of runs): process CPU time of the function
phase +7 % and +12 % (74.5 / 69.5 s, 75.7 / 67.8 s), peak RSS +173 MB and +280 MB (one
`TypeRecord` per function with structures, kept until the merge, and the merge's tables). The merge is serial; with union by
size and lists that become ordered maps beyond 32 fields it went from 2.35 s (a sorted list copied
on every merge, quadratic when a large structure absorbs many small ones) to 0.58 s. No
allocation per function in the stage (scratch reused). Godot: 562,636 views (242,042 adopted
from callees, 10,769 library records), 4.1 M pointer values, 11,929 conflicts.

**Groups (section 3b)**: export against `main` (44a988b), interleaved minima on the shared
machine under load: OpenTTD 8.93 → 9.30 s (+4 %), `sqlite-gcc-O2` 0.45 → 0.47 s, Godot 32.1 →
32.7 s (+2 %); peak RSS 401 → 399 MB, 88 → 87 MB, 1,118 → 1,133 MB. The time is the second
write of each annotated function file (OpenTTD: 7,857 files; a file is written from the new
lines on, without truncating: rewriting it cost twice that), not the merge (9 ms on SQLite).

## 8. Limits

- Pointee types other than structures are not printed (`void *`, not `uint32_t *` or
  `const char *`): `TypeHint::Ptr` names a structure or nothing; byte arithmetic on a pointer
  prints `(char *)p + c` (EMIT.md). Library typedef names (`size_t`, `HANDLE`) are not printed
  either.
- A pointer field is declared as an unsigned integer (`p->f0x8_64 + 1` must stay integer
  arithmetic); its pointee is a comment. A field whose views disagree (an integer and a double
  in the source's union) has no float member.
- A field read through a variable holding `p + c` prints raw unless `p`'s structure has a field
  at `c` (then `p + c` is rebuilt at its uses, EMIT.md).
- Kind demand sees only callers in the image, and only direct calls of callees with a summary.
- Frame objects (`local_48`) have no structure type: the emitter owns the frame layout and
  `Facts` has no frame types.
- Arrays are recorded, not printed; a pointer that walks an array of structures merges the
  following elements' fields into the structure (see `Mem` above).
- A structure's size is unknown unless it is a library record: a constructor-like function
  called on a fresh allocation does not give the structure the allocation's size.
- Groups (section 3b): a function's text keeps its own name for the structure of its first
  parameter (`types.h` aliases it to the merged one; printing the merged name would need the
  merge before the text). Destructor-like functions are not marked. Frame objects connect no
  structures. A class and the classes it starts with, and code folded from several classes,
  are one group.
- Steensgaard within a function trusts the class: a block parameter that really holds two kinds
  of objects merges their structures.
