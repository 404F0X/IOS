# UPL abort postallocator context/thread/stack producer

Hypothesis before execution: original post-zalloc entry `80FFE00` produces the
previously absent cleanup stack fields: context owner at `ctx+200`, work/limit,
saved current thread/vector and empty/error/vector flags. Its actual current
thread and CAS lock ownership must be produced before any object locking. The
NULL-context path increments the allocation-fallback counter and uses its own
stack work record, rather than pretending allocation succeeded.

Expected: new original-word targets agree with independent C for all ordered
RAM accesses (including the caller stack), complete retained RAM, architecture
actions, defined nonvolatile output registers and strict call/cleanup boundaries.
No allocator/object-lock/contended-lock/panic success service. Originals and C
outputs are saved before assertions in `Q/upl-abort-context`.

Inputs retain the actual saved prologue stack/Frame from
`Q/upl-abort-range/linked-ordinary-real-work-call-target.json.gz`, whose real
allocator call is still pending at `80275FC`. Resuming `80FFE00` with X0=context
or NULL is a new explicit postallocator function ABI, not that call's result.
Native TPIDR, counter and UPL lock metadata remain missing in strict cases.
Independent software cases explicitly provide one current-thread record and
TPIDR, optional fallback counter, UPL/vector raw materials and serialized
single-PE CASA; no foreign Bus objects/state are imported. Unicorn CPU model
MAX=3 enables LSE only for these declared software profiles.

Source: XNU10063.141.1 `vm_pageout.c:5691` (get_ctx), `8330..8445` (abort
prelude), `10486` (vector validity), `10587..10625` (subUPL selection).
Bindings: `[80FFE00,80FFFA8)`, shared-lock branch `[80FFFE8,80FFFEC)`,
contended acquisition `[810065C,810066C)`, vector-underflow panic
`[810068C,81006A8)`. Object lock bodies and cleanup are outside this component.

API and layout are in `abort_context.h`. `registers` is a logical function-ABI
carrier with an explicit validity mask, covering X19..X28 and defined pending
arguments/X30. Real writes stay on the Bus, including SP+18/20/28/30/3C/40/48/
50/58/5C. The original prologue save area and return LR remain available for
the caller's cleanup component. Early cleanup boundaries `810054C/5D4/608` use
status0/reached_boundary; actual object locks and contended acquisition remain
pending with exact arguments. No complete CPU Frame is inferred from C.

## Executed result

`Q/upl-abort-context/checks.json`: **PASS_UPL_ABORT_CONTEXT_PRODUCER**, 25 new
inputs / 1,149 original words / 1,143 retired words. All ordered reads/writes,
complete 8,572..10,540B retained RAM **including the entire caller stack**, MRS
events and every declared logical GPR match. Old abort prefix replayed: 0;
successful allocator/lock services: 0. Each original target was saved before C.

- Non-NULL context with unknown TPIDR stops `80FFE14/D538D088` after the real
  limit store. NULL context stops `80FFE40` at missing `AB5DAF4`; explicit
  counter-only input advances to unknown `80FFE74/D538D093`.
- Independent software-thread inputs produce `ctx+200=thread`, limit32 (or7),
  CASA ownership on `UPL+8`, and all saved thread/vector/error/empty fields.
  NULL context produces limit1 and `work=SP+60=800690`. Ordinary paths reach
  real `80E9F58`; kernel-object mode reaches `80EA90C`. The target object itself
  is not supplied, so its lock/VM lifecycle remains the next dependency.
- Range failures reach `8100608`, valid zero-size vectors `81005D4`, empty or
  uncovered vectors `810054C`. All retain the genuine prologue save area/LR.
  Root's cleanup can consume `result.registers` and `result.sp` directly, with
  the validity mask: there is no need to infer thread or context from a later
  Frame or inject saved-stack fields.
- Vector selection implements the real16B entries at `table+30`, unsigned
  range checks, subUPL-local offset, transfer clipping and remaining range.
  The partial case emits offset4000/size4000 and saves next offset8000 /
  remaining4000. A later-record underflow enters actual panic `872D078`,
  retaining its real source/line stack arguments.
- Contended CASA preserves the original lock word and reaches real
  acquisition `802BD98(upl,thread,0)`. This explicit MAX/LSE oracle emits an
  unchanged-value store beat on CAS comparison failure; C records that beat
  without claiming acquisition. Its initial failed C output and corrected
  `*-C-CASA-beat-corrected.json.gz` are both retained. The panic's source/line
  stack stores similarly have a retained initial C output and corrected
  `*-C-panic-stack-corrected.json.gz`. Other passed scopes were consumed cached.

Run from R using the existing WSL venv:
`python -B research/vm_upl_lifetime/abort_context_check.py`.
Original artifacts are cached separately from C output and never overwritten.
The original entry's pending allocator `80275FC`, native current-thread
producer, contended acquisition and VM object-lock bodies remain unresolved by
this postallocator component.
