# Exhausted PTD caller to actual pmap page allocation — 21G93

`814CDE8` is **`pmap_page_alloc(pmap_paddr_t *ppa, unsigned options)`**,
matching Apple XNU `xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap_data.c:455`.
The earlier PTD documentation called this `pmap_alloc_page_for_kern`; that
single-parameter name belongs to the separate PPL implementation under
`osfmk/arm/pmap/pmap_data.c:1420`. This scope follows the two-parameter SPTM
body in the actual21G93 KC, through `814D00C` and its real slow callees.

`pmap_alloc_page.c/.h` implement its preemption/IRQ/boot-phase gate, output
zeroing, real thread `TH_OPT_VMPRIV` update, active call into
`vm_page_grab_options@810C2F0`, and the shortage return through the retained
outer `ptd_alloc` caller. New ordinary page-production entries expose the
actual inlined `vm_page_init@810680C..810683C` and
`vm_page_release_startup@8106CCC..8106F98` ordinary queue path. They follow
`vm_resident.c:2607,3890` and actual payload constants/widths/PCs.

## Same recipient and raw-input ownership

The original recipient is the saved target from
`pmap-pte-page-inventory/active-pac-v2/` after all629 generated PTDs were
consumed. Its actual `814EA34 BL814CDE8` has LR814EA38, X0 pointing to the
caller's output PA slot, X1=1, the caller's active frame, and zero stock.
`ancestor-read-proof.json` checks every old bootstrap and inventory read
against the raw bootstrap input before replaying the corresponding writes.
No old guest instruction executes again. The new original targets continue
from that actual saved caller frame and the replayed same-Bus effects.

Independently, the C runs SecureDT/bootstrap from the raw tree, static cold
declarations and CC arena, then pops its own629 PTDs and reaches the same
pending call. Only its own resulting blocks and register state enter the new
C consumer. It imports no target RAM, PTD record or successful allocator
response. The frozen `pmap_pte_page` files were reused without edits.

The software positive control adds one explicit raw64B A5 physical-page
descriptor at `K+18200000`, with ppnum `3000100000>>14`. This physical number
lies in the existing explicitly declared software32MiB range above its
bootstrap allocations. It is a finite software resource ABI, not native DRAM
or a native free-page observation. The old excluded LAB supplies no bytes,
CPU state or resources. The descriptor begins with no owner, flags, offset,
PPN or links already initialized; actual initialization instructions produce
those fields using the KC's original two16B literals. A separate A5 producer
stack is retained and compared.

The empty one-color queue header, cold count0, no low/secluded capacity,
empty per-CPU cache, mask0, refill1, compact thread token02345678 and idle
mutex are explicit software queue/CPU policy inputs. Actual
`vm_page_release_startup` changes qstate to3, publishes the descriptor's
packed links and increments free_count0→1. Resuming the original allocation
then changes thread privilege/preemption fields, obtains the real mutex,
decrements free_count1→0, removes the descriptor links and changes qstate3→4.
Its actual physical query uses PA3000100000 and stops at the first absent
SPTM metadata input.

The existing `vm_upl_lifetime/page_grab.c` supplies its structured VM queue
algorithm. This new adapter restores the actual grabber prologue, saved GPR
pairs, PAC and escaping one-byte query-local write. Its new consumer stack
and nested active frames are compared bytewise. The older bootstrap private
compiler-frame interval remains the sole memory exclusion. The function-
effect VM API does not supply active volatile GPR state; the exported known
mask is0 for the strict VM prefix. The complete shortage return compares X0,
X19..X30, SP and PC. A successful VM grab/continued wire, enqueue and zero
path still requires its actual frame/CPU tail before admission.

## Explicit architecture domain

Profile8 reuses the exact explicit independent PAuth software CPU domain from
`pmap_pte_page_check.py`. Original `PACIBSP`/`RETAB` words execute with its
raw software keys and control registers at a PC-independent low physical
alias. This is not the native TTBR/MMU chain. Neither the original recipient
nor the C imports a different domain's keys or architecture state.

Action8 is the original TPIDR_EL1 read; action9 is `MRS DAIF`, wordD53B4228.
The original-word CPU executes DAIF after applying only its explicit fixture
DAIF bits. Missing architecture fields remain strict. LSE transactions use
the existing explicit serialized single-PE software contract. No SPTM
metadata result or physical allocation success service is installed.

## Saved original/C comparison

`Q/pmap-ptd-page-allocation/` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-ptd-page-allocation/`.
Original targets were saved before the C build. From R under WSL
`Codex-AppleResearch`, user `researcher`:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_alloc_page_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_alloc_page_check.py --reference-name C-v2
```

The checker defaults to that result directory and C-v2.
`C-v2/checks.json` passes all three new scopes,341 original words total:

| Scope | New words | Ordered accesses | Compared RAM | Actual boundary |
| --- | ---: | ---: | ---: | --- |
| unchanged exhausted caller, no free inventory |52|32|89688B|810C364 reads absent AB481A0/8B|
| raw descriptor → actual init/release → same caller dequeue |249|103|90896B|8727010 reads absent7AD6480/8B|
| postboot IRQ-disabled caller |40|32|89692B|real outer PTD RETAB to110000, X0=0|

The positive control includes both new producers in its word/access/RAM
totals. Their separate original input/target files are retained. The last
scope executes the real pmap shortage6 return to814EA38, after which the
outer PTD caller returns NULL through its actual epilogue and `RETAB`.
Across the three scopes, all7 PAC actions, DAIF/TPIDR events, ordered
accesses and all applicable RAM bytes match. There were0 old guest words
reexecuted and0 successful allocation services. The final four source files
are frozen in `source-freeze/`.

## Exact next missing producers

The software page/control path now stops at
`8727010 → K+7AD6480/8B`, the physical dense metadata range start read by
`sptm_check_inflight`. The matching range end is7AD6488 and the later dense
row table is7AD64A8. The inherited explicit libsptm ready1 admits this query
but supplies none of these fields. Produce them from the same domain's real
`libsptm_init@87268B0`, called at `814F828` with `const_sptm_args+D0`.
The dense range pair comes from library+18/+20 (whole ArgsE8/F0); its SPTM
export source is `shared_export.c`, globals5BB40/5BB48 →76074. The dense row
table comes from whole Args110, SPTM594E0 →76098. Native frame ownership/type
must then follow its actual producer before a successful physical check.

Without the explicit software descriptor/control input, the actual first
gap is `810C364 → K+AB481A0/8B`, the current CPU's free-page cache. Its
minimal real predecessor is the VM startup chain that enumerates available
physical pages, initializes their `vm_page` records, then executes
`vm_page_release_startup` before the grabber refills the CPU cache. Native
`vm_page_bootstrap` physical enumeration and the appropriate per-CPU
initializer remain upstream; supplying a cached page pointer would bypass
those producers. Complete `vm_page_wire@810F2B4`, pmap-object insertion,
zero-fill, new PTD-page registration and successful outer allocation remain
pending behind the real physical metadata/inventory chain.
