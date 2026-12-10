# UPL completion context production and real swapout callback

This increment connects target-written completion context bytes and a
target-written UPL context pointer to the actual swapout callback. It adds
**142 target words**: a 14-word context writer window, the 70-word
`vm_swapfile_io`, and the complete 58-word `vm_swapout_iodone`. The previously
passed 99-word `upl_deallocate` is reused. The old callback `0x90000` is not
implemented or used; target PACIA produces the actual callback pointer.

## Public source → actual target

The official baseline is XNU10063.141.1,
commit `d8b80295118ef25ac3a784134bcf95cd8e88109f`. The source archive URL is
`https://codeload.github.com/apple-oss-distributions/xnu/tar.gz/refs/tags/xnu-10063.141.1`;
the archive and relevant original files, with their licenses, are retained in
`runs/vm-upl-lifetime/`. `locate.py` records matching source lines in
`public-matches.json`. Only the matching source files were extracted.

1. [`swapout_io_completion`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_compressor_backing_store.h#L79)
   embeds `swp_upl_ctx` at target SOC `+0x28`. Its `io_context`, `io_done`, and
   `io_error` are therefore SOC `+0x28/+0x30/+0x38`.
2. [The swapout thread's writer](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_compressor_backing_store.c#L1265)
   sets `io_context=soc`, `io_done=vm_swapout_iodone`, and `io_error=0`.
   Actual `80b8d48..80b8d64` moves X28→X23, computes callback
   `fffffe00080b9964`, executes **PACIA modifier `0xd507`**, stores
   `{soc,signed_callback}` to SOC `+0x28`, then stores zero error at `+0x38`.
   The implemented window continues through `80b8d7c`'s actual BL to
   `vm_swap_put@80b72c0`, with X0=buffer, X1=&soc->swp_f_offset, W2=size,
   X3=c_segment and X4=soc. The earlier allocation/queue/thread loop is outside
   this window.
3. [`vm_swap_put`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_compressor_backing_store.c#L1829)
   forwards `&soc->swp_upl_ctx` to `vm_swapfile_io`. Target evidence:
   `80b7304` X4→X22, `80b76ec` X23=X22+0x28, `80b7734` X5=X23,
   `80b7738` BL `8500bd0`. These are source/ABI evidence, not executed
   `vm_swap_put` behavior. See `vm_swap_put-prefix.asm` and
   `producer-evidence.asm` in the run directory.
4. [`vm_swapfile_io`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vm/vm_compressor_backing_file.c#L193)
   takes `(vnode,offset,start,npages,flags,upl_iodone)` in X0..X5. Target
   `8500bd0..8500ce8` retains X5 in X23. After real
   `vm_map_create_upl@80fb0a4`, the successful write branch executes
   `8500c6c: STR X23,[X1,#0x50]` before calling
   `vnode_pageout@84fbd4c`. **This is the actual inlined `upl_set_iodone`
   publication**. The earlier generic STR/RET candidate `8729b98` is not used
   as UPL symbol evidence.
5. [`vm_swapout_iodone`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_compressor_backing_store.c#L1372)
   matches actual `80b9964..80b9a4c`. On entry X0=soc, W1=error. It increments
   current-thread `+0x1a8`, takes the spin mutex, sets
   `soc->swp_io_done=1` and `soc->swp_io_error=error` with the actual
   paired u32 store at `80b99b4`, increments `vm_swapout_soc_done`, optionally
   wakes the swapout thread, then unlocks.

| Target location | Public concept / operation |
|---|---|
| SOC `+0/+4/+8` | `swp_io_busy/swp_io_done/swp_io_error` |
| SOC `+0x20` | `swp_f_offset` |
| SOC `+0x28` | embedded `swp_upl_ctx`, also UPL `+0x50`'s published value |
| `fffffe000ab5b398`, lock word `+8` | `c_list_lock` mutex |
| `fffffe000ab5b390` u32 | `vm_swapout_soc_done` |
| `fffffe000ab9aa98` u8 | `vm_swapout_thread_running` |
| `80b99e8` PACIZA of `80b860c` | wakeup event identity for `vm_swapout_thread` |

The target identifies as10063.142.1. No semantic change to these fields or
operations is observed against the141.1 baseline. Context PACIA, UPL setter
inlining, spin-lock details, offsets and widths are target-specific evidence.

## New executable results and precise handoffs

The two new cases use one Bus and one Frame per engine. Three **explicit
boundary-entry invocations** share the resulting bytes: context writer →
post-`vm_map_create_upl` publication window → public UPL-deallocate invocation
after an externally supplied completed-I/O handoff. Registers for each new
invocation are caller inputs. `vm_swap_put`, `vm_map_create_upl` and
`vnode_pageout` remain unimplemented service boundaries, so this is a data
connection between entry windows, not uninterrupted swap-file I/O execution.
No successful return from those services is injected.

The context pointer and callback token are always written by target stores.
The constructor's token is used unchanged by actual `upl_deallocate`'s BLRAA,
which reaches `80b9964` and naturally executes the real callback body.

- Both cases produce SOC.io_context=`0x55000`, authenticated callback
  `fffffe00080b9964`, io_error=0; publish UPL `0x50000` `+0x50`=`0x55028`;
  decrement UPL refcount1→0 and clear its lock; then write SOC.done0→1,
  SOC.error=0, global done count7→8, thread preemption count3→4.
- With explicit `vm_swapout_thread_running=0`, execution stops at the real
  wakeup service `PC=fffffe0008047c54`, X0=target-produced PACIZA event identity
  for `80b860c`, W1=W2=0, LR=`80b99f0`, SP=`0x33f90`. The spin mutex is held.
- With explicit running=1, execution reaches real spin unlock slow path
  `PC=fffffe000802ca00`, X0=`fffffe000ab5b398`, X1=thread `0x60000`,
  W2=`0x32345678`, LR=`80f97b0`, SP=`0x33fc0`. Target CASA acquired
  owner `0x12345678 | 0x30000000`; the later 32-bit CASL expected plain owner,
  observed the spin bits and retained the held word `0x32345678` before this
  actual slow call. Unlock/preemption completion has not happened.

Each phase passed lifted target versus Unicorn executing **independently
reread original image words**, comparing all31 GPR,32 SIMD, PC/SP/NZCV,
declared memory including saved stack, and ordered memory beats. Separate
readable C projections agree on context fields, publication and callback SOC /
counter writes. `readable.c` projects persistent state; the target map owns
locking, authentication, stack and control flow. Results, all phase frames,
memory and beat records are in `runs/vm-upl-lifetime/result.json` and case files.
The two previously passed callback cases were not rerun.

Fixture inputs are explicit: SOC=`0x55000` (busy/done/error initially zero,
other bytes0xa5), ordinary UPL=`0x50000` (refcount1, other bytes zero),
thread=`0x60000` (owner0x12345678, preemption3), CSEG=`0x75000`
(`+0x70` buffer0x80000; other bytes zero), caller stack=`0x30000..0x38000`
(0xa5 with listed locals in `check.py`), SP0x34000, post-create
kr=0/size0x4000/UPL local, vnode0x70000, file offset0x10000, flags0,
asynchronous control0, global counter7, initially unlocked mutex,
running0/1, software PAC keys and all GPR/SIMD entry values. Global pages'
unused bytes are zero. None is a device snapshot. Context and UPL publication
bytes themselves are not host-written fixtures.

## Reproduction / retained boundary

From repository root in WSL:

```sh
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
PY=/home/researcher/apple-research/.venv/bin/python
timeout 90s "$PY" -B research/vm_upl_lifetime/build.py --artifact-root "$P" --run-root runs/vm-upl-lifetime
timeout 90s "$PY" -B research/vm_upl_lifetime/check.py --artifact-root "$P" --run-root runs/vm-upl-lifetime
```

Each process is limited to60 CPU seconds,2GiB address space and64MiB per
output file; Unicorn's TCG buffer is16MiB. `source-receipt.json` and
`target.asm` record exact implemented words, spans and per-span hashes.
The existing `vm_upl_target.adapter.run` works with this run directory/map.

Next local continuation is spin unlock `802ca00` (and wakeup `8047c54` for
running=0), before actual callback return and `upl_destroy@80f9834`.
The earlier asynchronous I/O service/UPL-acquisition handoffs and SOC
allocation remain external inputs; this increment stops here.

## Running=1 continuation: actual unlock → destroy → allocator boundary

`--continue-lifetime` adds336 mapped target words using the existing R77
translator and ABI: complete `802ca00..802cb98` (102 words), complete
`upl_destroy@80f9834..80f9ab0` (159), complete
`lck_mtx_destroy@802bc84..802bd6c` (58), and the permanent-group deallocation
prefix `802b7f4..802b838` (17). R77 already contains the lock function; its
translator implementation is reused, with no new host unlock service.
The allocated-group release/destroy suffix is an unmapped boundary.

The precise public symbol for `802ca00` is
[`lck_mtx_unlock_contended`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/lock_mtx.c#L1182),
called by the inline `lck_mtx_unlock_slow` wrapper. Its spin-mode/no-wakeup path
stores the mutex state with STLR, decrements preemption and returns. The
existing source-level semantics match this target path. The new owner check
requires a28-bit `thread->ctid`: the new case supplies `0x02345678`;
the earlier `0x12345678` fixture was sufficient to exercise dispatch up to the
old boundary, but fails this newly reached ownership validation. The acquired
spin-lock word is still `0x32345678`.

The new completed internal/lite UPL fixture specifies flags `0x110`, one16KiB
page, a0x98-byte allocated header with its page-info slot, a cleared8-byte
bitmap at0x58000, live mutex type/tag `0x22000000` with zero turnstile ID,
ext_ref_count0, upl_debug_enabled0, and a permanent `upl_lck_grp` at
`fffffe000ab410d4` with mutex count7. These are caller/prestate fixtures, not
device state or results supplied for the callback. The mutex tag's low24 bits
are a turnstile ID, not a group ID; group and owner fields follow the public
[`lck_mtx_t`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/lock_mtx.h#L43)
layout.

Only one new continuation case runs. It rebuilds the necessary context writer
and publication entry prefixes, preserving their three explicit handoff
contracts above. From the release API entry onward, one Frame/Bus executes
**without another injected entry or register adjustment**:

`upl_deallocate → vm_swapout_iodone → lck_mtx_unlock_contended → RETAB to
80f97b0 → upl_destroy → lck_mtx_destroy → lck_grp_deallocate → kfree_ext`.

Actual observations:

- `802ca74` clears the held spin mutex; thread preemption count4→3.
  `802caa8` executes real RETAB to `fffffe00080f97b0`, returning from the
  callback's tail-called unlock.
- The destructor follows the ordinary, untracked, nonshadow UPL path.
  [`lck_mtx_destroy`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/lock_mtx.c#L289)
  validates the unlocked mutex, clears its type/group and writes destroyed
  state `0xf0fe2007`. Target UPL bytes `+4..+b` become
  `00 00 00 00 07 20 fe f0`.
- [`lck_grp_deallocate`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/lock_group.c#L282)
  executes the real LDADD decrement: mutex count7→6. Permanent-group input
  keeps the allocated-group free suffix outside this execution.
- The actual bitmap-free BL stops at **PC `fffffe00080271b4`**, the
  [`kfree_ext(void *kheap_or_kt_view, void *data, vm_size_t size)`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/kalloc.c#L2741)
  allocator boundary. X0=`fffffe0007ad5e60`, X1=`0x58000`, X2=`8`,
  LR=`fffffe00080f9a10`, SP=`0x33fb0`. The bitmap and UPL allocation remain
  live at this boundary; no allocator result is supplied. After bitmap free,
  actual target instructions will request the internal UPL header free.

All phases passed independent original-image-word Unicorn comparison against
the lifted map: full GPR/SIMD/PC/SP/NZCV, declared memory including stack,
image overlay and ordered memory beats. The separate readable C projections
also agree on spin unlock/preemption and mutex destruction/group-count fields.
The new case is `continue_check.py`; output is
`runs/vm-upl-unlock-destroy/{result.json,continue-*.json,target.asm,source-receipt.json}`.
Relevant official lock/group/allocator source files are retained under that
run's `public/xnu-xnu-10063.141.1/`. Earlier cases/results are reused.

```sh
timeout 90s "$PY" -B research/vm_upl_lifetime/build.py --continue-lifetime --artifact-root "$P" --run-root runs/vm-upl-unlock-destroy
timeout 90s "$PY" -B research/vm_upl_lifetime/continue_check.py --artifact-root "$P" --run-root runs/vm-upl-unlock-destroy
```

Resource limits remain60 CPU seconds /2GiB per process,16MiB TCG buffer.
Running=0 wakeup, contended interlock/waiter/AST services, allocated lock-group
destruction, acquisition/I/O handoffs and allocator-zone execution remain
outside this new case. The next actual service is the bitmap allocator free.

## Bitmap and header allocator lifecycle completed

`--allocator-lifetime` now connects that actual `kfree_ext@80271b4` to the
established target small-zone free implementation. It adds247 instruction
words in17 windows to the prior577 mapped words. `allocator_spans.py` starts
at the real allocator entry and follows accepted direct control-flow edges
through the R26 target-span input; it reuses the existing translator. Every
selected word is checked against the same target image, and the original-word
engine independently reads the image again. Conditional branches crossing the
assembly bzero/memset LC_FUNCTION_STARTS boundary are retained. Uncovered
branches still stop at their actual PC, rather than becoming success paths.

The reused target coverage includes `kfree_ext@80271b4`,
`kfree_zone@80272f0`, `zone_element_size@808c2dc`,
`zfree_ext@808838c` and the real bzero/memset instruction paths at
`7fc0c00/7fc0c80`. The reachable spans and original source input are recorded in
`runs/vm-upl-allocator/allocator-reuse.json`; the full mapped words are in
`source-receipt.json` and `target.asm` there.

The public10063.141.1 concepts remain
[`kfree_ext` / `kfree_zone`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/kalloc.c#L2690):
resolve zone/element size, check requested size and heap identity, zero the
whole zone element, then free it via
[`zfree_ext`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/kern/zalloc.c#L6048).
That updates the per-CPU freed-byte statistic and the free-magazine element
array/count. Original public files with their license headers are retained in
the new run's `public/` directory. Target142.1 offsets, exact control flow,
zeroing granule operations and typed-view ABI come from target words; no
semantic difference is observed in this finite branch.

The one new `allocator_check.py` case reuses the prior context/publication
setup as necessary prefix, then executes uninterrupted release → actual
callback → actual unlock → UPL destructor → bitmap free → header free →
authenticated caller return. Its observed final state is:

| State | Actual result |
|---|---|
| Caller | PC=`0x90000`, SP=`0x34000`, native error0; X19..X29 preserved |
| Bitmap zone element |16 bytes at0x58000 zeroed; free-magazine count0→1; slot=0x58000 |
| UPL header zone element |160 bytes at0x50000 zeroed; free-magazine count0→1; slot=0x50000 |
| Per-CPU freed-byte statistics | bitmap0→16, header0→160 |
| Preemption / spin mutex | count restored to3; lock remains zero |

The8-byte bitmap request releases its16-byte zone element. The internal UPL
header request is0x98 bytes and releases its0xa0-byte zone element. Actual
zeroing instructions execute, including DC ZVA on the header; target
instructions perform both magazine insertions. `readable.c` also provides a
separate complete projection of the exercised small-zone, aligned-element,
nonfull-magazine branch, with explicit unsupported-state returns. Its
normalized inputs are address, requested bytes, selected heap identity,
stats and thread. Its metadata/heap/alignment checks, full-element zeroing,
counter updates and slot insertion match the native result. This C projection
is an independent oracle and is not registered as a guest allocator service.

The case passes all GPR/SIMD/PC/SP/NZCV, declared memory including stack,
image overlay and ordered memory-beat comparisons against original target
instructions. Only this new lifecycle case was run. Results are
`runs/vm-upl-allocator/result.json` and `allocator-*.json`. The retained
`boundary-discovery-missing-dczva.json` records the earlier missing architecture
input, before the case explicitly supplied it.

Allocator inputs remain explicit: accepted R26 initial global pages from
`cases/matrix-2-0-0-False/fixture-a2.json` are reused as a fixture template;
existing callback/group globals are preserved. Dynamic allocator resources
are rebound to header/bitmap zone IDs101/102, heap identities1/2, sizes160/16,
zero element offsets and reciprocal1. Metadata table=0xa0000; valid address
arena0x10000..0x100000. Header/bitmap caches=0x94000/0x94100,
stats=0x95000/0x95100, slots=0x96000/0x96100; both free counts start0 and
capacity=8. Thread+0x1a0 points to CPU input0x97000 with CPU index0.
**DC-ZVA granule64 is an explicit software architecture input**, not an inferred
device register snapshot. Zone provenance/bootstrap is outside this case.

```sh
timeout 90s "$PY" -B research/vm_upl_lifetime/build.py --allocator-lifetime --artifact-root "$P" --run-root runs/vm-upl-allocator
timeout 90s "$PY" -B research/vm_upl_lifetime/allocator_check.py --artifact-root "$P" --run-root runs/vm-upl-allocator
```

The finite release API now completes. Remaining gaps are the three earlier
I/O/acquisition handoffs, real runtime allocator/CPU inputs, full/uncached
magazines, large allocations and general concurrent allocator operation.
They remain explicit boundaries; no additional caller is pursued here.

## Real swap-put caller connection (2026-12-09)

`build.py --io-caller` adds **504 original target words**, covering the complete
`vm_swap_put`315-word function at`80b72c0..80b77ac`, the41-word
`vnode_getwithref`/inlined`vget_internal` at`81a50d4..81a5178`, and
`vnode_getiocount`148 words at`819df64..819e1b4`. Address ranges are half open;
all addresses have kernel prefix`fffffe000`. Existing unlock and
`vm_swapfile_io` implementations are reused.

The new single case starts at the original context writer`80b8d48` and uses
one Frame/Bus throughout. Its real call sequence is:

```text
80b8d7c BL vm_swap_put@80b72c0
  80b7704 BL vnode_getwithref@81a50d4
    BL vnode_getiocount@819df64 -> RETAB
    BL lck_mtx_unlock_contended@802ca00 -> RETAB
  RETAB to80b7708
  80b7738 BL vm_swapfile_io@8500bd0
    8500c50 BL vm_map_create_upl@80fb0a4 -> unsupported service boundary
```

This removes the opaque `vm_swap_put` handoff. The target now produces the
slot choice, encoded swap offset, SOC size/c_seg/swapfile fields, obtains a
real vnode I/O reference and passes the six`vm_swapfile_io`arguments through
the actual BL. The previous post-`vm_map_create_upl` entry and the completed
I/O release API entry remain separate accepted cases; this new case does
not supply either callee's return.

Public10063.141.1 sources establish the concepts:
[`vm_swap_put`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/osfmk/vm/vm_compressor_backing_store.c#L1702),
[`vget_internal`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L2296),
[`vnode_getwithref`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6333),
[`vnode_getiocount`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/vfs/vfs_subr.c#L6632), and
[`struct vnode`](https://github.com/apple-oss-distributions/xnu/blob/xnu-10063.141.1/bsd/sys/vnode_internal.h#L158).
The target142.1 address/field bindings and control flow come from original
words, not assumed public layouts. Its swap-device shift is33; page shift14;
the delayed-create check is elapsed seconds>=16, matching the public`>15`.
The target inlines the spin lock and `vget_internal` wrapper into
`vnode_getwithref`. No semantic difference is observed in the exercised path.

`io_caller_readable.c` supplies readable `vm_swap_put`, including no-slot
wakeup/wait/block/retry, optional SOC, vnode-error and synchronous-finish
paths. Locks, time and calls are explicit normalized services. A nonzero
service status propagates a boundary, and never becomes a kernel success
return. The one exercised service sequence is lock, clock, unlock,
get-reference, stop at I/O. Its selected vnode projection validates the
no-drain/no-list-removal input before changing references and iocount. The
readable producer's persistent fields match target execution. Its clock
seconds value is unused because spare capacity exceeds high water; the
native and original target still execute the actual CNTVCTSS read. Other
readable service branches are implemented but remain untested. This C
comparison implementation is not installed as a guest callback.

The explicit input is one READY swapfile at`0xb1000`, vnode`0xb0000`, bitmap
`0xb2000`, c_seg array`0xb3000`,8 slots, free hint1, slot1 occupied, swapfile
index1 and chunk size`0x40000`. Target scanning chooses slot2, bitmap2→6,
swapfile used1→2, outstanding I/O0→1, global used/max1→2; csegs[2]=`0x75000`.
SOC at`0x55000` receives offset`0x200080000`, size`0x4000`, c_seg`0x75000`
and swapfile`0xb1000`. Vnode iocount2→3 and reference age0→1; mutexes return
to zero and thread preemption count returns3. Global allocated slots8,
highwater1, current/configured files1/2 are fixture configuration.
**CNTVCTSS_EL0=100000 and CPU timebase0 are explicit architecture inputs.**

The final actual boundary is`fffffe00080fb0a4`, LR`fffffe0008500c54`,
SP`0x33f10`, with:

```text
X0=0x17000  X1=0x80000  X2=0x33f2c  X3=0x33f40
X4=0        X5=0x33f3c X6=0x33f30  X7=1
*X2(u32)=0x4000; *X3(u64)=0; *X5(u32)=0; *X6(u64)=0x441
```

`kernel_map=0x17000` is an explicit **opaque next-service argument** read
from`7ad2798`; this case does not declare a map body or claim a working map
or resident buffer. That backing/provenance and the actual
`vm_map_create_upl` service are the next input/implementation gap.

The new case compares all GPR/SIMD/PC/SP/NZCV, declared memory, image
overlay and ordered memory beats against independently reread original
target instructions. Results:`runs/vm-upl-io-caller/result.json`,
`continuous-io-caller.json`, `source-receipt.json`, `target.asm`.
Only this new case ran; accepted release checks were reused.

```sh
timeout 90s "$PY" -B research/vm_upl_lifetime/build.py --io-caller --artifact-root "$P" --run-root runs/vm-upl-io-caller
timeout 90s "$PY" -B research/vm_upl_lifetime/io_caller_check.py --artifact-root "$P" --run-root runs/vm-upl-io-caller
```

Use the same researcher venv and60CPU-second/2GiB limits documented above.

## Continuous real map acquisition and resident UPL (2026-12-09)

`build.py --acquisition` now includes the **complete** target
`vm_map_create_upl` (`80fb0a4..80fbb78`,693 words) and
`vm_object_iopl_request` (`80fbb78..80fd628`,1708 words), plus existing R26
local dependency windows: **3472 additional target words** in total. Address
ranges are half open with prefix `fffffe000`. Every word is reread from the
original21G101 image; `acquisition-reuse.json` records the complete ranges.
The existing translator adds the halfword LDSETH variant with a2-byte atomic
and2-byte alignment. That variant is compiled but unexercised by this case.

The new case runs one Frame/Bus, continuously from the original context
writer through the already accepted swap-put caller, with these new steps:

```text
vm_swapfile_io@8500bd0
  BL vm_map_create_upl@80fb0a4
    real shared map lock -> real map tree lookup@80e5878
    compressed entry object decode -> object true-share/reference transition
    BL vm_object_iopl_request@80fbb78
      real work-context allocation (0x210 zone element)
      real upl_create -> typed header/bitmap allocation (0xa0/0x10 elements)
      real resident-page lookup -> busy/bitmap/internal-page-info production
      object unlock -> work context zero and magazine free
    real vm_object_deallocate -> normal vm_map_create_upl return
  real UPL I/O context publication
  BL vnode_pageout@84fbd4c -> next unsupported service boundary
```

The returned UPL is now **produced by target stores from initially zero free
allocator elements**, selected by actual magazine pops. Its request is0x98
bytes, zone element0xa0. Header at0x50000 contains flags0x10310, references1,
map_object0xfffffe0000040000, object offset0, size0x4000, bitmap pointer0x58000,
highest physical page0x1234 and one internal page-info record at+0x90 with
physical page0x1234/flags0. The bitmap changes0->1; the resident vm_page gains
busy bit0; object activity0->1. Caller flags output becomes0, returned UPL
pointer becomes0x50000, and actual `vm_swapfile_io` stores0x55028 at UPL+0x50.
Object references return7, map shared readers return0, map references stay3,
and thread preemption returns3. The real work context is zeroed and returned
to its free magazine (count1); header/bitmap allocation magazines become0.

The actual continuous boundary is `fffffe00084fbd4c`, SP0x33f10,
LR`fffffe0008500c8c`:

```text
X0=0xb0000  X1=0x50000  X2=0  X3=0x80000  X4=0x4000  X5=0
```

That is `vnode_pageout(vnode,upl,0,file_offset,size,0)`. No callee return or
finished UPL is supplied to target execution.

The new explicit initial state replaces the old opaque map argument: map
0x17000 has a single tree entry0xc1000 covering logical buffer
0x80000..0x84000, a normal pagerless object0xfffffe0000040000 of size0x4000,
and one resident vm_page0xc2000. Physical-page metadata specifies0x1234.
Buffer storage, map/entry/object/page prestate and three initialized magazine
resources are synthetic inputs. Their upstream map/buffer/zone bootstrap and
physical-memory alias construction remain outside this case. No completed
UPL is in those inputs. Existing software architecture inputs remain explicit.

`acquisition_layout.h` gives target-sized map/entry/UPL projections with
compile-time offset assertions. `acquisition_readable.c` is an independent
finite C oracle for the exercised ordinary direct one-page internal-list
branch, reusing and adapting the established R22 size-class/magazine code.
It executes its own map lookup, compressed pointer decode, allocation,
resident acquisition, object references, and work free. Its unsupported
states return explicit boundaries. It is not registered as a guest callback;
full target instruction coverage and the finite readable-oracle domain are
reported separately.

The complete public baseline remains **10063.141.1** at
`runs/vm-upl-lifetime/public/osfmk/vm/vm_pageout.c`: `vm_map_create_upl` at6642,
`vm_object_iopl_request` at9150, and internal-list allocation at9280. The
baseline's bytes match the retained d8b80295 source. Its concepts explain the
map/object/I/O API; **target10063.142.1~1 instructions determine the actual
parameters, bitfields, offsets and branches**. `public-source.json` binds that
baseline independently; no whole-version equivalence is asserted.

The new continuous case passes all GPR/SIMD/PC/SP/NZCV, declared memory
including stack, image overlay, and ordered memory-beat comparisons against
independently reread original target instructions. The readable C matches
persistent map/object/page/UPL/bitmap/work/magazine/stat/group/thread state.
Only this new behavior ran. Result and full final state:
`runs/vm-upl-acquisition/result.json`, `continuous-acquisition.json`;
`boundary.json`, `source-receipt.json`, `target.asm` retain the exact boundary
and target words. Both shared libraries compile successfully.

```sh
timeout 90s "$PY" -B research/vm_upl_lifetime/build.py --acquisition --artifact-root "$P" --run-root runs/vm-upl-acquisition
timeout 90s "$PY" -B research/vm_upl_lifetime/acquisition_check.py --artifact-root "$P" --run-root runs/vm-upl-acquisition
```

Use the same researcher venv and60CPU-second/2GiB limits as above. Next real
service is `vnode_pageout`; acquisition no longer needs the previous manual
post-create entry. Runtime map/buffer provenance and nonresident/fault/pmap,
submap/COW/device/contended branches remain outside this exercised case.

## Resumed vnode pageout and actual filesystem dispatch (2026-12-09)

`build.py --pageout` adds **597 original words**: complete `vnode_pageout`
(`84fbd4c..84fc60c`,560 words) and checked `vfs_context_current`
(`8090af4..8090b88`,37 words). The default-pager path includes the target's
inlined `VNOP_PAGEOUT` argument construction and authenticated vector call.

`pageout_check.py` starts directly from the saved
`runs/vm-upl-acquisition/continuous-acquisition.json` Frame and memory. It
replays saved write beats into backing storage to restore the image overlay;
it does **not execute the earlier acquisition chain**. Software PAC metadata
for the outstanding caller frames and SOC callback is restored using the
same deterministic fixture profile. The prior single CNTVCTSS read leaves
the software counter100024. This continuation itself never reads that clock.

New input required by pageout is explicit: vnode0xb0000 is VREG with an
authenticated UBC-presence pointer0xd1000; thread+0x3e0 references RO context
0xd0040, whose first field points back to thread0x60000. Context validation
executes actual arena,96-byte element alignment (offset0x40), zone3 and
thread-owner checks. The real pageout code obtains its additional vnode
I/O reference3->4 and returns mutex/preemption to0/3 through the reused real
unlock implementation.

The vnode operation vector is **an existing actual target registration
output**, retained in R77:

```text
reconstruction/firmware-runtime/apfs-vnode-pagein-r77/
  checks/1796476372690973393/native.json.gz
```

Only its produced vector at`fffffe0000080400`, descriptor ordinal, and
software pointer-authentication identities are imported. Vector signatures
are rebound to this case's software PAC keys. Descriptor
`fffffe000ab316e8` (`vnop_pageout_desc`) has target-produced ordinal47;
its actual registered entry is`fffffe000a74492c`. The target loads that slot
and executes BLRAA with modifier0x307a. No filesystem result is supplied.

Execution now stops **at the real registered APFS operation's first
instruction**, PC`fffffe000a74492c`, LR`fffffe00084fbe6c`, SP0x33e10.
X0 points to the target-produced64-byte `vnop_pageout_args` at0x33e68:

| Field | Produced value |
| --- | --- |
| descriptor | fffffe000ab316e8 |
| vnode / UPL | 0xb0000 / 0x50000 |
| UPL offset / file offset | 0 / 0x80000 |
| size / flags | 0x4000 / 0 |
| context | 0xd0040 |

The acquired UPL header, bitmap and page-info remain exactly those produced
by the preceding acquisition. No APFS vnode-private object, filesystem mount
or live filesystem state is declared; the operation body is the next scope.

`pageout_readable.c` retains the **complete original public10063.141.1
vnode_pageout function**, including error, UBC-absent, vnode-pager, trimming,
page scanning, invalidation, commit/abort and dirty-run branches. Its
normalized primitives stop explicitly through the wrapper, leaving the
function's result untouched when a service is unavailable. The checked
public path is context -> extra vnode reference -> filesystem dispatch
boundary. That model's persistent vnode/UPL/thread state and full64-byte
operation argument block equal the target result. Other public branches are
present and compiled but unexercised. `pageout_layout.h` supplies the
independently target-bound VNOP ABI and compile-time offsets.

The new behavior passes original-word GPR/SIMD/PC/SP/NZCV, declared-memory,
image-overlay and ordered-memory-beat comparison. Outputs:
`runs/vm-upl-pageout/result.json`, `continued-pageout.json`, `boundary.json`,
`source-receipt.json`, `target.asm`. `pageout-state.json` additionally saves
Frame, declared memory, image overlay, software PAC registry and architecture
inputs for a later continuation. The two compiled shared libraries succeed.
The public source and headers extracted from the already retained archive
are under this run's `public/`; target142.1 layouts and branch decisions
still come from the original machine words.

```sh
timeout 90s "$PY" -B research/vm_upl_lifetime/build.py --pageout --artifact-root "$P" --run-root runs/vm-upl-pageout
timeout 90s "$PY" -B research/vm_upl_lifetime/pageout_check.py --artifact-root "$P" --run-root runs/vm-upl-pageout
```

Use the same researcher venv and60CPU-second/2GiB limits. This round ends at
the registered filesystem operation; its implementation and FS initial state
remain unresolved.

## APFS operation continuation

The next operation is now implemented in
[`research/apfs_pageout`](../apfs_pageout/README.md): whole 541-word APFS
pageout, actual object-zero/lock/private-field producers, XNU cluster callers,
7 new original-word differential cases and a compiled readable prefix oracle.
The retained VM state stops at the missing mount/private association; the
separate staged profile reaches authenticated `VNOP_BLOCKMAP -> APFSa739908`
and stops at`a739968` on the absent container/superblock resource.


The next increment also executes the real volume+d0 setter and type1 NXSB/
container geometry producers; blockmap now consumes the produced device
pointer and waits on its blocksize query. See the APFS README container
section and `runs/apfs-container/checks.json`.
