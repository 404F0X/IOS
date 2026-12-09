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
