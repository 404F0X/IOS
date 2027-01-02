# Finite physical-page producer and its actual SPTM failure

This increment starts with the accepted
`runs/apfs-waitq-init/waitq-bootstrap-state.json`. Its kmem allocation is
paused at `810eba4`, called from `vm_page_grab_options+150` (`810c440`).
The previous swap-error wakeup Frame remains stored independently in
`paused_wakeup_frame` throughout this increment.

The existing UPL acquisition supplied one resident descriptor at `c2000`,
with array `[c2000,c2030)` and first ppnum `1234`. It is associated with
the VM object, and is not a free-page inventory. No reusable free
`vm_page_t` producer/inventory was found in the accepted VM models.

The new resource is explicitly finite lab input: extend that descriptor
array to `[c2000,c2060)`, retain its resident index0, and supply raw A5
storage for index1 at `c2030`, representing ppnum `1235` / PA `48d4000`.
No physical data is read before the final failure. Firmware memory-map
enumeration and whole `pmap_startup` are outside this finite case.

The following are actual target writers:

| Target words | Production |
| --- | --- |
| `8735afc..8735b8c` | `vm_page_bootstrap` initializes128 color heads with packed self-links. |
| `810680c..8106838` | Inlined `vm_page_init` clears48B using the image's original literal: offset `-1`, busy1, all other fields0. Its explicit caller Frame supplies descriptor/array bounds/ppnum; it is not a full startup call. |
| Complete `8106ccc..8106f98` | `vm_page_release_startup` selects ordinary free queue, sets q_state3, increments `aba0fa4` from0 to1, and links packed array index `80000001` into color0. |
| `8736080..873610c` | Actual boot parser reads the additional explicit argument `colors=1`; `vm_page_set_colors` publishes colors1 at `ab814e8`, mask0 at `ab60ef0`, and magazine refill4 at `ab5dbe4`. |

The arm64 layout is bound to XNU10063.141.1 `osfmk/vm/vm_page.h`:
32-bit packed links at+0/+4; object offset at+18; object at+20;
q_state bits16..19 at+24; busy bit0 at+2c; sizeof48. Array indices
set bit31. Out-of-array physical numbers live at+30, as both the public
macros and target branches show. Target init/release words and their
literal loads are recorded in `runs/apfs-vm-page/target.asm` and
`source-receipt.json`. The public baseline source is extracted from the
already accepted `runs/vm-upl-lifetime/xnu-10063.141.1.tar.gz` into
`runs/apfs-vm-page/public/`; relevant `vm_resident.c` lines are596,
2607,3317,3890, and `vm_page.h` lines195,418,484.

Restoring the exact pending waitq allocation Frame now executes the real
`vm_page_wait` fast return, reacquires the free-page mutex, and reaches
the page grabber's refill. It consumes the produced queue entry:
free count1→0, head self-links restored, descriptor links cleared, and
q_state3→4. `810c628` calls actual `sptm_check_inflight@8726ff8` with
PA `48d4000` and an output byte on its stack.

The inherited flag `7ad6468` is zero. The actual query follows
`8727004→87270b8`, returns status1, and leaves the output byte zero.
The grabber takes `810c62c→810ca94`, builds its actual diagnostic, and
calls `panic@872d078`. Target literals identify the consumer as
`sptm_paddr_is_inflight` and the failure as `sptm_check_inflight returned
failure`; public `osfmk/arm64/sptm/sptm.h:61` has this same wrapper.
The panic body is the current endpoint. The real SPTM shared frame
metadata initializer/range inventory is the next production boundary.
The kmem result and waitq table pointer publication are still pending.

`runs/apfs-vm-page/checks.json` records six targeted original-word
comparisons: queue initialization, page initialization, release, colors,
wait/refill, and query error to panic. All GPR/SIMD, RAM, ordered accesses
and overlays match. The separate readable C implements finite queue
initialization, `vm_page_init`, release and color parsing; persistent
state matches outside caller stack storage. The initial three passed
comparisons and their C result were reused while adding the color/refill
successor; no earlier increment's check was rerun.

`vm-page-consumer-state.json` retains the pre-query Frame;
`vm-page-monitor-error-state.json` retains the actual panic-call Frame.
Both carry the original paused wakeup Frame. The first free-page
checkpoint is `finite-page-free-state.json`.

```sh
"$PY" research/apfs_pageout/vm_page_build.py --artifact-root "$P" --run-root runs/apfs-vm-page
"$PY" research/apfs_pageout/vm_page_check.py --artifact-root "$P" --run-root runs/apfs-vm-page
```

For an already accepted first producer checkpoint, set
`VM_PAGE_REUSE_PRODUCER=1` to run only the new color/refill/error successor.
