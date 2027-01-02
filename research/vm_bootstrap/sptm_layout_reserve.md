# Live SPTM layout inventory into actual table reservation

`sptm_boot_layout_reserve.c` implements the active88770 caller's88F14..89028
reservation loops. It invokes the reconstructed87DE4 table allocator on the
same Bus and consumes the inventory producer's actual CPU/metadata/root
state. There is no caller register or root installation between the stages.
The output keeps the outer frame active. The C includes the later2048-page
protected-window loop; the current raw recipient stops earlier as below.

The original starts at its own saved88F14 checkpoint (49068 retired words).
Independent C recomputes the raw MMU/full438/layout/workspace/allocation/
inventory lineage, then calls this continuation. The table helper receives
the real caller registers, BL return address, active SP and profile8 PAuth.
Its own allocator/VA-to-PA/metadata private frames and signed LR are retained.

`Q/sptm-layout-reserve/C-v1/checks.json` passes:

- 3642 newly retired original words; total52710, earlier49068 reused;
- 300187 ordered accesses,674 true PAuth actions,4094 DC ZVA;
- all639996 mutable physical bytes, VA/PA paths, key banks, known CPU and
  private stacks match;
- five reserve calls entered, four descriptor-page reservations completed;
- the fifth call commits pool1_used=1 and metadata.kind=9 before zeroing;
- strict stop at6BAC0, first8B Bus store beat at VAFFFFFE0010100000;
- protected-window pages reached0; enclosing88770 has not returned.

## Actual MMU dependency

The saved original CPU first raises `UC_ERR_EXCEPTION` on the actual
`STP Q0,Q0,[X0]` atFFFFFE00186EFAC0. Reconstructing its Reader from the
original parent, raw declaration and logged writes identifies the missing
translation, with842 logged reads matching:

| Item | Saved original value |
| --- | --- |
| TTBR1 |3008730000 |
| L1 slot / descriptor |3008733F00 /3008734003 |
| L2 table |3008734000 |
| Target L2 index / slot |8 /3008734040 |
| Target L2 descriptor |0 |
| Walker result |PA=None at L2 |
| Fault instruction PA / bytes |30086EFAC0 /000000AD |

The faulting code still has its original bytes and a valid executable
translation. The missing producer is the mapping for the target32MiB VA
interval. The original data-abort file is retained. The final strict record
exposes the unretired store's earliest8B mapper Bus beat after the same
recipient's TTBR walk fails. It uses the original before-frame and retains
all committed writes; no destination backing or mapping is added.

Evidence: `Q/sptm-layout-reserve/{target.json.gz,MMU-main-Unicorn-failure.json.gz,
mmu-boundary.json}`; upstream original `Q/sptm-main-fixups/target-live-v2.json.gz`
and `Q/sptm-entry-mmu/community-shadow-target.json.gz`.

## Harness recovery and scope

The initial new-scope attempt exposed a memory-hook annotation error at
LDADDH87F90: the write callback was annotated at VA+2 after its read callback.
Both callbacks use the same effective address. The complete saved before
frame, Reader and50620 retired words were retained; its unretired read
annotation was removed before resuming that instruction. The later actual
CPU abort was captured separately. To expose that abort as a rich strict
snapshot,2090 words from the failed new scope were repeated; this count is
reported explicitly. No passed49068-word ancestor scope was reexecuted.
Both failed original records and the independent C record are preserved.

The raw fixture remains an explicitly declared function ABI. Its synthetic
pool1 page is outside the ancestor's existing mapping. Native BootArgs,
runtime ADT, final loader top and native vendor semantics retain their
upstream dependencies. The implementation of later loops is available;
verification reaches the recorded store boundary.

```text
python -u -B research/vm_bootstrap/sptm_layout_reserve_check.py
```

The command reuses saved original/C outputs. A changed C implementation
requires a fresh `--reference-name`; a changed raw fixture requires a new
G-backed result directory.
