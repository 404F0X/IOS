# Actual AVAILABLE ownership handoff and its loader boundary

The actual AVAILABLE-to-XNU handoff is **75cc8**, not the earlier
kind33-to5 request by itself. The target's75d38/40/44 produce the actual
name `AVAILABLE`, old kind0 and new kind11;75d48 calls884c8. That function
looks up the existing40-byte named descriptor and tail-calls87b68 with
its physical start and page count. The actual conditional type store is
**87c60**, after87c50/54/58 check the current kind. Kind11 is accepted by
XNU's existing `sptm_frame_is_last_mapping` kind mask003000007901e880.
The version-matched public `vm_resident.c:4116..4118` expects
`sptm_get_frame_type(paddr)==XNU_DEFAULT` when preparing a VM page for
release. The actual startup handoff binds this AVAILABLE conversion to11.

75cc8 first checks **flags+a53f8 bit14**, then publishes bit15 with its
real release RMW before scanning metadata below the aligned firstAvail.
The actual bit14 writer is **7633c**. Its callback76300 first requests
`TXM-rx`, old kind33, new kind5 through884c8, and reaches7633c only after
the whole metadata/map transition returns. The existing actual selector
8efc8 maps request100000001 (class1/index1) to slot5b938/callback76300;
the new case enters that callback under an explicit local call ABI.

The missing TXM-rx descriptor has a real earlier producer inside73638:

* **73e18..73e28** pass the actual name `TXM-rx` and required=1 to72858.
* After that required loader property returns,73e30 reads its physical
  start/length.73e3c..44 compute ceil(length/16384).
* **73e60** publishes descriptor count+1;73e74 stores the name,
  **73e7c** stores kind33,73e80/84 store physical start/page count,
  and73e8c stores flags41.

`page_ownership.py` reuses the existing complete instruction executor
and restores the accepted `sptm-shared-export/20261210T091840.862618Z`
RAM, frame, stack banks, PAC and ordered-memory context. The new case
executes three local entry branches on that same physical domain:

1. **75cc8→94a44**: actual flags17b lack bit14; X0 names the real
   diagnostic `TXM not yet fixed up`.
2. **76300→884c8→94a84**: the actual three descriptors are searched;
   none is TXM-rx. The real diagnostic is `Unable to find requested range`.
3. **73e18→72858→726a0→94a44**: execute the actual earliest descriptor
   producer prefix. The existing chosen/memory-map node lacks required
   **TXM-rx**, so the real property query returnsffffffff and constructs
   `%s: error %d looking up image region '%s'`, with name TXM-rx.

The third branch is an explicitly staged entry inside73638, using the
saved stack as local call storage. It reaches the missing loader input
before it consumes any earlier73638 range locals or caller return PAC.
The case does not turn this local prefix into a completed boot handoff.

All three branches preserve flags17b, the complete256-row metadata
table, AVAILABLE kind0 and PA8001b4000's16 zero bytes at
fffffff0271806d0. Their target stores are real nested call/PAC stack
stores. The prior XNU ownership4/panic872d078, original pending
page-wait Frame and original wakeup Frame remain in the retained
VM checkpoint and are linked from each new continuation. No physical
inventory, type, flag or query output is introduced as a new RAM input.

`runs/apfs-page-ownership/checks.json` records one new case with three
branches:12,124 and1124 executed instructions respectively.
Unicorn executes the unchanged original words; complete GPR/SIMD/SP/PC/
NZCV, RAM and ordered access bytes match. The independent readable C
compares the semantic diagnostics and all persistent RAM; its loader
query independently parses the existing Apple DT node. The first two
accepted comparisons were reused when adding the third producer branch.
Previously accepted VM/metadata/page checks were not rerun.

The next input is the real loader's **chosen/memory-map/TXM-rx**16-byte
physical-start/length property, plus the earlier boot ranges required
to reach73e18 continuously. After its real kind33 descriptor producer,
76300 must complete the actual map/retype and bit14 publication before
75cc8 can execute AVAILABLE0→11. The current VM ownership4/panic remains
the actual consumer result until that boot chain is produced.

Checkpoints (each includes `continued.ram.bin`):

* `runs/apfs-page-ownership/handoff-requires-real-txm-handshake/continued.json`
* `runs/apfs-page-ownership/actual-txm-handshake-missing-loader-descriptor/continued.json`
* `runs/apfs-page-ownership/actual-txm-descriptor-producer-loader-boundary/continued.json`

```sh
"$PY" research/apfs_pageout/page_ownership_check.py --artifact-root "$P"
```

`--reuse-branches` retains the first two accepted comparisons and executes
only the added loader-producer branch while extending that two-branch case.
