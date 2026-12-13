# Live layout: region merge, real qsort and next phase

These components extend the source-workspace layout recipient from its saved
`89094` checkpoint. The original resumes its own CPU, keys and memory; C
recomputes its raw lineage and passes its own live Bus and state between
implementations. The parent uses an explicit layout function ABI and serial
Normal-RAM maintenance policy. Actual-main caller continuity and native boot
admission remain false in every result.

| New continuation | New original words | Total scope words | Accesses | Mutable RAM | PAuth | Result |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `89094 BL88618` | 88 | 295186 | 645180 | 902376 B | 4976 | Actual `886A8` tail call to `6D014` |
| Genuine small qsort | 341 | 295527 | 645334 | 902388 B | 4983 | Real return to `89098`; 3 comparisons, 2 swaps |
| `89098` phase publication | 169 | 295696 | 645386 | 902388 B | 4990 | Phase `0x173`, required-property diagnostic `72904→94A44` |

Evidence lives in the G-backed Q directories `sptm-layout-regions/C-v1`,
`sptm-layout-real-sort/C-v1` and `sptm-layout-switch/C-v2`. Each checks the
complete mutable RAM including helper stacks, ordered accesses, VA/PA walks,
real PAuth/key banks, strict/pending state and every exported known CPU field.
The phase check also compares the real diagnostic invocation and argument.
Passed original ancestors execute zero additional words.

`sptm_boot_layout_regions.c` performs actual `89094 BL88618` on the live outer
frame. The region implementation executes PACIA(X16,X17), AUTIBSP and the
genuine qsort tail call. `sptm_boot_layout_sort.c` consumes that precise pending
boundary, passing state directly to `sptm_qsort.c`; profile8 never delegates to
the older profile7 semantic sort. Rows and comparator pointers come from this
recipient's own producers. The comparator's three BLRAA instructions execute
on its own PAuth domain.

The post-sort continuation uses `sptm_boot_switch.c`. It commits the real
release-atomic phase update under a separately declared serial software
domain, then queries the unchanged BootKC-rs-only source-workspace node.
That node lacks SPTM-ro. The diagnostic retains the active property helper's
actual private frame and partial CPU outputs; it does not fabricate an outer
epilogue or add properties after execution. Independent ABI cases cover all
three RO pointers and proceed to the still-unknown `89384 DSB ISHST` boundary.

Two original runner compilation failures and one ctypes state-type adapter
failure remain saved. The qsort summary initially omitted action23 BLRAA from
its PAuth count: saved reports are corrected offline from 4980 to 4983, with
the previous reports and correction record retained. No original or C run is
repeated for that reporting correction.

Standalone real qsort covers count0, count3, unknown BLRAA and count8 pending
median (664 words); the separately implemented median closure covers six
cases (553 words). Large-array partitioning is the next independent task.

Loader data is a separate pending bridge. Fixed m1n1 publishes revision2
BootArgs of 736 bytes; this SPTM copies `0x488` (1160) bytes. The software late
loader computes top `0x3009080000`, whereas the older full-main control used
RAMend `0x3010000000`. Source CL4 entropy is 192 bytes; the iPad consumer tested
so far requires 128. Native runtime ADT, inherited host BootArgs and runtime
blobs remain missing. These differences must be consumed or stopped on their
actual boundaries before claiming a continuous loader-to-main execution.
