# Actual main entropy tail736CC

The structured C starts at736CC with the first entropy helper's returned byte
count and preserved caller X19..X29/SP. It publishes `count+8` at X19+0x4C using
the real736D0 eight-byte store, prepares `/chosen/cl4-entropy` (literal692C),
capacity128 and destination581A0, and directly calls the reconstructed751F0
producer. After the actual helper return it performs CMP X0,128 and follows
the real736F0 branch. Status0/stop736F4 is an internal main boundary; it is not
a function return.

## Saved evidence

`Q/sptm-main-entropy-tail` is the requested junction into G result storage.
Each case has its experiment, unchanged raw input, actual word binding and
saved original target before C execution.

| Case | New tail words | All accesses | All mutable physical bytes | Actual PAuth events | Boundary |
| --- | ---: | ---: | ---: | ---: | --- |
| missing-cl4 |750|272|72468|31|752FC→94A84 real pending |
| cl4-128 |914|355|72760|38|736F4, CMP equal |

Both publish total72 after the first64-byte random-seed. The positive input
adds a raw128-byte cl4 property through the source ADT producer. The actual
second751F0 copies128 bytes, clears its source and returns128. All stack
stores, signed LR slots, ordered VA/PA accesses/walks, PAuth events, mutable
physical RAM, and diagnostic arguments match independently computed C.
The positive defined GPRs, SP/NZCV and independently observed signed LR also
match. Other volatile GPRs and SIMD are explicitly unknown to C's next caller.

The missing case reuses the passed967-word DT producer,35-word seed header and
875-word first entropy target by CPU/read proof. It reexecutes no old guest
word. Adding cl4 changes chosen's property count before both the DT initializer
and the first entropy query. The positive prefix therefore saves new original
producer scopes under `cl4-128/prefix/new-tree-prefix/DT-target.json.gz` and
`cl4-128/prefix/first-entropy-target.json.gz`; old967/875 outputs are not
transplanted. Its unchanged early MMU/full438/copy/header words retain their
read/defined-register proofs. C recomputes source ADT and the entire ancestor
chain once on its own live Bus before this new tail.

The changed-tree producer scopes contain953 DT words and875 first-entropy
words. Their saved C stage snapshots also pass a separate offline full-stack,
ordered-access, RAM and PAuth comparison in
`cl4-128/C-cl4-v1/new-prefix-offline/checks.json`. New guest evidence totals
3492 words across both tails and these two changed-input producer scopes.
`cl4-128/copy-clear-bytes.json` records the actual copied128-byte destination
and all-zero original cl4 source. The missing diagnostic's16 escaped stack
bytes remain in the complete comparison and in `missing-cl4/escaped-stack.json`.

All physical C writes use the established `Domain.write_physical` backing and
strict callbacks; no successful helper service or target Frame/RAM enters C.
Builds use `-Wall -Wextra -Werror`. Earlier C reference files remain preserved;
missing-v2 changes only the failure CPU-validity metadata so a stopped nested
helper exports no caller-preservation mask.

## Reusable seams

`sptm_main_entropy_tail.h` exports
`vm_sptm_main_entropy_tail_reference(bus,entry,x,sp,profile8,invoke,opaque,result)`.
The Result includes `x`, `defined_mask`, `sp`, `nzcv`, `stop`, the exact pending
call, `seed_total` and the complete nested entropy Result. At the successful
internal boundary, `defined_mask` covers returned X0 and preserved X19..X29.
The action CPU separately supplies the actual signed LR. A pending nested
helper has no exported stopped CPU Frame; use pending/strict fields and the
saved original Frame for that boundary.

Checker API:

* `fixture('cl4-128', extra_edits=...)` appends caller-provided raw ADT edits.
  Callers may also extend `c['publication']['edits']` directly.
* `prepare(c,new_prefix_directory)` returns `(full,stages,parent736CC)`.
  It accepts arbitrary extra raw edits; a changed input requires a new output
  directory and receives new original producer scopes where reads change.
* `read_parent(prefix_directory)` reads the saved original-only736CC context.
* `read_return_parent(case_directory)` returns `(full,stages,parent736F4)` by
  replaying the saved tail's original reads/writes and Frame. It executes no
  guest/C code. `full` is original-only wire/context; C takes the raw `c`.
* `bind(c)` binds every actual helper/tail word to source-loader physical bytes.
* `reference(c,stages,out,continuation=None)` recomputes C's raw producers and
  invokes its next continuation before closing the existing reader/CPU.

The live continuation receives `tail_bus`, `tail_result`, `tail_callbacks`,
`tail_accesses`, `tail_signed_lr`, and `tail_frame`. The latter directly has
`x/known_mask/sp/nzcv/pc`; its positive signed LR comes from the independent
action CPU. Result `defined_mask` is the equivalent mask field and `stop` is
the equivalent PC field. `tail_known_mask`/`tail_pc` are also exposed. All
unknown volatile values remain outside that mask. The original positive
`target.json.gz` retains the full Frame, key bank and physical overlays.

Validated commands using the established WSL venv from R:

```
python -u -B research/vm_bootstrap/sptm_main_entropy_tail_check.py --reference-name C-missing-v2
python -u -B research/vm_bootstrap/sptm_main_entropy_tail_check.py --case cl4-128 --reference-name C-cl4-v1
```

The next main block starts exactly at736F4. Native resolved ADT and entropy
remain input dependencies; this positive case uses explicit raw software seeds.
