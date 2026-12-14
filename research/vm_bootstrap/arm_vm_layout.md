# Target kernel Mach-O layout on the actual software handoff Bus

`arm_vm_layout.c` restores the inlined segment discovery block of
`arm_vm_init`, starting at actual target `8150028`. The structural reference
is XNU10063.141.1 `osfmk/arm64/sptm/arm_init_sptm.c:1617..1710`; every read,
store and call PC is bound to the21G93 target10063.142.1~1 payload.

The implementation walks the supplied Mach-O load commands and executes
the separately restored `macho_query.c` comparator and section lookup. Its
query tables specify target literal addresses, output fields and access PCs;
they contain no parsed segment results. Raw output storage starts with CC.
Absent segments produce the original zero outputs through their real stores.

## Actual continuous experiment

The input ancestor is `Q/arm-vm-handoff/uncapped-copy-input.json.gz`, before
either BootArgs/SPTMArgs copying or physical-boundary production. The new
recipient adds the current firmware's original5,312-byte kernel Mach-O
header/load commands, query literals and raw layout output storage. Exact
entry GPR/SP/NZCV/SIMD and all ordered reads of the existing442-word copy and
111-word physical prefix are checked before replaying their writes. These
553 original instructions are reused without execution. The saved actual
Frame at8150028 continues directly into the new original layout block.

The independent C runs both handoff producer stages again on this recipient
initial Bus, then calls the new layout implementation. It does not install
the original producer's finished globals. Its live X23 is obtained from the
C-computed physmap_end; the original caller stores that value privately.
The rest of the layout reads actual image bytes and its own producer stores.

`Q/arm-vm-layout/layout-checks.json`: **PASS**,12,512 newly retired original
instructions;13,065 composed words including the553 reused handoff words.
All2,883 public ordered accesses,9,420 applicable RAM bytes, architecture
events and the strict status/PC/address/width match independent C. GCC uses
`-std=c11 -O2 -Wall -Wextra -Werror`.

The actual firmware supplies18 queried segment names,17 matches, and the
two queried sections `__hib_text` and `__hib_const`. Examples of the produced
unslid kernel ranges:

| Segment | Start | Size |
| --- | --- | --- |
| __TEXT | FFFFFE000700C000 | C8000 |
| __DATA_CONST | FFFFFE00079C4000 | 130000 |
| __TEXT_EXEC | FFFFFE0007FC0000 | 77C000 |
| __LAST | FFFFFE0008740000 | 4000 |
| __LASTDATA_CONST | FFFFFE0007AF4000 | 4000 |

The kernel header has the original fileset flag. The original first-stage
stop is **8150950 reading `collection_mach_headers[0]@7AD5400`,8 bytes**.
That exact old target remains available. The following producer composition
now resolves this dependency through its actual writer.

## Same-Bus real KC publication, all-member adjustment and fileset correction

`kernel_collection.c` implements actual `PE_set_kc_header@A8C8C04` and
`kernel_collection_adjust_mh_addrs@A8C8880`, including its child-header and
symbol-value adjuster. The input is the same original firmware's outer
header at7004000 and all292 actual member headers/symbol bytes. The explicit
software slide is0. `collection-adjust-producer-input.json.gz` merges those
original file-backed bytes into the earlier handoff recipient INPUT, with
byte-for-byte equality required for overlapping source ranges. It adds no
finished KC pointers, bounds or layout outputs.

Every cached KC producer, handoff producer and12,512-word layout prefix is
reused only after matching its entry CPU ABI and every ordered read against
this recipient. Their original writes are applied in order. The independent
C starts from the full earlier INPUT, recomputes setter/adjust/copy/physical
prefix/layout, and consumes its own produced globals. No finished target
output is installed as a dependency.

The original continues directly from the fault-before8150950 Frame and
executes **2,553 additional instructions**. The C implements all six actual
outer-KC segment queries, corrects PLK_TEXT_EXEC/PLK_DATA_CONST/PRELINK_DATA,
and publishes end_kern, page geometry, kernel/kext/prelink/linkedit ranges.
The now-produced segHIGHESTKC is read through its actual Bus address.

`collection-adjust-checks.json` and current `checks.json`: **PASS**.

- Layout:15,065 total new original words across the two new layout stages.
- Composition:133,596 original words,118,531 producer words reused without
  execution;23 segment matches and2 section matches.
- 37,360 public ordered accesses and489,009 applicable RAM bytes match;
  architecture, strict tuple and pending call PC/target/return match.
- Actual pending call: **8150E00→8151668 arm_vm_prot_init**, return8150E04.
  Its source argument is `__unused`; the pending defined-argument mask is0.

`C-collection` records the successful new linked C build and output.
`collection-adjust-checkpoint.json.gz` preserves the actual callee-entry
Frame. This is a real reached call boundary, not a completed protection
setup or complete `arm_vm_init` return. The alternate non-fileset path and
zero segHIGHESTKC fallback have not been exercised by this experiment.

## Preserved first missing immutable input

The first new original target retired97 words and stopped at comparator
`7FC6A8C`, reading the immutable vector lane-index constant at7FC6940/8B.
`layout-target.json.gz` preserves that strict target unchanged. The actual
16-byte constant was then added to the earlier recipient INPUT with its
target section receipt. All97 prefix words were reused through full ordered
read proof, and only the saved fault-before Frame continued. The resumed
original's terminal PC remains the outer layout caller's return; its live LR
continues to identify the interrupted comparator call.

`layout-target-with-mask.json.gz` combines that original prefix and the new
suffix. `layout-mask-suffix-target.json.gz` and the original inputs preserve
both executions separately. Neither the old handoff nor the97-word prefix
is rerun. The initial `checkpoint.json.gz` retains the actual fault-before
Frame at the old missing KC-header read; the collection checkpoint above
retains the newer state.

## Scope and continuation

The ancestor's physical numbers are explicit software function inputs;
native_boot_admission=false and physical_backing_installed=false. These
results supply executable layout algorithms and target-bound image ranges.
The original native pmap814CA60, zone1 expander80859E0 and missing native
BootArgs/DRAM inventory remain at their existing stops.

The native `arm_slide_rebase_and_sign_image` path inlines the setter and
executes chained fixups/PAC before adjustment. That full native startup is
still separate from these verified public function ABIs. The next consumer
is the actual `arm_vm_prot_init` path and its DT/protected-range dependencies.

```text
python -u -B research/vm_bootstrap/arm_vm_layout_check.py --collection adjust --reference-name C-collection
```

Inputs, source receipts, all targets, read proofs and C results are cached
under Q/arm-vm-layout. The command reuses saved originals; changed C work
uses a new `--reference-name` so previous outputs remain available.

## CPU6 continuation on the original arm_init stack

`pmap_bootstrap_arm_layout_check.py` now resumes each actor's own
`cpu-selection/arm-init/vm-entry` frame at 8150028. The retained CPU,
typed spills and SP=7E7E40 come from the timer/cpu/processor/VM chain.
This implementation lives in `pmap_bootstrap_arm_layout.inc`,
`pmap_bootstrap_arm_fileset.inc` and `pmap_bootstrap_arm_macho_query.inc`.
The shared `arm_vm_layout_queries.h` contains image-bound PCs and names.
Segment sizes and output ranges are read from the KC load commands.

| Stage | New original instructions | Ordered accesses | Applicable RAM | Stop |
| --- | ---: | ---: | ---: | --- |
| kernel-member | 12512 | 3346 | 432235 B | 8150950 |
| fileset | 2553 | 677 | 454303 B | 8151668 |
| protection | 1669 | 510 | 454460 B | 8150E04 |
| bootkc | 3547 | 848 | 454632 B | 8150F60 |

The first stage discovers 17 named segments plus the two HIB sections
and saves physmap_end=FFFFFE0042000000 at the actual SP+38 slot.
The second stage performs six outer collection lookups, publishes
16KiB page geometry and reaches the real BL to arm_vm_prot_init.
Each comparison includes GPR/Q known values, opaque origins, NZCV,
SP, architecture events, all ordered memory beats and applicable RAM.

`pmap_bootstrap_arm_collection.py` admits each actor's own saved
`kernel-collection-producer` header publication and adjustment result.
The full 21856-byte outer header/load-command region is admitted before
the six searches. The published highest address is FFFFFE000AEA0000.
These producers use the previously established zero-slide software
function input. Native loader execution and live BootArgs remain separate.

Results are under
`Q/pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection/arm-init/layout`.
Each stage retains its input, original execution, C output and checks.
Rerunning the checker skips stages with a saved passing checks.json.

The CPU6 tree inherits the explicit software memory-map properties.
TrustCache=PA3000180000/4000 is converted through the second existing
phystokv row to FFFFFE0040180000. AuxKC is present and its separate
mach_header property contains zero. The protection implementation
`pmap_bootstrap_arm_protection.inc` performs the real three property
queries and returns through PAC to 8150E04. Its protected interval is
FFFFFE0006F00000..FFFFFE000A8CC000, including the inherited PE extra range.
A nonzero AuxKC header remains an explicit stop at 81518D0.

`pmap_bootstrap_arm_bootkc.inc` consumes five original fixup-produced
name pointers at 7A64000+8*j. Each actor receives its own saved 804-node
page-fixup publications at writer A8C8498, plus the immutable source names.
It discovers five ranges totaling seven pages and publishes the cache
pointer ABEB8A8. At 8150F60 the SP is still 7E7E40. X30 retains the
signed LR FFA6FE0008150E94; the last RETAB event authenticates it to
FFFFFE0008150E94. The signature is retained in both CPU states.

The four stages add 20281 original instructions and 5381 ordered
memory beats to the existing chain. Final RAM includes 80 inherited
symbolic bytes, compared by origin. The protection and BootKC C/guest
comparisons passed before the two later diagnostic assertions were
corrected for nested DT calls and signed LR. BootKC statistics were
finished from those saved matching outputs without rerunning either actor.
