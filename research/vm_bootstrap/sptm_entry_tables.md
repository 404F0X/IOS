# SPTM physical entry table producer

`vm_sptm_entry_tables_reference` covers actual linked `S+6B0D0..S+6B370`
and stops before `S+6B374` (`DSB ISH`). `S=0xFFFFFFF027000000` is the
disassembly coordinate. `image_load_base` is the physical placement of linked
`S+4000`, the SPTM Mach-O minimum; every callback PC is
`image_load_base + linked_offset - 4000`. ADRP targets use the actual executing
PC page. This is the initial entry table producer preceding the separate
88770 main mapping producer.

The fixed C API accepts the Bus, image load base and three raw scalar values
loaded from BootArgs: virt_base, phys_base and mem_size. The caller executes
the BootArgs loads and owns original firmware bytes/raw physical backing.
The function reads no guest memory and supplies no CPU/callee service.

Result fields, in order, are thirteen `mapper_word` fields
`stop,missing,width,reads,writes,virt_base,phys_base,mem_size,root0,root1,alignment_delta,identity_base,exit_nzcv`,
then `unsigned status`. Status0 is the internal boundary, status2 is an
eight-byte Bus write fault, and a NULL result pointer returns4. A fault keeps
all preceding writes, the precise relocated store PC, failing address/width
and count of completed stores. No original Frame or target RAM is an input.
`exit_nzcv` is produced by the final actual SUBS arithmetic on a successful
exit; it lets the next C stage receive independently computed flags. This
added field requires rebuilding historical C libraries before further calls.

The structured algorithm follows the target's order:

1. ADRP derives root0 at linked S+10000 and root1 at S+AC000. `6B0E8`
   performs8192 separate eight-byte zero stores over root0's four16KiB pages.
   This scope does not clear root1.
2. `delta=((phys+2000000)&FFFFFFFFFE000000)-phys` uses uint64 arithmetic;
   virt/phys increase by delta and size decreases by delta. An already aligned
   phys advances by a full32MiB. Result base/size fields preserve these adjusted
   values, rather than the later loop cursor values.
3. The identity base is ADRP's linked S+68000. Actual stores at `6B1A4`,
   `6B1EC` and `6B25C` produce the L1/L2 links and two16KiB identity leaves.
   A32MiB boundary crossing follows the actual second-L3-table loop.
4. `size>>25` highVA blocks use stores `6B2DC/6B34C`, advancing one L2 table
   for every crossed64GiB window. Leaves use physical mask FFFFFE000000 and
   attributes601. All table pointers use the target's FFFFFFFFF000 mask.

Both leaf-store loops are post-tested, with uint64 wrapping counters and
signed-CMP CSEL minima. A zero highVA block count enters its first store and
underflows its counter, exactly as the target; finite caller backing produces
the first real Bus fault. No invented zero-count success or backing bytes are
provided. Root1's untouched bytes remain original image/caller storage.

Root's independent physical-entry checker owns the new experiment, original
execution, source receipt, public ordered stores and table-byte comparison.
This module performs none of OSLAR/DAIF/CURRENTEL/SPRR/TTBR/SCTLR operations;
its boundary precedes the first DSB in that continuation.

## Physical original execution and independent results

`sptm_entry_tables_check.py` now starts at the actual source-loader physical
placement of LC_UNIXTHREAD entry linked68388. Its real branch enters6B000.
Unicorn ARM64_MAX executes OSLAR, DAIF, VBAR and CURRENTEL instructions in an
explicit EL1/MMU-off software CPU. Every instruction is fetched from the new
loader's SPTM bytes and checked against that physical backing. The checker
stops before6B374 DSB; it supplies no SPRR bank or completed MMU transition.

Only32 bytes of BootArgs are known in the normal function-input cases:
revision2/version0 and the three memory fields. The field values come from
actually executing the first three assignments in the pinned public
`HV._write_boot_args`. The heap/RAM and revision/version are explicit software
inputs. The argument storage is separate reserved analysis storage at the
software RAM end, not the unfinished loader's BootArgs allocation. All later
BootArgs bytes remain unknown; the loader final DT and handoff are unpublished.

The C reference starts independently from the raw source-loader files and
those memory fields. It covers only6B0D0..6B374 table production. Earlier
system-register instructions are executed by Unicorn; C does not claim their
architectural semantics. In the unknown-CPU case, the emulator is only a
private carrier and stops before the first system-register operation; its
register values are not captured native CPU values.

`Q/sptm-entry-tables/checks.json` is `PASS_PHYSICAL_SPTM_ENTRY_TABLES`:

| New case | Executed original words | Result |
| --- | ---: | --- |
| aligned heap3000000000 / RAM end3010000000 |24791|8204 table stores and131072 table bytes equal C |
| heap3001910000 / same RAM end |24841|8205 stores; two identity pages cross a32MiB boundary |
| unknown native CPU |1|stops at6B000 OSLAR before its execution |
| unknown BootArgs mem_size |25|stops at6B098's actual eight-byte read |
| revision3, unknown debug pointer |8|stops at6B01C's actual BootArgs+480 read |

Total49666 new original words. Both normal cases produce an adjusted physical
base3002000000, virtual baseFFFFFE0012000000 and224MiB size. A separate
descriptor walker follows the actual C-produced L1/L2/L3 bytes:41 walks per
case cover the two identity pages, original entry code, every nonempty
source-backed loader row's start/tail, and the adjacent invalid identity pages.
The complete original table bytes equal C, so these are the same descriptors.
These walks do not enable the CPU MMU or assign Apple permission semantics.

Original targets were saved before C. Subsequent C comparison reused those
targets; earlier passing original guest scopes were not executed again. The
next actual instruction is6B374 DSB. Static words6B378/6B37C set X30 to the
relocated73638 main entry before the later address adjustment/RET; that
continuation has not yet executed in this physical domain.

```sh
python -u -B research/vm_bootstrap/sptm_entry_tables_check.py --targets-only
python -u -B research/vm_bootstrap/sptm_entry_tables_check.py
```
