# Same-reset configuration, VM and heap continuation

`Q/ane-mmu-runtime-configuration/checks.json` records
`PASS_RESET_OWNED_CONFIGURATION_BOUNDARY`: **88,117 new original instructions,
26 saved stages, 3,052 newly bound distinct words**. The parent heap/reset
prefix executes zero times. The actual configuration constructor has returned;
its outer `83c8` initialization currently stops at **99e68 / Device MMIO read**.
The selected final boundary remains `7c14`, before the first System Thread
factory, and has not yet been reached.

## Actual state produced

The parent allocated `d9638` for the real `7b84` constructor. Original
`7bc4 -> 1cb34 -> 323c4/32e04/bc60` initializes its base and registration on
the retained reset Bus. The complete configuration constructor returns to
`7bc8`; the derived vptr is `d4150`. Its VM is the new allocation `d9528`,
published both at configuration+100 and `508718`. Entry-table/calloc/logger
allocations, fields and registrations are produced by their target callees.

The actual VM query at `967e8` translates VA38000 through this reset's own
physical tables and produces PAR `ff00000000038800`. The inherited explicit
ClassicEL1NS/closed-single-PE uncached software profiles remain the architecture
inputs. AT and maintenance use their existing implementations and actual banks.

`83c8` reads top700000 from unpatched DATA `d9cd0` (original DATA copy from
`a83d0`), subtracts linker end50c0d0, and `3b5a8` rounds inward to physical
510000..700000, length1f0000. The original VM creates alias
**2000510000..2000700000 -> PA510000..700000**. Two newly allocated tables and
124 page leaves produce **2 VMALLE1IS +124 VAALE1IS** requests; all126 complete
through original DSB SY. The retained domain contains144 completed requests.

Two separately saved missing-write Frames occur in `936a8`, called by the
real `99f98` sentinel initialization. The first reserves80000 bytes in the
runtime heap via `93db8 -> 9f2ac`; the second registers the remaining170000
bytes in the method heap, whose real context is published at `50a408=50a460`.
Both calls now return. Runtime heap count is2; method-heap objects and allocator
state come from the target instructions.

## Explicit inputs

The existing non-native CPU/MMU/cache/DAIF profiles and unpatched patchbay
remain inherited. This module adds:

* Four actual8B cold-file reads, each with an original strict snapshot:
  `32714 -> d4e90` (filed8e90, value2cf5c),
  `955f4 -> d8838` (filedc838, value50ac58),
  `8500 -> d8898` (filedc898, valued9940),
  `852c -> d88a0` (filedc8a0, value50be88).
  Each slot belongs to this image's `__DATA,__const`, with no section
  relocations or dynamic-fixup commands and no earlier same-Bus write.
  `source.json:configuration_constant_inputs` records raw bytes and actual
  vptr/ADR/index/literal provenance. The indexed callback head itself comes
  from this Bus's BSS and original registration writes.
* Two raw Normal-memory storage inputs,80000 and170000 bytes, initiallyCC.
  Admission occurs only after the original heap caller registers that exact
  extent and reaches its missing sentinel write. Every page is translated
  through the current tables and checked for Normal MAIR attributes. Existing
  bytes are preserved. `configuration_backing_inputs` records all page walks.
  The700000 upper bound is an unpatched file-template value, not a native
  physical-capacity observation. Actual allocator stores initialize the bytes.

For the first strict heap write, VA200058ffe0 walks
`f7f90=100403 -> 100000=104403 ->104b18=e000000058c643`.
AttrIdx0 selects MAIRff. Final raw storage input totals2,031,616 bytes;
readonly file input totals32 bytes.

The unknown `9e2ac` AIDR Frame remains in the original saved stage. A later
explicit `--aidr 0` supplies one uint64 architectural bank input on the existing
non-native CPU branch (`configuration_AIDR_input`,native_observation=false).
Both actual MRS instructions read that bank; their original tests/stores produce
`da416=da4f6=0`. Omission supplies no value and retains the strict read. A changed
value cannot silently replace an already declared input.

Original `9cd18/9d288/95e20` then consumes this Bus's region-node inventory and
publishes the Device alias `2e0000000 -> PA501600000`. At the current strict read,
VA2e0000040 walks `f7f80=f4403 -> f4b80=108403 ->108000=60000501600447`,
selecting AttrIdx1/MAIR00. This Device region receives no raw RAM admission.

## Checks

All26 actual stages pass original Unicorn comparison of GPR/SIMD/SP/PC/NZCV,
complete own RAM and ordered committed write bytes. Architectural events and
the complete software translation-domain state are compared. The inherited
CAS oracle's host classification read preserves its diagnostic walk counter;
it still executes the original CAS word. Repeated memset activations are
distinguished by saved SP/caller rather than stopping at the earlier call.
Passed stage rows and saved original-word oracles are reused by the checker.

The independent C model reuses `bootstrap_configuration.c`,
`method_heap_lifetime.c`, `mmu_at.c`, and the recursive mapper algorithm in
`mmu_runtime_tlbi.c`. Eight checks cover the680B configuration field prefix,
the actual first VM allocation pointer, own-table AT results and the
complete new-table projection/page inventory:32,784 bytes, two table allocations,
4,096 initialized entries, and126 completed maintenance requests. Other
constructor/heap/stack state is covered by Unicorn. Compilation uses
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.

`aidr-component-checks.json` separately covers inputs0,4,8:18 unchanged original
TST/CSET/STRB instructions execute in Unicorn, six MRS use the explicit software
architecture bank, and the independent C mask algorithm checks the complete
isolated4KiB RAM for each input. Component input and target files precede its C
comparison. This component imports no runtime Bus RAM and replays no runtime
prefix.

The separate parent-owned `Q/ane-mmu-runtime-extent/checks.json` additionally
checks the actual first new extent's sentinel/link/tag registration tail:
14 ordered non-stack writes and complete non-stack RAM through9f2e8. Its scope
is that registration tail.

`Q/ane-mmu-runtime-callbacks/heap-checks.json` adds the parent-owned independent
955bc registration model:18 ordered non-stack writes and complete6,348,464B
RAM, using its real allocator and mutex contracts.

## Resume and next input

```python
import mmu_runtime_configuration as m
saved, bus, arch, frame, native = m.restore_checkpoint(
    payload, artifact_root, directory, stage=None)
```

The checkpoint restores the same physical backing/tables, original stack,
architectural bank and Frame. Historical stages restore their own saved
`file_data_ranges`, preserving the earlier strict missing-file inputs.
Build a successor before loading its map.so; the existing dlopen library must
not be reused after rebinding words. `build(args)` clones the parent builder
and adds actual functions plus reachable compiler tails, without another Bus.

Commands used from the repository root (WSL Codex-AppleResearch, researcher):

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_configuration.py --resume --cold-file-constants --raw-runtime-heap --aidr 0
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_configuration_check.py
```

The preserved AIDR Frame is PC9e2ac,error3,detailD53900E8,SPea830,X22d9940.
Original `83c8:854c` called the static object's vptr cdbb8, slot0=9e124,
with X0=d9940,W1=1,X2=X3=0. The actual dispatch initializes peripheral
descriptor objects and reaches `MRS X8,AIDR_EL1`. The next words test maskc,
store `bool(AIDR & c)` at `da416`, repeat the read/test and store at `da4f6`.
The declared zero input continues that exact Frame. No additional AIDR reads
occur before the current Device boundary.

The final Frame is **PC99e68,error1,detail2e0000040,SPea810,LR99db8**,
X0/X19=50bed8,X8=2e0000000. Original `99d70` dispatch calls `99e60`, which reads
`LDR W10,[X8,#40]` from PA501600040 before its read/modify/write. That unknown
hardware register is the next input. `checkpoint.json.gz` preserves the pending
instruction, complete same-Bus state, the explicit AIDR bank, and the actual
Device mapping; `7c14` remains downstream.

Configuration, extent-check outputs and the initial Device/DT analysis are
preserved in `recovery-data/20261211-ane-runtime-configuration-extent.tar.gz`:
107 files, 30,946,376 bytes before compression, 2,128,064 bytes compressed.
Extract relative to Q; firmware remains an external input.
