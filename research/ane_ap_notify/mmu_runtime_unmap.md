# Retained runtime unmap and first lazy-heap extent

`mmu_runtime_unmap.py` restores the actual `mmu_runtime_tlbi` checkpoint at
95eb4. It binds 416 additional distinct unchanged words and executes only the
new suffix. The five saved stages total 770 original instructions. Parent
execution, new RAM inputs and new architecture inputs are all zero. The parent
TLBI batch is PASS; its own physical page tables, CPU bank, explicit non-native
cache/EL1/translation profiles and unpatched patchbay remain the inputs.

## Actual production

* 95eb4 consumes the real caller's page index 0/count 1, selects context50bf20,
  takes/releases the real50a548 lock and recursively reaches the existing L3
  table. 9663c changes descriptor VA/PA f0000 from483 to2: page0 becomes invalid
  while its address bits are retained. The actual VAALE1IS operand0 is request18;
  the original DSB SY completes it. All18 retained requests are complete.
* The original wrapper returns to95024. 95050 publishes boot-context pointer
  4204 to50a580. 93510 copies the existing eight unpatched file-image patchbay
  bytes da888→d9cb0, producing aff. This preserves the parent's file-image
  provenance; a live AP-supplied stack cookie is unknown.
* 950cc observes both linker constructor ranges empty, and95128 observes the
  target range510000..510000 empty. The original94920 caller naturally reaches
  95064→4278→8734→940b4 for the first configuration allocation (size2a8).
* The method heap50a408 is NULL, so940b4 tail-calls9f4a0. Its real9f300 lazily
  constructs context50ad40, clears its metadata and publishes50ae20=50ad40 at
  9f408. The same-Bus mutex50ac70 is held with owner4 fromd9e28. The recursive
  first9f2ac→9f300 sees that owner and continues into99f98 without constructing
  another context.
* 9f388 ADR produces heap buffer d8900; 9f390 ADR d9900 and SUB produce size1000.
  The first99f98 insertion actually writes (d8900,1000) to50ad40/+8 and count1
  to50adc0. It calculates first block startd8900/spanfe0 and sentineld98e0.

## Strict next input

The final Frame is PC936a8, error1/detaild98e0, SP ea860, LR9a0e8,
X0=X3=d98e0, X2=18, X20=50ad40, X21=d8900, X22=fe0.
Word `618400f8` is **STR X1,[X3],#8**, not a read. The original99f98 caller at
9a0dc..9a0e4 requested a32-byte sentinel clear. Its first8-byte zero store lacks
writable physical backing; the failed instruction does not retire.

The exact image declaration is `__DATA,_rtk_heap`, VA d8900, size1000,
file offsetdc900. The same-Bus writable table walk resolvesd98e0 to PAd98e0;
none of the4096 buffer bytes exists in the mutable RAM overlay. The next task
must supply a sourced loader/raw-storage admission and preserve the distinction
between uninitialized storage and any explicitly selected cold file contents.
The suspended outer allocation/configuration has no returned object yet.

## Checks and recovery

`Q/ane-mmu-runtime-unmap/checks.json` reports
`PASS_RUNTIME_UNMAP_AND_FIRST_HEAP_EXTENT_BOUNDARY`. Inputs/targets were saved
before checks. Every new stage has original-word Unicorn comparison of all
GPR/SIMD/SP/PC/NZCV, complete RAM, committed write-byte ordering and architecture
history/domain. Unicorn executes the unchanged CAS word; its failed-CAS
write-hook attempt is filtered using the pre-instruction compare and actual
same-Bus value, since a failed CAS commits no store. The saved oracle records
the filtered-hook count. No TLB cache introspection is claimed.

The independent readable C algorithm covers recursive unmap, context selection,
lock writes, retained boot-context/guard publication, empty linker ranges,
lazy heap initialization/publication and first extent insertion. It matches
every non-stack RAM byte and all26 ordered non-stack writes through the strict
sentinel boundary. Stack and complete CPU state use the Unicorn comparison.
The CCMN emitter is reused verbatim from `config_native_chain.build`.

```python
import mmu_runtime_unmap as m
saved, bus, arch, frame, Native = m.restore_checkpoint(payload, artifact_root, directory)
# directory = Q/ane-mmu-runtime-unmap; stage=<saved stage name> selects a stage.
```

Commands from the repository in the existing WSL environment:

```text
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_unmap.py
# Each historical missing-code Frame was continued with --resume after binding its window.
wsl -d Codex-AppleResearch -u researcher -- /home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/mmu_runtime_unmap_check.py
```

The checker consumes saved targets and cached successful per-stage Unicorn
results; it does not execute the parent prefix. C uses
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.
