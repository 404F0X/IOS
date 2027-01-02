# Actual BootArgs/SPTMArgs handoff and arm_vm_init physical prefix

`vm_arm_vm_handoff_reference` implements two actual target interiors on one
PC-aware Bus. This is a new software component ABI: numeric physical fields,
argument carriers and public libsptm rows are explicit caller inputs. No
physical memory/domain is installed, native boot is not admitted, and the old
4MiB PCIe-overlapping LAB RAM/checkpoints are not imported. The original
`arm_vm_support.require_boot_input` native gate is unchanged.

## Target stages and ABI

1. `814F6D8..814F730`: X20=raw BootArgs source, X21=raw SPTMArgs source,
   explicit writable SP. The real calls copy exactly480 and188 bytes using
   actual memcpy7FC0A50. STR814F6F4 publishes BootArgs79D89E8 through7A65650;
   STR814F714 publishes SPTMArgs79D8E68 through7AD54B0. LDR814F724 reads the
   copied SPTMArgs+18, and STR814F72C writes first_avail_phys79D8948.
   The additional SPTMArgs+C8 publication at814F720 is retained.
2. `814FEDC..8150028`: X0=memory_size cap, X1=the produced BootArgs copy.
   Actual prologue and the full physical-boundary prefix execute, including
   the genuine8726C8C libsptm_phystokv row search. The boundary is before
   actual KC layout discovery8150028; the function has not returned.

Profile7 declares serialized software execution, inactive PAuth and opaque
caller returns. Original instructions execute on Unicorn ARM64 MAX/CPU3;
PACIBSP/returns use the existing explicit opaque-return ABI. This prefix has
no MRS/MSR or architecture-success service. Unknown callees retain real
pending metadata; missing accesses retain actual PC/address/width.

Public correspondence is XNU10063.141.1
`osfmk/arm64/sptm/arm_init_sptm.c:604..631,1522..1609`.
Actual PCs/offsets/encoding come from the21G93 kernelcache source receipt.

## Produced fields

- 814FF08/10: gVirtBase7A64CA0 /gPhysBase7A93B30.
- 814FF30/38: rounded mem_sizeAB9BFB0 /gPhysSize7A93B38.
- 814FF5C: optional cap updates mem_size; gPhysSize keeps its uncapped value.
- 814FF4C/6C: mem_actualAB8EDF8 /max_mem_actualABA1328.
- 814FF90/98/FFA0: physmap_base7A65690 /physmap_end7A9AA38 /
  static_memory_end7A64C90.
- 814FFC4: avail_start79D90E8 from produced first_avail_phys.
- 814FFD4/FFF4: cpu_ttep79D90F8 /cpu_tte79D9100.
- 8150008/10/1C/24: avail_end79D9108, vm_first_phys7A64C70,
  vm_last_phys7A64C78, real_avail_end79D9110.

libsptm translation consumes explicit ready/count-pointer/rows-pointer inputs
at7AD6468/70/78 and the real24-byte rows. It tests base, page-count upper
bound and nonzero VA sum, and performs the genuine stack output store only
on success. The outer function selects root VA0 when libsptm returns an error.
No callee returns a supplied translation.

## New inputs and checks

Caller-owned BootArgs and SPTMArgs are raw structures at9A00000/9A01000;
independent stack9B00000..9B08000, incoming SP9B07F00. Outputs start as raw CC.
The software numeric PA base is3000000000; no bytes of memory at that PA are
mapped. Boot memSize20001234 rounds to20000000. memSizeActual28000000 is
separate. SPTM first_avail_phys=base+200000, root_pa=base+48000,
physmap range=kernel+40000000..kernel+42000000.

The two supplied public rows exercise a base-above-root skip and an actual
covering-row translation. Cap10000000 executes the real cap branch. A strict
case removes only row1's4-byte page count; another changes row1's base so
no row covers the root, exercising the real libsptm error4/outer VA0 path.
These software inputs make no installed-capacity or native-page claim.

`Q/arm-vm-handoff/checks.json`: PASS_SOFTWARE_ARM_VM_HANDOFF.

| Case | Composed original words | New words | Ordered applicable accesses | RAM bytes | Stop |
|---|---:|---:|---:|---:|---|
|uncapped|553|553|442|3325|8150028|
|capped|558|116|443|3325|8150028|
|missing-public-row-size|525|83|433|3321|8726CD8, read9A03028/4B|
|root-outside-public-rows|547|105|440|3325|8150028, root VA0|

Total new original instructions857. The identical442-word copy prefix runs
once; all actual reads, including private spills, are proved against each
recipient input while applying actual writes in order. Every recipient C
run starts from its own original INPUT and recomputes both producers.
No completed original RAM is installed as C input. All applicable ordered
read/write8B beats, complete nonprivate RAM, architecture events, strict
boundaries and successful-stage X0 values match. Only the declared independent
private stack is excluded from the persistent-state comparison.

## Integration and artifacts

`arm_vm_handoff_check.bind(k)` returns `(words,decoded,source_receipt)`;
`Result` matches arm_vm_handoff.h. `abi(c,entry)` gives either target stage's
complete declared function ABI; `inputs()` supplies the new raw software
inputs. C links as a standalone compilation unit with no successful services.

Actual target checkpoints ready for the layout consumer:

- `Q/arm-vm-handoff/uncapped-checkpoint.json.gz`
- `Q/arm-vm-handoff/capped-checkpoint.json.gz`
- `Q/arm-vm-handoff/root-outside-public-rows-checkpoint.json.gz`

Each includes `entry=8150028`, complete target Frame x/SP/NZCV/Q, complete
blocks, architecture and native_boot_admission=false. The Frame's SP is the
actual local arm_vm_init SP after itsC0-byte prologue. The retained stage
seam declares a fresh arm_vm_init function ABI on the handoff-produced Bus;
full intervening arm_init initialization is not claimed.

`experiment.json` predates all execution. `source.json` retains target words
and function boundaries. Per-case `*-copy-input/target` and
`*-physical-prefix-input/target.json.gz` preserve raw inputs/original results;
original targets are saved before C. `*-copy-read-proof.json` records prefix
reuse. `C/` retains the initial run; `C-frame-fixed/` includes corrected private
prologue saves. `C-value-fixed/` is the final C result, correcting partial-stage
X0 summaries and explicitly checking them. Original targets were not rerun.

From R, using the existing WSL venv:

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/arm_vm_handoff_check.py --reference-name C-value-fixed
```

KC layout discovery, protection/DT handling and native pmap/physical inventory
remain subsequent stages. This producer does not claim native admission or
supply sane_size/max_mem, which belong after those actual predecessors.

