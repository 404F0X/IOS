# Fresh pre-expansion AP lifecycle

The new cold Bus reaches `K+8732114`, an eight-byte load of `sane_size` at
`K+ab9a148`. This field has no producer in the selected component prefix and
stays absent. The result replaces the excluded late-init scheduling diagnosis
with a physically meaningful input boundary, without inheriting its expander.

`Q/ane-typed-cold/checked/checks.json` records PASS for 646 attempted original
words: CPU initialization 58, CPU-number publication 3, boot-thread/current
thread production 391, PE/DT publication 149, and the first KMEM callback 45
(including its final missing read). Unicorn compares all GPR/SP/PC/NZCV/Q,
complete persistent RAM, ordered write bytes, true software sign/auth operations
and the three TPIDR publications. At the final fault the oracle decodes the
original `LDR X11,[X8,#148]`, independently issues its exact strict memory read,
and compares the pre-commit Frame. This fault read is an explicit oracle service.
Independent readable C compares the complete CPU/thread objects, six real PE/DT
publications and the propagated missing physical-size read without zone outputs.

## Entry contracts and actual order

This is a new **LAB function-entry AP component**, using the target 21G101
kernelcache and ANE firmware. It is not a full `arm_init` startup trace. The
currently attached device's separately reported 21G93 build is not its binding.

The Bus starts empty. Admitted image inputs are the BootCpuData destination,
boot-thread destination/template, CPU0 `master_cpu` field, actual unauthenticated
publication relocation, CPU constant, and first-entry PE_state storage. A store
to absent kernel data storage admits its destination only when that actual
target store occurs; a preceding missing read still fails.

The explicit original driver fixture bytes are the pointer at `280220`, active
byte at `290096`, and sixteen destination bytes at `29e0e0`. An independent
`6a000000..6a010000` stack and an AP EL1 software QARMA IA/IB/DA profile are LAB
inputs. The pending ANE Frame is retained rather than executed early.

The target executes these established component windows in order:

1. `814f730..814f818`: inline CPU producer; `814f998..814f9a4`: actual CPU number
   store, with X8 read from the declared CPU0 image field.
2. `814f9fc..814fa50`: real template copy, boot-thread publication and
   `machine_set_current_thread`. The target writes TPIDR_EL1=`K+ac15d88`,
   TPIDR_EL0=0 and TPIDRRO_EL0=0; the CPU current-thread field is also produced.
3. `PE_init_platform(0, BootArgs)` at `8702e2c` through `8702f60`. The retained PE
   parent remains at its real next call. Actual writer `8702eb0` publishes
   `PE_state.bootArgs@7ad5568`; the inlined SecureDTInit publishes root/size/end
   and initialized state at `7ad53d8/e0/e8/f0`.
4. The real startup callback window `8730ce8..8730cf4` loads the function and
   argument, constructs modifier `2abe` and executes BLRAA. Its explicit record
   cursor selects the actual `__init_entry_set` record at `ac70c68` for
   **KMEM/FIRST zone_set_map_sizes@87320c0**. The actual authenticated fixup is
   signed with this new Bus's IA key and authenticated by the actual BLRAA.

Queued next records are **ZALLOC/FIRST zone_init@8731ac0** (`ac70cb0`) and
**ZALLOC/THIRD kalloc_init@872d778** (`ac6fe58`). They are not entered after the
KMEM callback faults. No sorted startup cursor or prior callback completion is
invented. Complete target function words for all three are retained in the new
map; its unexecuted `zone_init` LDUMAX at `8731c1c` remains unsupported.

## Physical input boundary

The LAB BootArgs exposes only Video=0, a NUL empty command line and the actual
j717ap DT pointer/length. Physical/virtual base, memory size and top-of-kernel
fields are absent. The DT's 299284 bytes retain all property contents; only the
existing 86 property-length bit31 flags are projected for runtime serialization.
The target parser reads the empty command line and takes the actual default
zone-sizing branch. Its first physical-size load faults at `8732114`.

Public `osfmk/arm64/sptm/arm_init_sptm.c:1744` gives the upstream dependency:
`sane_size = mem_size - (avail_start - gPhysBase)`. Those physical/VM producers
have not run on this Bus. No physical size or old 4MiB memory domain is imported.
The zone-map outputs `79d3b80` and `ac1be10`, permanent-zone expander `ab61020`
and ticket `ab61080` all remain absent. The pending typed request needs this
physical bootstrap before its KMEM→ZALLOC lifecycle can advance.

## Files and resumption

`typed_cold_build.py` emits 2222 original target words in 18 complete functions
and the map implementation. Existing inventory/seed maps are reused as code
only. `typed_cold.py` creates/runs the fresh component; `typed_cold_check.py` and
`typed_cold.c` implement the one new comparison. No old checkpoint is an input.

`Q/ane-typed-cold/continued/checkpoint.json.gz` stores the active Frame, own
369022-byte sparse RAM, architecture state, PE/AP parent Frames and pending ANE
Frame; `effects.json.gz` stores the small ordered access record. The checkpoint
is 67525 compressed bytes. `result.json` records the exact boundary and inputs.

`restore(checkpoint,kernel,payload,artifact_root,target_maps)` in `typed_cold.py`
returns `(saved,bus,abi,arch,maps,image,frame)` without target execution. It
accepts this new lifecycle's checkpoint, restores its fault, and requires an
actual upstream producer before a caller chooses to retry the missing load.
