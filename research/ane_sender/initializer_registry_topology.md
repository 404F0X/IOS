# Own-ANE PE / device-tree / CPU-topology prelude

The new result is
`Q/ane-initializer-registry-topology/genter/checkpoint.json.gz`, with comparison
`Q/ane-initializer-registry-topology/checked/checks.json` (**PASS**, 22162 new
original instructions). Q is `apple-research-generated/20261210`.

The source is the own-ANE `ane-initializer-registry-vm/continued` checkpoint.
The old 770-word VM and 277k-word seed checks are inputs, not replayed cases.
No VM-line RAM, architectural bank, PAC token or initializer result is imported.

## Actual new execution

1. Full target `PE_init_platform` entry `K+8702e2c` is called with an explicit
   LAB BootArgs address. Its real `8702eb0` store publishes
   `PE_state.bootArgs@7ad5568`. Its actual `8702eb8/2ec0` stores publish DT
   pointer/length into `PE_state`, then `8702f38/2f40/2f4c/2f5c` inline
   `SecureDTInit`, publishing DTRootNode/DTSize/DTEnd/DTInitialized at
   `7ad53d8/3e0/3e8/3f0`. The PE parent is paused at its real next BL,
   `8702f60 -> pe_identify_machine@87021cc`; its full Frame and signed prologue
   stack remain live.
2. The complete 897-word `ml_parse_cpu_topology@815b764..815c568` body and its
   actual DT/argument/string dependencies are executable in the new bound map.
   A separate explicit topology function-entry ABI uses that same Bus and an
   independent part of the LAB stack. This is not an implicit return from the
   paused PE invocation or a claim that enclosing arm_init has run.
3. Actual DT lookup/iteration/property reads produce CPU0's topology row and
   first cluster. Actual `815b970` increments num_cpus, `815b984` writes
   max_cpu_id=0, and the physical ID comes from the first original DT CPU's
   `reg=0`. Only one CPU has been processed before the first SPTM registration.
4. Actual `815b890 -> 8727460` selects `sptm_register_cpu`, sets X16=14 and
   branches to `__TEXT_BOOT_EXEC@a8c8cc4`. The real trampoline prologue calls
   `7fc5358`, reads this ANE lifecycle's TPIDR_EL1 and increments its retained
   thread preemption counter to 2. It stops at **7fc537c**, word **d53ef80e**,
   `MRS X14,S3_6_C15_C8_0`. No value is supplied for that architecture read.

The pinned m1n1 source already retained in
`research/sptm_startup_memory/gxf_control_sources.json` identifies this register
as GXF_STATUS_EL1 (sys_reg(3,6,15,8,0)), GUARDED bit0. Its finite HV read returns
the selected CPU's guarded-state bit (`counter_setup_sources.json`). This ANE
architectural checkpoint has no declared GXF world/bank context. The next
`CMP/B.NE` and eventual actual `GENTER #0@a8c8cdc` remain pending in this checkpoint. The pinned m1n1 value `0x1420` is its HVC dispatch base. No
SPTM registration success, topology return, VM continuation or ANE allocation
completion has been substituted for those effects.

## Explicit input ABI

- LAB BootArgs at `6e020000`, size0x480: empty command line, video0 and other
  bytes0; only `deviceTreeP@+60` and length@+68 refer to the input DT. These
  zeros do not describe device RAM or its physical allocation.
- Actual j717ap DT from `P/firmware/DeviceTree.j717ap.im4p.payload`, 299284B.
  The m1n1 ADT parse/build length convention clears 86 property-header bit31
  markers. All property contents and all **10 CPU nodes** remain. Raw/runtime
  DT hashes and every header adjustment are in the fixture receipt.
- Independent LAB stack `6e000000..6e010000`; PE uses its upper end and topology
  its middle. DT storage is `6e100000`, independent of the monitor's RAM domain.
- Only absent bytes of the explicitly named cold PE/topology statics and their
  real statically rebased CPU/cluster arrays are admitted from this kernel
  image. Existing lifecycle bytes are retained. This is the component's cold
  producer-entry contract, not a populated topology output fixture.

## Check and restore interfaces

`initializer_registry_topology_build.py` binds 2326 words in 17 complete
functions, including the full special boot trampoline through RETAB. The
trampoline has no member LC_FUNCTION_STARTS; its separate explicit range is
`a8c8cc4..a8c8cf8`, with original unknown-to-Capstone word `00201420` bound as
GENTER. Architecture absence remains strict. New private ISA handling covers
SXTB, signed byte/half loads with writeback, and the all-ones MOVI.

`prepare_topology(kernel,payload,artifact_root,checkpoint,target_maps)` returns
`(saved,bus,abi,arch,maps,image,fixture)`. With the final checkpoint it restores
all saved bytes and architecture, admits no new fixture and runs zero target
instructions. Load its active Frame with the existing `load_frame(abi,saved)`.
Use the three accepted map directories plus this new `.../topology/map`.

The one new original-word check covers the PE prefix and the incremental
topology continuations (`first`, `continued`, `genter`), comparing all GPR/SIMD,
SP/PC/NZCV, full own persistent RAM, and ordered target write bytes. Independent
readable C verifies the six PE/DT publication fields and parses all original
DT CPU nodes/first physical ID. The exact `815b984` write is required by the
check. Both paused PE and VM Frames are compared and retained. The saved VM
metadata still contains its paused permanent-allocator Frame.
