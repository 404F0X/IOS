# Early VM initialization on the ANE Bus

`initializer_registry_vm.py` restores the accepted ANE allocator checkpoint
at `K+80859e0`, with its own AP thread, SMR sequence, QARMA LAB context and
RAM. It reuses target instruction maps, never the VM experiment's RAM or
PAC tokens. The original permanent-allocator Frame remains suspended.

The explicit startup-function ABI uses a separate 64 KiB stack at
`6f000000`. Three early-page arrays come from this target's initial image;
actual target stores admit missing static destination storage. Runtime
reads remain strict. The two real block invoke fixups used by `vm_map_init`
are resolved with the existing ANE IA context and full-field modifiers.

New execution:

- `vm_map_steal_memory@873539c` executes all 365 instructions through its
  authenticated return. Its own target writers publish three static page
  ranges, metadata bounds and the bitmap allocator.
- `vm_map_init@8735094` executes another 405 instructions, creates zone15
  and enters zone16's real setup callback.
- `80cc078` stops reading absent `topology_info.max_cpu_id@K+7a65240`.
  Zone16's callback has not returned. Early cramming and the original
  permanent allocator have not resumed.

The public dependency is `osfmk/vm/vm_map.c:1180`: the callback reserves
`32 * (ml_early_cpu_max_number() + 1)` elements. The matching public
`osfmk/arm64/machine_routines.c:1062` updates the topology maximum. Its
target full producer is `815b764..815c568`; actual `815b984` writes the
maximum. Connecting it requires the target PE BootArgs/DT path and its
SPTM CPU-registration call. A CPU0-only default is not installed here.

`initializer_registry_vm_check.py` executes only these new 770 original
instructions in Unicorn. It compares all GPR/SIMD/SP/PC/NZCV, the complete
own ANE RAM and ordered write bytes, using the accepted explicit LAB PAC
algorithm. Result: PASS. Preemption remains1, SMR sequence remains2 and
the paused allocator Frame is unchanged.

Results are under the generated-results root in
`ane-initializer-registry-vm/`, with the active compressed checkpoint and
comparison in `continued/`. Restoring a compressed checkpoint does not
reexecute the seed/DRBG path. The earlier 277092-instruction seed check
was not repeated.
