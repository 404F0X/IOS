# Same-reset boot callback at 8830

The complete function occupies `[8830,8874)`, 17 original words, with no inline
table. The next function starts at `8874`. Arguments are receiver/old/new/flag.
`CMP W2,#8` at `8830` and `B.NE 8870` at `8834` select a direct return for every
new state whose low 32 bits differ from 8. This path does not read the receiver.

The actual saved input is `[0,1,0x21,0]`, SP `2000583b50`, LR `A4084`. Its full
path is `8830 -> 8834 -> 8870 -> A4084`; X0 remains zero. The subtraction leaves
4-bit NZCV `2`, preserving every other GPR/SP/SIMD field and all memory,
architecture and Device state.

`runtime_worker_boot_callback_reference(entry,args[4],return_pc,result)` is a
function-effects API for this path, with no external success service. Its
result includes value/stop/missing/width/NZCV/status/returned. The new==8 branch
strictly reports the unresolved real call at `8840 -> 95A3C`; that branch's
stack continuation and later virtual call are not supplied by this API.

The immutable same-Bus `actual-worker-code-8830.json.gz` also establishes the
remaining vector extent: buffer `[DA1F8]=D8E50`, active index `[DA200]=3`, and
the real `A406C` loop bound `[DA210]=12`. Record 3 contains `8830,receiver0`.
Records 4 through 11 are each `target0,receiver0`, so their actual vector
dispatch uses `A3F50`'s null-target return without any additional callback.
Previously executed 98530/9EC3C callbacks were not re-executed.

New C-only cached comparison:

```text
python -B research/ane_ap_notify/mmu_runtime_worker_boot_callback_check.py --target ../../ane-mmu-runtime-worker/actual-worker-code-8830.json.gz --payload ../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload --output ../../ane-mmu-runtime-worker-boot-callback
```

`Q/ane-mmu-runtime-worker-boot-callback/checks.json` is
`PASS_CACHED_SAME_RESET_BOOT_CALLBACK`: exact full Frame, all 6,418,096 RAM
bytes, architecture and Device state match the saved target. Its only accesses
are the three instruction fetches; data accesses/writes are zero. New guest
and Unicorn execution are both zero. The input, complete original words and C
result are saved before the final comparison report in the same directory.
