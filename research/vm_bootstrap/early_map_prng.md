# Early boolean-generator producer

Hypothesis before execution: the actual early_random producer can consume a
separately declared software boot-entropy object and one explicit nonce on
the retained pre-zone Bus. Its real DRBG then supplies random_bool_init,
whose own writes and KISS refill can supply the allocator's random-bit call.
Expected: real seed/state/lock publication followed by real cache consumption,
or the precise first unavailable entropy/CPU/PAC/lock dependency.

Native prng_ready/DRBG/BootArgs inputs stay strict. Software inputs must enter
the earlier Args publisher, not the boolean generator or allocator cache.
The software IA profile uses the existing AP LAB QARMA5/VA48 keys. Caller
return PAC remains the existing opaque function-return ABI. No other Bus is
an input. Each new target is saved before its C comparison.

## Result and scope

`Q/vm-early-map-prng/checks.json`: PASS,152522 unique new original words.
No previously accepted scope was rerun. The early ancestor is the preserved
`vm-early-map-allocate/seed-input.json.gz`, not the later held allocator.

|New original scope|Words|Result|
|---|---:|---|
|Actual saved seed-init fault, cold prng_ready declaration|6|8138CA0 needs erandom.generate@AB2F6B0/8B|
|Actual arm_init Args-copy/publisher slice814F6F8..718|122|Own Args destination and slot published|
|Actual early_random prefix|75|BTI software CPU/profile boundary7FC021C retained|
|Same live Frame, explicit BTI-disabled LAB continuation|110306|SHA256, DRBG init/generate/update complete; one nonce consumed|
|Complete random_bool_init8138C34|41622|Real16B seed plus carry/lock/type initialized|
|Real random_bool_gen_bits8138D14, first call|233|KISS refills two words, returnsE3|
|Same state, second call|158|Consumes remaining cache, returns8E|

The software input is entropy bytes01..40 in an independent0x188B Args
source, plus one nonce123456789ABC at8138544. The original publisher copies
that Args, PE_get_random_seed consumes and clears its entropy, and actual
SHA256/HMAC guest words derive the DRBG. The callback table is written by
the original PACIA instructions using the explicit existing APIA profile.
The actual DRBG then writes the16B boolean-generator seed. No seed/cache
bytes or allocator random return are inputs.

The independent C reuses the existing readable SHA256/HMAC primitives in
`apfs_pageout/zone_random_seed_readable.c`; it computes all values from the
explicit entropy. The composed producer matches all111155B nonprivate RAM
and the two real MRS events. Inner SHA/HMAC access beats are evaluated at
semantic function boundaries. `random_bool_init`'s own accesses are exactly
PC-bound and its complete persistent RAM matches. KISS/cache calls compare
all nonprivate ordered reads/writes, RAM and architecture: first33reads/
24writes; second16reads/8writes. The first call actually increments and
decrements the current thread's preemption field and stores/clears its lock
owner. The second call requires no refill or lock.

## Reusable same-Bus APIs

Link only `early_map_prng.c`; its reused crypto implementation imports code.

- `vm_early_prng_bootstrap_reference(bus,args_source,generator,return_pc,1,&r)`
  composes the actual publisher/early-random/init semantics. Source Args,
  destination Args, pointer slot, cold DRBG/flag/seed/generator storage,
  stack guard, current thread/CPU and immutable crypto declarations must
  belong to the supplied Bus. It computes seed and callback publications.
- `vm_early_prng_reference(bus,8138C34,registers,return_pc,1,invoke,opaque,&r)`
  executes init. Its real81379E4 callback can use
  `vm_early_prng_drbg_generate`. Other callbacks are strict invoke boundaries.
- `vm_early_prng_reference(bus,8138D14,registers,return_pc,1,...,&r)` consumes
  registersX0=generator/X1=buffer/W2=count/W3=numbits. The allocator's actual
  call is `(ABE4498,ABE44C0,2,8)`. Every read/write uses recipient Bus bytes.
- `vm_early_prng_entropy_derive` is the independent SHA256/NIST HMAC-DRBG
  mathematical boundary; it does not install a bool seed or cache.

Architecture action8 supplies exact raw MRS at8138534/8138544 and the KISS
TPIDR sites. Action10 signs the pointer at the five PACIA sites in the C
source; modifiers use the original field/diversifier. Action9 authenticates
the actual8138CC0/8138C88 BLRAA. Missing callbacks/inputs remain strict.
Profile1 declares serialized single-PE CASA only; it supplies no lock success.
The full producer is a software entropy component, not a completed native
BootArgs or boot-scheduler path.

`source.json` binds the target Text. `loader-fixups.json` records actual
format8 fields and original software modifiers. `bootstrap-input/target`
combine only the cached new scopes; source additions come from cold C
declarations or immutable image admissions. Producer C output is stored
before comparison in`C/bootstrap/C-target.json.gz`. Individual stage files
preserve all GPR/SIMD/SP/NZCV, RAM and ordered original access sequences.
`checkpoint.json.gz` is the actual after-second-bits Frame/RAM. Recipients
must execute the producer on their own Bus, not transplant this checkpoint.

Three host diagnostics are retained: zero-retired X8/base alias after the
original missing LDR, a two-word incorrect live-LR continuation, and a
two-word late-code-binding Unicorn fetch exception. Corrected continuations
restore the actual live LR and bind the known crypto Text before stepping.
They resume the saved75-word target rather than replaying its prefix.

Native entropy/BootArgs, effective IA keys, counter and DRBG initialization
remain unknown. The original seed-init missing-input target and the new
strict erandom callback target remain available independently of LAB output.
