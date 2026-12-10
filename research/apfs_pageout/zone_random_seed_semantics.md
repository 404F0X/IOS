# Seed producer and actual HMAC-DRBG continuation

`K = fffffe0000000000`, `S = fffffff027000000`.
The completed VM experiment remains `component-ABI-experiment`;
`TXM-rx loader property` and `76300 bit14 publication` remain unmet real-boot
inputs. The earlier real ownership panic and original wakeup Frames stay archived.

## Actual field identity and PA-backed loader boundary

SPTMArgs is `S+a5018`. Its inline `random_seed` starts at `Args+6c = S+a5084`;
`Args+b8 = S+a50d0` is the64-bit **length**, not an entropy pointer.
The same-version public `pexpert/gen/pe_gen.c:145..213` consumes this field and
the8-byte `randseed` prefix. Actual target `PE_get_random_seed@K+8701d38`
loads the length at8701d58, compares the prefix, copies at most the requested
bytes, counts zero bytes and erases the copied source. All-zero input returns0.

The length writer is in73638's enclosing startup body, before75e14:

| Target | Actual operation |
| --- | --- |
| 73698 | X19 = S+a5084, the inline destination |
| 736a0..736b4 | copy literal `randseed` from S+fb70, bounded8/72B |
| 736bc..736c8 |751f0(`random-seed`, max64, destination X19+8) |
| 736cc..736d0 | store returned length+8 to `[X19+4c]` = Args+b8 |

751f0 consumes the actual DT wrapper from S+589a0, looks up `/chosen` using
72440, reads `random-seed` using726a0, validates size, copies through6dc28,
and erases the source through6dcb4. The upstream entropy bytes belong to the
loader DT property.75e14 publishes the adjacent boot/region/metadata fields;
it does not supply this random-seed length. Its76024 suffix uses X8=Args+58,
so e.g. `[X8+68]` is Args+c0, not Args+b8.

The new loader case restores **PA-backed**
`runs/sptm-mapped-return/20261210T102337.233365Z/continued.json`, then enters
the explicit73698 component ABI. Real target writes the prefix, traverses
the existing wrapper at S+58228 and reaches **7253c LDR W8,[X22,#4]**:
the real DT pointer is S+410000 and **S+410004/4B** lacks independent loader
storage. It is beyond the4MiB PA domain; no VA identity fallback exists.
The length remains0 and the real loader bytes remain an input boundary.
150 instructions/108 unique words matched raw Unicorn through independently
walked target page tables, full Frame/PA/stack/ordered bytes; independent C
matched the complete PA output and exact missing DT read. The saved checkpoint
contains the current stack/prologue receipts; resuming pending SPTM RETAB also
requires restoring its actual751f0/72440 signing identities from those receipts.

## Independent LAB entropy and nonce ABI

The algorithm case starts at the accepted VM `8701d58` fault checkpoint; it
does not install any SPTM PA dump into the VM Bus. A separate0x188B input at
380000 contains exactly `randseed`,64 explicit entropy bytes01..40, length72,
and caller-declared zero values in all other fields. This is a function-level
LAB object, not the output of the unresolved SPTM loader chain.

Actual arm_init copy/publish instructions814f6f8..814f714 use a separate
64KiB stack360000: real memcpy copies0x188B to K+79d8e68 and real STR publishes
that address at K+7ad54b0. The suspended random Frame is restored and retried
at8701d54, one actual global reload before the failed length read. Its cached
X21 is never patched. The prior digest/zone/VM path is not replayed.

Real PE seed consumption and the target SHA256 implementation produce bootseed
`20a7ec84684f7fe124cb3727d049734ab0b7da2f52fcafbcef989ecfd91e870b`.
The consumed64B copied source, seed buffer28faf0 and112B digest context28fa80
are zero. Length72 remains, ready K+abea7e0 remains0. The default architectural
input stops at **8138544 MRS CNTVCTSS_EL0** after6861 new instructions.

The next explicit ABI supplies **one** architectural sample `0x123456789abc`
at that exact PC/word `d53be0ca`; a second read fails. Target code reads the
existing per-CPU timebase offset0 twice and derives the8B nonce. It publishes
the real PAC-signed DRBG callbacks and runs its own SHA256, HMAC, instantiate,
update, generate, conditional Vprev test and clear functions. The software
SHA implementation uses actual GPR/NEON code, not a crypto-result service.

After103426 newly executed instructions, real `8138680 RETAB` returns to
**K+808571c**, preserving SP28fb70. It returns X0=`da4119483fbf320d`
(byte order `0d32bf3f481941da`). Actual writer81385c8 publishes ready1;
DRBG key=`97406e1625efaebbcfcbba372a81e3f6663ff73ec046a2e8d9b9db3d6c1ce049`,
V=`f79f19f4a7436ba3cd285affafec9f6b1818adad510fcffee428b33707e1a702`,
and reseed_counter2. Full GPR/SIMD/RAM/overlay/ordered-beat comparison passed;
independent readable C SHA256/HMAC-DRBG produced identical bootseed/key/V/8B.

The held PA8001b4000, free_count0, live zone expander28fc60, VMPRIV,
preemption3 and released zone lock remain preserved. Next consumer is the
actual zone VA selection after early_random, before vm_map entry allocation.

## Reuse on another live Bus

`zone_random_seed_support.py` imports no VM RAM or tokens. `core_words()` and
`core_cases()` export only target crypto/early_random/copy code from the build.
The new build binds1937 words (1523 newly covered); its bounded static crypto
closure has no unsupported instruction. Native budget1M covers this new103426
instruction DRBG segment; old maps/checks remain checkpoint inputs.

For an ANE caller with digest7a7ac0/seed7a7b30, keep that caller's own Frame,
stack, Bus, seq/preemption, SHA IV/digest and PAC identities. Generate a separate
input with `lab_entropy_args(entropy)`, run the actual814f6f8..718 publisher on
an explicit separate stack, restore its pending8701d54 Frame, and execute the
exported code. Resolve only its own immutable relocation records listed by
`crypto_fixup_fields()`. `__chkstk` at8724e98→8724ea0 consumes actual stack bytes.
Declare its own finite CNTVCTSS sample at8138544. No VM checkpoint/token import
or fixed digest/seed stack address is part of the reusable algorithm.

Evidence: `runs/apfs-zone-random-seed/checks.json`, `target.asm`,
`*-effects.json`, `loader-seed-state.json`,
`lab-seed-digest-missing-counter-state.json`, `lab-early-random-return-state.json`.
Public source extracts stay under the ignored run directory.

```sh
"$PY" research/apfs_pageout/zone_random_seed_build.py --artifact-root "$P" --run-root runs/apfs-zone-random-seed
"$PY" research/apfs_pageout/zone_random_seed_check.py --artifact-root "$P" --run-root runs/apfs-zone-random-seed
```
