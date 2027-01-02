# Actual SPTM entropy extraction

`sptm_boot_entropy.c` implements linked751F0..752FC with a dynamic image base:
lookup `/chosen` (literal E14F), query the caller's property name, reject a null,
empty or oversized value, copy through the real6DC28/6BB30 memmove engine, then
erase the original value through6DCB4/6B9E0 bzero. It returns the actual byte
count after RETAB752B0. Diagnostic BL752CC/752E4/752FC remains pending94A84.

The exported `vm_sptm_boot_entropy_reference` takes the standard Bus, actual
entry751F0, caller registers, SP/raw return, profile8, invoke and Result.
X0=name, X1=capacity, X2=destination. The Result reports chosen/seed/seed_size,
destination/capacity and retired copied/cleared byte counts. Nested helpers use
explicit-base APIs. PACIBSP/action17 and RETAB/actions18 or19 execute the actual
instructions on C's own live key bank and produced page tables. Unsupported
hardware actions, including DC ZVA without a policy, remain strict. The64-byte
case uses the real vector zero path and executes no DC ZVA.

## New evidence

`Q/sptm-boot-entropy/checks.json` records three passed cases. Every target was
saved before C compilation/execution. All ordered accesses, physical overlays,
signed-LR stack slots, VA/PA walk paths, actual PAuth events, return/pending
arguments and escaped diagnostic stack bytes are compared without exclusions.

| Case | New entropy words | Accesses | Mutable physical bytes | PAuth events | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| missing-random-seed | 691 | 265 | 72296 | 29 |752FC→94A84 pending |
| seed64-copy-clear | 875 | 340 | 72460 | 36 | X0=64, return736CC |
| seed64-over-capacity32 | 815 | 297 | 72396 | 31 |752CC→94A84 pending |

The positive raw input adds `/chosen/random-seed` bytes01..40 through the
original ADT source publisher and an independent C publisher. Its actual
source is VA `FFFFFE001863C0FC`, PA `300863C0FC`; destination is VA
`FFFFFE001872908C`, PA `300872908C`. The saved final bytes show all64 source
bytes zero and the destination equal to01..40 in
`seed64-copy-clear/retired-copy-clear-bytes.json`. Capacity32 is a declared
function-ABI override at751F0; its source and destination remain unmodified.
The two diagnostic cases preserve16/24 escaped stack bytes respectively in
`escaped-diagnostic-stack.json`.

The absent case reuses24,945+7,289+245+939+35 old words by read/CPU proof. Adding
the seed changes the earlier chosen property count, so the old939-word DT
target is not reused for that input. `seed64-prefix/DT-target.json.gz` saves
967 genuinely new initializer words producing its own node. The35-word header
is reused after proving every consumed register/key/SP and ordered read equal;
SIMD state stays inherited from this new DT original. The capacity control
reuses this same967-word target. New guest evidence totals2381 entropy words
plus967 new-tree DT words. No old passed guest scope executes again.

## Live API and boundaries

Checker exports `Result`, `fixture(name)`, `bind(c)`, `prepare(c,out)`,
`build(out)` and `reference(c,stages,out,continuation=None)`. It directly links
entropy/io/debug/memmove/bzero C and calls the existing live header continuation.
All ancestors are independently recomputed from raw caller/tree/edit inputs on
C's reader; target Frame/RAM/completed query outputs never enter C.

An optional next continuation receives `entropy_bus`, `entropy_result`,
`entropy_accesses`, `entropy_callbacks`, `entropy_entry_registers`, and
`entropy_entry_sp`, along with the existing live reader/domain. The successful
original's full Frame is in its target. Actual X19..X29/SP preservation and
X0/signed-LR return are checked. Other volatile GPRs and SIMD are not exported
by this helper Result and remain unknown to a subsequent C consumer.

The first positive C run exposed a parent ctypes callback swallowing an
unmapped physical CPU-shadow write exception. `C-seed64-v1` is retained and
marked invalid. `C-seed64-v2` passes using a strict local mapping adapter;
`C-seed64-v3` passes using the shared `Domain.write_physical` fix, which
initializes only known raw/produced physical bytes and commits Reader changes
after a successful CPU write. The875-word target is reused for both repairs.

Builds use `-Wall -Wextra -Werror`. Commands through the established WSL venv:

```
python -u -B research/vm_bootstrap/sptm_boot_entropy_check.py --reference-name C-missing-v1
python -u -B research/vm_bootstrap/sptm_boot_entropy_check.py --case seed64-copy-clear --reference-name C-seed64-v3
python -u -B research/vm_bootstrap/sptm_boot_entropy_check.py --case seed64-over-capacity32 --reference-name C-capacity-v1
```

The complete software tree/caller ABI is explicit. Native runtime entropy and
resolved runtime ADT remain input dependencies; the original IPSW template
case retains its earlier bit31 range diagnostic.
