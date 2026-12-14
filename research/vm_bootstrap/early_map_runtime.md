# Complete early map and holes allocation on the three-cram Bus

The target is iPadOS17.6.1/21G93, iPad16 M4 kernelcache
`xnu-10063.142.1~1`. The function is
`vm_map_create_options=[FFFFFE00080D4ED8,FFFFFE00080D5084)`.
Public XNU10063.141.1 supplies names; the restored instructions and offsets
come from this target image.

## Ordered input and producer

The initial Bus is the entire
`Q/vm-early-map-cram-sequence/checkpoint.json.gz`: four completed zone
constructors and three actual early-cram operations. The original
`vm_map_init` Frame/live stack remains paused at87351A0, missing
`stolen_count`. A separate function ABI calls
`vm_map_create_options(NULL,0,0x100000,8)` on that Bus with independent
SP8D01F00. It supplies no stolen counter or completed map/holes object.

`vm_early_map_runtime_bootstrap_reference` actually calls
`vm_early_prng_bootstrap_reference`, then calls the complete map allocator
on the same mapper Bus. The producer computes actual Args copy/publication,
SHA256/HMAC-DRBG and `random_bool_init`; it accepts Args source8E00000 and
generator ABE4498, not a seed or cached random return. The independent
software inputs are entropy bytes1..64, one nonce123456789ABC, AP LAB IA
signing/authentication, cold target C/image declarations and private
8D00000..8D10000 scratch. These are function-ABI inputs; native entropy,
counter and PAC remain unknown.

Only explicit admissions from the PRNG producer's original INPUT files and
its immutable image admissions are added. Every overlapping live byte must
already match. No completed producer blocks are copied. Before using the
cached152125-word raw producer trace, the checker proves every one of its
22785 reads/102410B, including stack reads, against the new complete Bus
while applying the actual10747 writes/55954B in order. Both original MRS
events match the declared thread/nonce. This proves input independence
without rerunning the producer or constructor/cram prefixes.

The independent C executes the whole producer again as an algorithm on the
new initial Bus. Its186145B complete nonprivate state at the actual map entry
matches the proved raw producer. Crypto's internal access beats are compared
at semantic persistent-state boundaries. The subsequent map/holes consumer
has exact ordered access comparison.

## Restored allocator and map state

`vm_early_map_allocate_connected_reference` retains real zalloc_ext and
uncached selection. At8089B88 it executes `random_bool_gen_bits@8138D14`
with `(state,state+28,2,8)`, actually updates startup round-robin statistics,
applies the zone+3A modulo and consumes the selected bitmap bit. The first
call refills KISS state/cache; the second consumes that same cache.

The short `bcmp_zero=[7FC67BC,7FC67F0)` now executes the original8B OR loop
at7FC67C4. This covers the32B holes element; the208B map uses the original
SIMD zero check. The complete tail initializes holes limits/self-links,
map hole-list pointers/flags, lock attributes/type and the actual serialized
lock-group increment. Unknown pmap PAC and unsupported allocator/panic
branches retain real strict boundaries.

The new988-word original consumer returns normally to110000:

| Actual result | Value |
| --- | --- |
| Map / X0 | FFFFFE000AC2BB20 |
| Holes element | FFFFFE000AC311E0 |
| Random returns | E3,8E |
| Map min/max | 0,100000 |
| Map links+10/+18/+B0 | map+10 |
| Map holes pointers+B8/+C0 | AC311E0 |
| Map flags+C8 | 40080 |
| Holes next/prev | self,self |
| Holes min/max | 0,100000 |
| Lock tag/+A flags | 33000000,42 |

The map zone really consumes free78->77 at bitmap bit72. The holes zone's
round-robin becomes143 and its real32B element is initialized by the caller.
No supplied allocator result determines either address.

## Evidence and replay

All artifacts are under `Q/vm-early-map-runtime/`:

- `strict-input/target.json.gz`, `strict-checks.json`: new77-word consumer,
  exact strict80895FC missing AB2E278/1B; independent C matches70 ordered
  nonprivate bytes and184346B complete nonprivate RAM.
- `cold-input/target.json.gz`: retained96-word code-binding diagnostic,
  ending at unbound8138D14 before the producer/body binding was added.
- `bootstrap-input.json.gz`: full initial Bus and individually sourced
  declarations; `producer-read-proof.json` and
  `bootstrap-producer-target.json.gz`: all-read proof and ordered raw producer.
- `bootstrap-map-input.json.gz`, `bootstrap-target.json.gz`,
  `bootstrap-source.json`: actual producer output feeding the new consumer,
  its988 original words and exact target bindings, saved before C comparison.
- `bootstrap-checks.json`, `C/bootstrap/C-target.json.gz`: independent C,
  full186145B nonprivate RAM,1248 ordered nonprivate consumer bytes and every
  architecture event agree. Original targets retain full GPR/SIMD/SP/NZCV;
  C compares function-ABI output/persistent state and original fault details.
- `checkpoint.json.gz`: complete returned map/holes Frame and Bus, retaining
  the paused original `vm_map_init` Frame and strict dependency separately.

The first C result could not serialize an array of nested ctypes structures.
The incomplete output remains `C/bootstrap/serialization-incomplete.json.gz`.
The serializer was corrected; `C-json-fixed/bootstrap/` retains the corrected
run, also copied to the canonical C target. There was no raw-word replay.

Commands from the repository WSL cwd/venv:

```text
python research/vm_bootstrap/early_map_runtime_check.py --case strict
python research/vm_bootstrap/early_map_runtime_check.py --case bootstrap
```

Existing targets/C results are reused. New executed original words in this
batch total1161 (77 strict,96 binding diagnostic,988 complete consumer);
1065 have independent C comparison. Prior constructor/cram and old six
allocator scopes execute zero times. The original native initialization's
next dependency remains `stolen_count@87351A0`; this completed software
function-ABI map does not initialize that paused caller's inventory.

## Nonnull pmap and the kmem_init argument path

`kmem_map_pmap_check.py` now exercises the constructor with the actual
kmem_init argument shape from `vm_kern.c:3916`: kernel-pmap storage address,
kernel minimum/maximum, options zero. Each actor inherits its own returned
Bus; the pmap pointer and private function stack are explicit ABI inputs.
The constructor does not dereference the pmap pointee.

The actual80D4F74..80D4F8C sequence mixes the map+40 field address with
the250C discriminator, executes PACDA X17,X16 at80D4F80 and stores the
result. The new action10 callback supplies the actor's own DA domain.

- The software-DA case executes917 original words and returns map
  `FFFFFE000AC28CD0`. Field+40 holds `51DBFE000AB81820`; authentication
  with modifier `250CFE000AC28D10` restores pointer `FFFFFE000AB81820`.
- Without a DA provider,465 words preserve the preceding effects and stop
  at80D4F80/status3, before the signed-pointer store.

The new comparison covers1100/623 ordered nonprivate bytes, all186145
nonprivate RAM bytes and the architecture/PAC events. Original results retain
the complete CPU frame; the C API compares function effects and persistent
state. Kernel_map global publication and native pmap initialization remain
separate producers. Evidence: `Q/vm-early-map-kernel-pmap/checks.json`.

The native producer order is now pinned in the matching KC: vm_mem_bootstrap
8733920 calls vm_page_bootstrap8735988 at8733980; its PMAP_STEAL stage,
bucket/lock allocations and pmap_startup810651C precede vm_map_init.
pmap_steal_memory_internal calls pmap_enter_options_internal at8106464,
tests the return and increments vm_page_stolen_count at8106484. The zero-fill
initial value is not the post-bootstrap count required at87351A0.

The retained Bus first lacks virtual_space_start at K+AB81B48, read at
8106368. Its producer is pmap_bootstrap8141C78, with virtual_space_end and
the kernel-pmap inventory; first_avail comes from arm_vm_init815153C.
These producers must run before joining the paused native caller.
The eventual kmem_init map publication is BL8733F00 ->80D4ED8, then
STR X0,[X22,#798] at8733F08 with X22=K+7AD2000, i.e. kernel_map@K+7AD2798.
