# ISRManager construction on the current reset Bus

The original caller at7CAC requests0x60 through940B4, supplies the name
`ISRManager` atB470D and its actual configuration receiver, then calls8ACC.
The wrapper supplies unit count4 to276E0 and finally writes vptrD4248.
7CC4 publishes the result to configuration+108. The natural next boundary
is7CC8, the following object's allocation setup.

`runtime_isr_manager_reference` supports this caller block, wrapper8ACC and
constructor276E0. Arguments are explicit current-Bus pointers. The shared
object-registry implementation executes323C4, registry allocation, bounded
name copy, vtable setter and the actual environment tree hooks. The method
calloc93BEC uses the existing boundary-tag allocator under the real mutex,
including original CAS reads/writes, overflow check and935B4 zeroing. Large
zeroing calls the Bus's action10 at93588; it requires that Bus's DC ZVA
architecture semantics and input profile. No allocation result is supplied.

276E0 writes base vptrD4A48, count+40, real singleton5085D8 and storage+48.
The actual count4 requests0xAC20 bytes. Each0x2B08-byte unit has32 classes
at stride158. Each class prepends six0x30-byte records, identifiers
`(unit&FF)<<16 | class<<8 | [1..6]`, a head at+120 and zero at+128.
The final head points at record6; record1 preserves the prior head read
from the real zeroed allocation. The compact C loop retains the original
eight-way unrolled memory ordering and PCs, including the different first
and last unrolled store schedules. These schedules come from original
instructions, with every address/value computed from current inputs.

Pure Text windows:7CAC..7CC8,8ACC..8AF0,276E0..27CC4,93BEC..93CA8.
276E0..27CC4 has no embedded table. Shared dependencies323C4/registry,
heap9A3C4, mutex9BAA8/9B964,935B4 and environment hooks retain their existing
implementations. B470D..B4718 is the name; D4248 andD4A48 are `__DATA,__const`
vtables and stay data. Derived slots include2CF5C/2CF6C; construction only
uses the base setter through the shared implementation.

The ABI covers nonstack effects and X0, with explicit serialized single-PE
CAS. Missing RAM/architecture remains strict. Duplicate singleton or null
storage reaches its original assertion boundary. The runtime calloc
fallback9F688 is an exact pending invoke, not a successful allocation alias;
short zeroing below64 bytes is outside this constructor path and strict.
The root runner saved and checked the new original path:8901 retired words
through7CC8. The new C composition's first execution passed against that
target. It computes ISRManager2000684720 and calloc storage2000679AA0,
performs4 real allocations, initializes4 units/128 classes/768 records and
publishes5085D8 plus configurationD9638+108=D9740. The final derived vptr
isD4248. All283 ordered nonstack reads and2595 writes,6348464 nonstack RAM
bytes, complete architecture/input ledger/events/domain and Device match.
No late file declaration or new RAM/register input was required.

`mmu_runtime_isr_manager_check.py` is the single cached-target C comparator.
It reads `source.runtime_isr_manager_stages`, uses only the first initial
RAM/Frame/bank and explicit later file admissions, and composes the actual
object-registry/tree-hook/heap algorithms. It saves input and complete C
output before comparing ordered nonstack reads/writes, full nonstack RAM,
X0/publication, architecture/events/domain and unchanged Device state.
Unknown invokes remain strict. After its first C execution,
`--cached-reference` reuses that saved result for comparison corrections.
Evidence is `Q/ane-mmu-runtime-isr-manager/C/checks.json`, with complete C
result in `C-target.json.gz` saved before assertions. Command from the
repository root (using the existing WSL venv):

```text
python research/ane_ap_notify/mmu_runtime_isr_manager_check.py
```

Subsequent comparison corrections use `--cached-reference`; the passing C
input is not executed again. New guest/Unicorn/parent replay is0.
