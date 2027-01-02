# Same driver Bus: initializeANESoCConfig entry to BootArgs input

The actual H11 `driver490000` / AppleARMIODevice `provider4b0000` Bus has executed
`8eb316c BL8eb1904` after the full initializer returned. This batch retired
**1019 original instructions in47 new phases**. Its saved C/word/restore checks
are PASS. The accepted3621 initializer instructions and every older guest case
were restored as checkpoints and executed zero times.

`Q/ane-driver-config-native/current.json.gz` stops strictly at
`fffffe000870135c LDR X8,[X8,#568]`, missing8 bytes at
`fffffe0007ad5568`. The actual call is `8eb1aac BL8701348`, with `aneType`
literal731d430, destination753ccc, length4. Its original argument wrapper
8701348..1368 will add6c to the missing runtime pointer and branch870136c.
Neither the pointer nor a synthetic command line was supplied. Config and start
have **not returned**.

## Actual new consumer chain

* Target193c/1944/1948 initialize driver+15c/+e120/+e118 to0. The existing
  driver+1f0 provider publication and its persistent written-byte provenance
  survive the ancestor restore and the first real configuration read194c.
* Provider's actual authenticated vtable+118 invokes the complete target
  IORegistryEntry::getProperty(char const*)85fa78c..818 twice, for
  `pmp-virt-notify` and `ane-type`. Its nested symbol-key lookup, lock,
  dictionary lookup, symbol release and RETAB execute. This retained fresh
  provider has an empty property dictionary; both results are NULL. Target1984
  clears driver+de. The DT-derived type100 and variantc0 have not been produced
  on this Bus. Archived DT bytes remain separate from a live imported provider.
* Two32B symbols and their16B/9B string buffers are newly constructed by
  original code, including signed vptr/string fields and the real hashed flag.
  Their complete release paths reach native pool/zone dependencies. The
  existing finite local intern ABI is extended with finite removal: target
  85bfa8c..a94 really clears bit1, and original epilogues restore the frames.
  Finite pool entries are removed and storage remains as retired allocations.
* The missing-type logging call executes its target prologue, timestamp
  boundary, guard writer/read, full guard comparison and RETAB epilogue.
  BootArgs is reached through the real config call, without jumping over the
  config entry, provider lookup or its two NULL branches.

## Explicit method-service boundaries

The retained tracking/typed/allocator/counter/registry/intern contracts from
the current lifecycle still apply. No other Bus RAM or olddriver290000 was
loaded. New allocation arena1100000..1103008 and helper stack1000000..100ffff
are fresh, disjoint from the pending caller and ancestor helper stacks.

Native pool find85c08ec and insert85c0be4/0c18 retain their original missing
TPIDR/zone/SMR Frames before the existing finite local service. Pool removal's
native MRS85bfa74 is saved inphase018 and subsequent repeated strict probes;
no native pool table is invented. Symbol zone free remains missing at
85bfa3c/7a92a78, before a finite deallocation-return ABI; the original tail
epilogue reaches allocator808d49c. The logging sink's missing live statistics
input85cbe8c/ab3e0d0 is saved inphase043. Its explicit detached sink ABI resumes
the original guard/return epilogue85cc310, without supplying statistics RAM.
The timestamp remains the already declared software value12345678.

Provider/H11 authenticated vtable fields are materialized only from the target
KC's chained fixups, signed with the same unified IA/IB/DA profile as the
constructed objects. This loader-input ABI does not replace object vptrs.

## Saved checks and continuation

`driver_config_native_check.py` compiles the independent C value model and
reads saved new phases; it runs no target instructions. It compares the full
e380B driver, full provider, both complete symbols/string buffers and hashed
flag transitions; checks real method/call order, each original KC word,
preserved ancestor stacks/guard and exact RAM/Frame/written-byte restore.
`Q/ane-driver-config-native/independent-checks.json` records the five PASS groups.
`source.json`, `target.asm`, every phase and current checkpoint retain the
original words, incoming/stopped Frames, RAM and actual access/write sequence.

```python
import driver_config_native as config
saved, state, frame, code = config.restore(q / 'ane-driver-config-native/current.json.gz')
assert frame['pc'] == config.B + 0x870135c
```

`state.memory` is the same retained Bus; `state.written` restores persistent
target-byte provenance. `saved['parent']['consumer_frame']` is the original
8eb316c initializer-return link, not a synthetic config invocation. The native
pool/allocator code excluded for finite services stays excluded in restore.
`--resume` continues this batch's own saved Frame and phase numbering.

Commands (WSL Codex-AppleResearch, userresearcher, cwdR):

```text
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_config_native.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210 --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-config-native
# Each new service continued its own current checkpoint with --resume.
/home/researcher/apple-research/.venv/bin/python -B research/ane_ap_notify/driver_config_native_check.py --kernel ../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload --q /mnt/c/Users/Color_Fox/apple-research-generated/20261210 --output /mnt/c/Users/Color_Fox/apple-research-generated/20261210/ane-driver-config-native
```

The next required input is the runtime pointer7ad5568 and readable pointed
+6c command-line data. Target DT property import into this fresh provider is
also absent. Typed mapper/DMA/hardware and downstream matching/config/start
remain beyond the present real call frame.
