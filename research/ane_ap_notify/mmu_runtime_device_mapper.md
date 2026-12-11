# Same-reset Device mapper C connection

`Q/ane-mmu-runtime-device-mapper/checks.json` records
`PASS_CACHED_DEVICE_MAPPER_FIRST_AND_REUSE`. The C implementation consumes each
saved initial RAM/file image, its own TTBR and architecture profile. It does not
read target final RAM, returned addresses, callee receipts or successful aliases.
No guest/Unicorn execution or parent replay occurs in this check.

## Exact cached ranges and results

Target directory: `Q/ane-mmu-runtime-configuration`.

* First: `actual-config-wrapper-before-thread-factory-code-96ba8.json.gz`
  initial through its code gap, then cached `code-9ce0c` through the store at
  **96BE0**, stopping immediately before96BE4. ReceiverD9940 supplies
  PA501600000/length88000. Actual24,749 cached instructions are evidence;
  zero new original instructions were executed. C pops descriptor5084C8 from
  50AAD0, splits508540 into34 allocated pages and its free remainder, allocates
  one PTE page from50BF08/10/18, initializes all2048 entries, publishes its
  parent and writes34 leaf descriptors. It derives VA2E0000000 and writesD9948.
  **2097 original nonstack stores /2100 canonical C writes** match in order
  (three STP stores are split into adjacent eight-byte writes).
* Reuse: cached `code-99d70` initial plus `code-95fb0`, ending at the second
  **96BE0**. Receiver50BED8 supplies the same PA/length. C queries its own
  descriptors through95FB0 policy decoding, increments508550 from1 to2 and
  publishes the independently derived VA to50BEE0. **6 ordered stores** match;
  no new region/PTE descriptor is allocated.415 cached original instructions.
* Each case compares **6,348,464 complete nonstack RAM bytes**, including the
  unchanged bytes, with initial RAM plus the complete original store slice.
  C results/full RAM/actions are saved before assertions in
  `first-C-observed.json.gz` and `reuse-C-observed.json.gz`.

## Implementation and API

`runtime_device_map(bus,pa_bytes,length_bytes,ttbr0,daif,result)` implements
9CD18's fixed mode1/policy21B and9CD24. `runtime_device_map_object` additionally
executes the96BA8 mapping branch and96BE0 publication. Its result `value` is the
mapper's VA, while `stop=96BE4` identifies the boundary before the base method
sets its initialized byte and returnsW0=0. Already-initialized/zero-PA objects
take a separate native branch and are reported as an unsupported boundary by
this exact-scope object wrapper.

The read/write/physical callbacks use the caller's own Bus. Physical callbacks
read descriptor bytes without VA translation. The C region algorithm implements
9D288 candidate ranking, optional leading split, trailing split, exact fit and
9D468 inventory pop. It preserves state bits, list links and references. Empty
inventory stops at9F4A0 with request28; it does not fabricate malloc success.

The existing `mmu_runtime_tlbi.c` is included unchanged to reuse `range()` and
`allocated_pa()`. This scope supplies21B attributes60000000000445 and the native
context/page inventory; the heap-alias wrapper is not substituted for Device
mapping.95FB0 has its own recursive descriptor/policy query: PAR is not used as
its policy result. Plain serialized mutex owner/CAS and masked-IRQ VM lock
semantics operate onD9E28,50AAD8 and50A548 in this Bus.

Architecture actions are mandatory callbacks, with original PC, operation and
operand. The first case produces48 actions: DAIFSET; own-table AT preparation
and query; VMALLE1IS plusDSB SY/ISB;34 VAALE1IS; recursion-exitDSB SY/ISB pairs.
The checker uses the existing `translate_s1e1r` and restores this initial Bus's
`Domain`, never another Bus's architecture. All35 requests reach `complete`
through actual modeledDSB SY; complete domain state, DAIF, PAR and ordered
architecture action sites match the saved original. Reuse emits oneDAIFSET
action and noTLBI. C's own `allocated_pa()` must agree with the architectural
AT callback's physical result before parent publication.

For dispatch's existing9CD18 invoke hook, pass its actual arguments0/1 to
`runtime_device_map`, forwarding the dispatch Bus's memory, physical and
architecture callbacks plus that bank's explicitTTBR0/DAIF. Return its `value`
only on `status=0`; propagate the saved strict result otherwise. This composes
with the already-passed dispatcher without altering it or installing an alias
service. The object wrapper is for testing the base caller and must not also be
called inside dispatch's9CD18 hook (dispatch itself publishes96BE0).

## Remaining boundaries

Current cases require no heap allocation. The descriptor inventory exhaustion
path9F4A0, mutex contention/fatal ownership path, and unmasked-IRQ platform hook
remain strict. The shared C mapper does not expose every recursive exit as a
hook; this bridge bounds maintenance to a request contained within one leaf
table and excludes a directly eligible full L2 block. Crossing that interval or
the full-block case stops at964C8 before mapping writes. Both current34-page
requests fit this supported path. Legacy shared-core reads have diagnosticPC0
and preserve their missing address/width; native wrapper accesses carry exactPC.
The native99E68 Device read and its unknown hardware value are unchanged.

Run only when these C behaviors change:

```
.venv/bin/python research/ane_ap_notify/mmu_runtime_device_mapper_check.py
```

New input/target slices and ABIs are recorded in `experiment.json` and
`{first,reuse}-input-target.json.gz` before C execution. All original stages and
their historical strict Frames remain read-only.
