# Continuous AP driver → typed front end → actual allocator

`driver_handshake_allocator.c/.h` implement the direct connection:

```text
driver_handshake_allocator_reference
  → driver_handshake_alloc_reference
    → driver_handshake_reference
      → actual IOMallocTypeImpl@85ECCDC
        → iomalloc_type_reference / external@8027108
          → iomalloc_allocator_invoke
            → actual kalloc_ext@8026C54 or zalloc_ext@8088EB0
```

All components receive the same `mapper_bus`. The new result embeds the
unchanged `driver_handshake_alloc_result` and `iomalloc_allocator_result`,
with aggregate reads/writes/actions and allocator-call count. The outer
`connected.driver.pending` retains the typed-wrapper call;
`connected.typed.pending` retains its actual allocator call; any allocator
helper pending call remains in `allocator.pending`. Exact inner faults
propagate through every outer layer. The connection supplies no metadata,
register state, page inventory, allocation address or successful callee result.
Unrecognized actual callees forward through the caller's invoke or strictly
stop. Counters cover these components, excluding external invoke internals.

## New complete component scopes

`Q/ane-driver-typed-allocator/checks.json` records
`PASS_AP_DRIVER_TYPED_ALLOCATOR_CONNECTION`: **2 new continuous software
function ABIs / 101 original-word steps**, both matched by independent C.

- Actual constructor `8EA1C64`, explicit software view flags/zone0/size20:
  original object stores, typed wrapper, external fallback and real kalloc
  prologue execute continuously; `8026C78` strictly misses
  `KHEAP_DEFAULT.kh_type_hash@7A93B24`, 2 bytes.
- Actual split path `8EA1D4C`, explicit software view flags/nonzero zone/stats
  and CPU inputs: original chain traversal, typed wrapper, private accounting
  selection and real zalloc prologue execute continuously; `8088ED8` strictly
  misses thread preemption at `6001A8`, 4 bytes. The two actual TPIDR reads
  consume the same explicitly declared software architecture bank.

PCs omit `FFFFFE0000000000`. Sparse view and CPU inputs are new bounded
function ABIs; they are not native startup outputs. The real allocator cannot
consume any missing heap, thread or zone state as implicit zero. Neither case
allocates successfully or changes the main AP/firmware Bus.

The raw executor in `driver_handshake_allocator_check.py` executes the complete
continuous original code, with explicit MRS hooks for each target register
operand and the existing PAC-opaque caller-return contract. It does not stop
at the intermediate typed/allocator calls. Original words are reused from the
already bound 21G93 source receipts. Each new original target is saved before
C compilation/execution; each C result is saved before comparison.

Checks cover complete nonstack RAM, ordered reads/writes, the two original
constructor stores, both MRS events where reached, accurate layered counts,
all propagated stop/missing/width values and outer/inner pending records. Full
raw Frames and live nested stack bytes remain in `*-target.json.gz`.
`inputs.json.gz`, `source.json`, `targets.json.gz` and `C/*-C-target.json.gz`
retain the exact inputs and outputs. Existing 9+4+3 cases were not replayed.

```text
python -B research/ane_ap_notify/driver_handshake_allocator_check.py
```

The remaining dependencies are the actual live heap header and thread/zone
inventory producers on each Bus. This component now reaches those fields
through the real AP caller chain rather than stopping at an unconnected
allocator callback.
