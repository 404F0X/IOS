# SPTM live layout inventory88D20..88F14

`sptm_boot_layout_inventory.c` continues the active88770 frame after its
first real allocation. It stops at image_base+88F14 with `returned=0`.
The public interface is the unchanged `sptm_boot_layout_inventory.h` from
e1a415b, accepting/outputting `sptm_boot_allocate_state` on the same Bus.
Profile8 executes actual nested PACIBSP/RETAB through actions17/18;
profile7 retains the explicitly inactive convention.

The implementation publishes the first allocation's sparse-table VA594D0,
performs the actual serialized LDSETL phase bit40 at88D8C, calls the existing
PC-aware allocator three times, and publishes:

| Product | Result |
|---|---|
| sparse VA594D0 | FFFFFE00186A4000 |
| kind8 root5BB30 | PA30086A8000 |
| kind2 second root5BB38 | PA30086AC000 |
| pool2 ten pages59268 | PA30021C0000 |
| last page start59270 | PA30021E4000 |

Both actual8C08C metadata calls save/restore their private frame and signed
LR, then write the root's metadata+A=0 and metadata+9=2 at their real PCs.
The allocator's state API restores callee-saved X19..29 and active
SP before the next caller instruction. No allocator return is serviced by
a successful callback.

The caller then creates254 nodes starting at A7E40, using254 separate real
checked32-byte bzero calls, next-pointer stores and kindFF writes. A9E08 is
cleared separately. Ten further checkedE40-byte bzero calls clear the records
at9C030..A4EAF with each original BL PC and remaining-capacity argument.
Their leaf PAuth comes from the existing explicit-base bzero implementation.
Unknown translation/allocator/architecture paths retain their real stop
or pending dependency; the phase duplicate path stops89BE4.

## Saved comparison

The original was already saved by the root integration runner at
`Q/sptm-layout-inventory/target.json.gz`, before this C comparison. Its raw
input is adjacent `input.json.gz`, unchanged from the first-allocation
recipient except added bound words and later boundary. The wrapper executes
zero original guest words. Independent C recomputes the raw MMU/full438,
layout entry, workspace and first allocation, then runs this inventory in
the same live reader/domain/Bus; original RAM/CPU/keys are comparison data.

`Q/sptm-boot-layout-inventory-relocated/agent-C-v1/checks.json` reports PASS:

- 29682 new original words,19386 earlier scope words reused,49068 scope total;
- 295686 ordered accesses,647 true PAuth actions and4094 DC ZVA instructions;
- 607228 mutable physical bytes, all ordered VA/PA/path/action/key/private-stack
 comparisons and all defined CPU values equal;
- 3 new allocations,254 freelist nodes,10 cleared records;
- stop FFFFFE001870CF14, outer88770 frame active, successful callee services0.

The root's independent `Q/sptm-layout-inventory/C-v1/checks.json` also passed
the same target. Both saved C runs are retained; this scope is complete.
All new wrapper artifacts are under the same-name GOUT junction.
`agent-C-v1/inventory` freezes the compiled C/headers and `-Werror` receipt.

Output known mask3FF80001 defines X0 and X19..29; SP remains the live outer
frame's SP. Volatile X1..18/LR and NZCV are left unknown after the final
bzero, whose public API does not expose its temporary registers/flags.
The next real caller block starts at88F14.

## Integration

The thin checker exports `Result`, `State`, `fixture`, `abi`, `bind`,
`bindlib`, `build`, `rawcall`, `original`, `reference` and `compare`.
`fixture()` loads only the saved raw declaration, never target overlays.
`rawcall(lib,h,state=...,base=...,pc=...)` accepts the independent producer's
allocation state. `reference(lib,c,stages,out,continuation=None)` snapshots
this stage then passes the same live context with `inventory_result` and
`inventory_state` to a downstream continuation.

The completed command was:

```
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_layout_inventory_relocated_check.py --reference-name agent-C-v1
```

The downstream descriptor mapping block remains outside this module.
The source fixture is an explicit software layout function ABI; continuous
native main admission stays with the actual upstream producers.
