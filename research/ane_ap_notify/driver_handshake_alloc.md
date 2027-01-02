# AP offset constructor/split directly connected to the typed front end

`driver_handshake_alloc.c/.h` provide
`driver_handshake_alloc_reference(bus, entry, registers, sp, invoke, opaque,
result)`. The implementation calls the existing `driver_handshake_reference`
and routes its actual `85ECCDC` invoke directly into
`iomalloc_type_reference`, on the **same mapper_bus**. Other actual callees
forward to the caller's invoke or strictly stop if none is provided.
There is no supplied allocation result or replacement object/RAM.

`driver_handshake_alloc_result` embeds the unchanged `driver_handshake_result`
and `iomalloc_type_result`. `driver.pending` retains the outer typed-call PC,
arguments and return PC. `typed.pending` retains the nested actual allocation
call when reached. `typed` is the latest typed-call result; aggregate
`reads/actions` include every typed call plus the outer driver component.
Work inside an external invoke is outside those component counters.

## New continuous original-word inputs

`Q/ane-driver-handshake-typed/checks.json` records
`PASS_AP_HANDSHAKE_DIRECT_TYPED_CONNECTION`: **4 new ABIs / 101 original-word
steps**, with independent C comparison. The new scopes execute the actual AP
constructor or split, its actual call, all reached typed-wrapper/external
instructions, and then the strict boundary:

| Input | Actual endpoint |
| --- | --- |
| Constructor, no view metadata | `85ECCE0`, missing flags at `7C2C7D8` |
| Constructor, explicit flags `8064` | `802711C`, missing zone at `7C2C7B0` |
| Constructor, explicit flags/zero zone/size `20` | `802718C → 8026C54(KHEAP_DEFAULT,20,D1004,NULL)` |
| Split, explicit flags `8064` | `802711C`, missing zone at `7C2C830` |

Addresses omit `FFFFFE0000000000`. The constructor's capacity/debug stores
and all original nested stack prologues execute continuously. The explicitly
supplied sparse metadata is a software function ABI; it is not a result of
the native typed startup lifecycle. Missing zone is never converted to zero.

The original executor is reused through its optional `strict_callees` input:
the new scopes allow `85ECCDC` to execute and retain boundaries at actual
`8026C54`, `8088EB0`, and the logger. The default old executor behavior stays
with its original typed/logger boundaries. PAC uses the existing explicit
opaque caller-return ABI, without claiming native PAC authentication.

`inputs.json.gz` and `source.json` precede execution. The four
`*-target.json.gz` original results were saved before compiling/running C;
`targets.json.gz` indexes them. `C/*-C-target.json.gz` preserve C outputs
before comparison. Checks cover complete nonstack RAM, ordered reads/writes,
outer/inner pending calls, exact strict stops, fallback arguments and aggregate
access counts. Allocation-success services, main AP Bus changes and old
9/11-case replays are all zero.

```text
python -B research/ane_ap_notify/driver_handshake_alloc_check.py
```

The original AP/firmware handshake remains paused in its own lifecycle. This
connection makes the actual typed dependency executable within the component;
the real view flags/zone/stats, zone inventory and actual allocator must still
be produced on that live Bus before an allocation can complete.
