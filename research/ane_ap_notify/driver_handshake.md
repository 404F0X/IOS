# AP ANE handshake writer and offset allocator

The target is the M4 iPadOS 17.6.1 build 21G93 kernelcache. Addresses below omit
the kernel base `0xfffffe0000000000`. This component executes independent,
bounded AP function/interior ABIs. Its objects and write-only Device addresses
are explicitly supplied software inputs, separate from the same-reset firmware
Bus waiting at `88F4` for GPIO index 7.

## API and target coverage

`driver_handshake_reference` in `driver_handshake.h` accepts a `mapper_bus`, an
entry PC, 31 registers, SP, and the standard strict callee-invoke interface.
The result preserves the actual stop, missing input, pending callee, access
counts, offset, handshake CPU pointer, and computed device address.

| Entry | Implementation and observed endpoint |
| --- | --- |
| `8EA1C64` | Offset allocator constructor; writes capacity/debug fields, then strictly reaches typed allocation `85ECCDC` using view `7C2C7B0`. |
| `8EA1D4C` | Offset allocation through `8EA1E38`: 64-byte alignment, free-chain search, exact-fit allocation, empty/zero handling. Splitting strictly reaches `85ECCDC`, view `7C2C830`. |
| `8ECC9B8` | ANE_Init allocation/header prefix; the actual allocator supplies the offset. The mandatory log call at `8ECCA98` strictly stops at `85CBE00`. |
| `8ECCA9C` | Separate explicit post-log interior ABI: remaining header writes, actual forward `memcpy` of `0x100` bytes, `DSB ST`, address split and GPIO 0/1/7 writes, stopping before the first ACK read at `8ECCBB8`. |

The two writer scopes are unjoined because the logging implementation is still
missing. `logging_entry_calls=1` records reaching that callee, with
`log_success_services=0`. No successful logging or typed allocation service is
provided by the checker. Constructor/split post-allocation code exists in C but
was not exercised; the debug dump, diagnostic header branch and backward-copy
path retain strict boundaries.

The offset node layout is `next:+0`, `prev:+8`, `free:u8@+10`,
`offset:u32@+14`, `length:u32@+18`. The request `0x174` rounds to `0x180`.
The handshake writer reads the real driver/resource layout: command resource
`+420`, IPC resource `+428`, main resource `+418`, optional extra resource from
the caller stack, firmware capacity `+348`, channel index `+E0AC`, and the
`+438` copy source. The 48-byte resource record carries device address at
`+10`, descriptor at `+18`, CPU mapping at `+20`, and CPU VA at `+28`.

The device handshake address is
`command.device + handshake_cpu_va - command.cpu_va`. Target PCs `8ECCB98`,
`8ECCBA4`, `8ECCBB4` publish its low/high words and `0xF7FBDFF9` to GPIO
indices 0/1/7, after `DSB ST@8ECCB78`. The original `0x100`-byte copy fills
header offsets `+6C..+16B`; the eight bytes `+16C..+173` retain their allocation
history and are checked unchanged.

## Saved execution

`Q/ane-driver-handshake/checks.json` records
`PASS_NEW_AP_HANDSHAKE_AND_OFFSET_ALLOCATION`: 11 new ABIs, 544 effective
original instructions, and 11 matching independent C results. Coverage is
exact fit, alignment, busy/short-node skipping, empty list, zero request, the
two strict typed-allocation boundaries, and both writer scopes with/without an
extra region. Comparison covers ordered nonstack accesses, complete nonstack
RAM, the explicit escaped stack argument, strict callee arguments, the copy,
preserved tail, three Device writes, and barrier ordering.

The raw executor is `driver_handshake.py`; the C checker is
`driver_handshake_check.py`. Target windows are `[8EA1C64,8EA1CB4)`,
`[8EA1D4C,8EA1E38)`, `[8ECC9B8,8ECCBB8)`, `[7FC0A50,7FC0B2C)`.
PACIBSP/RETAB use an explicit PAC-opaque caller-return ABI; native PAC keys and
authentication are outside this experiment. Device writes use an explicit
software port, and the barrier uses an explicit serialized software sink.

Effective inputs and original results are `inputs.json.gz`, `source.json`,
`targets.json.gz`, and the 11 named `*-target.json.gz` files. C results and
individual checks are under `C/`; every result was saved before comparison.
Unchanged accepted inputs were reused from cache. No main AP start or firmware
prefix was replayed.

Two earlier diagnostic writer runs accepted a logging-return sink and are
excluded with status `EXCLUDED_EXTERNAL_LOG_SUCCESS_SERVICE`:

- `writer-no-extra-target.json.gz`
- `writer-extra-target.json.gz`

Their original bundle, input and source are preserved as
`excluded-log-success-service-targets.json.gz`,
`excluded-log-success-service-inputs.json.gz`, and
`excluded-log-success-service-source.json`; the exclusion reason is in
`excluded-log-success-service.json`. They are absent from the effective
11-case result and its 544-instruction total.

## Actual producer dependencies

The current AP ancestor already produced driver `+438 = CA9000` through
`8EB1308/8EB1578` (`driver_collections.md`, line 39).
The real `+418/+420/+428` producer is the resource factory
`8EA7410..8EA7A60`, whose `8EA7928` publishes a 72-byte record (0x48 bytes). It depends on
IOSurface `+350`, mapper `+358`, and inventory `+368`; the original start path
still stops at `865E3B8` for `kernel_task`, with `+298` unproduced.

Driver `+400` is produced at `8EB5554..8EB556C`: view `7C2E030` reaches
`85ECCDC`, followed by the `8EA1C64` constructor with capacity `0x40000`.
These real producers must supply the live handshake inputs before the AP and
firmware lifecycles can connect. The current firmware offer `08042006` and AP
response `F7FBDFF9` are complementary words; neither an observed response nor
the missing native resource inventory is supplied by this component.
