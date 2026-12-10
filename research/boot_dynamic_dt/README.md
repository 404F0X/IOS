# Real SPTM DT publication and required-property lookup

The actual `72858` required-property helper is now connected to target DT
lookup/read code, using a caller's **complete raw DT byte block**. The new map
contains **683 original target words**, with no unsupported translations.
The local case publishes the DT through real instructions and reaches the
actual missing-`CL4-entry` diagnostic **`94a44`**, LR=`72908`.

## Boot-payload evidence and the dynamic input boundary

`discover.py` searches the three available j717 AP boot payloads (iBoot,
iBootData, LLB), both complete Exclave bundles, and their 22 already extracted
bootstrap/text regions: **27 named files**. None contains the six literal
property names `CL4-entry`, `CL4-rx`, `CL4-virt`, `BootKC-ro`, `BootKC-le`,
`TXM-ro`; case-insensitive `mBoot` also has no hit. The existing firmware facts
already identify those AP boot payloads as opaque, not decrypted. The existing
inventory provides no separately named mBoot member. No iBoot/mBoot property
writer can be located from these available plaintext bytes.

The search is recorded in `runs/boot-dynamic-dt/discovery.json`; it performs
no whole-tree scan or image hashing. All six dynamic base/extent pairs remain
caller inputs. An archived static j717ap DT does not supply those values.

## Exact producers, layout and read ABI

All short addresses below use SPTM base `fffffff027000000`.

1. Entry `73638` saves its actual frame and takes caller BootArgs in X0.
   Its real local relocation loop `7378c..73870` processes the original
   pointer chains. **`7382c` writes global `589a0` from encoded word
   `0020000000054228` to static wrapper pointer `58228`.** This case executes
   that writer; no host fixup loader or wrapper-pointer fixture is installed.
2. `7367c` release-ORs flag1; `73684..73690` copies the complete **0x488-byte**
   BootArgs input into `58258` through real wrapper `6dc28` and memmove
   `6bb30..6bdfc`. BootArgs+60 is the raw DT address; +68 is its u32 length.
3. `73694` calls publisher `72924`. `72954` stores the actual DT address and
   length as two u64 values in wrapper `58228`. `72970` calls path lookup
   `72440` for **`chosen/memory-map`**, whose actual `725fc` store publishes
   the found node into `586f8`. `72990/729a4` acquire/read and release-OR the
   real shared flags. In the explicit serial case they progress **0→1→3**.
4. Required helper `72858(X0=name, W1=required)` reads node `586f8` and
   wrapper `589a0`. It calls **`726a0`** with X0=node, X1=name,
   X2=data-pointer output, X3=u32-length output, X4=DT base, X5=DT length.
   The target compares actual property names via `6dc94→6be10` strcmp,
   validates each range and publishes actual data pointers through target
   stores. The required helper accepts exactly **0x10 bytes**, returning the
   real pointer in X0. A missing required entry calls `94a44`; malformed
   ranges call `79418`, and a wrong property length calls `94a84`.

The raw DT wire layout is `u32 property_count, u32 child_count`, then each
property's `char name[32], u32 byte_length, value[byte_length]`, padded to4.
Child nodes follow the properties. The target consumes the full length word;
the bit31 archive-template conversion is not implemented here.
Each dynamic memory-map value has the actual layout **`u64 base, u64 size`**.
The existing argument code uses each named property's first u64 in its
CL4 arithmetic or BootKC/TXM translation. Neither reader nor adapter supplies
a default pair or a host property result.

Coverage is entry/prologue24 words, real relocation loop57, memmove179 and
wrapper2, DT path/property/skip code257, required helper/publisher104, strcmp58
and wrapper2: **683 words**. The old R34 relocation and R48 DT algorithms are
reused as prior knowledge; this increment joins their actual target code to
the existing800-byte XNU Frame/Bus/Arch interface and SPTMArgs adapter.

## One extended case and actual state

The complete raw input is saved as
`runs/boot-dynamic-dt-relocated/input-no-dynamic-properties.dtb`: **164 bytes**
containing root `device-tree`, child `chosen`, and child `memory-map`, with
only their `name` properties. It contains no dynamic numeric property and
no SPTMArgs object. The input is an explicit minimal fixture, not a device
snapshot. Its mapped page has explicitly supplied zero padding for strcmp
overreads; the target DT bound remains164.

Other explicit fixture inputs are the caller's whole0x488-byte BootArgs block
(only DT pointer/length set, other bytes zero), stack30000..34000, and the
already used software PAC policy/keys. The architecture provider performs
the one RCpc read on the identical serial Bus backing. All **254 PACIA1716
calls** are actual target requests using that explicit software policy.

The initial full entry runs **`73638→73698`** on one Frame/Bus. The real chain
writer publishes `589a0=fffffff027058228`; the target copies BootArgs, writes
wrapper `{10000000,a4}`, finds and publishes node `1000006c`, and writes
flags3. SP is **33f30**, retaining the enclosing0xd0-byte caller frame at this
checkpoint. Later enclosing initialization is outside the implemented span.

The case then makes a separately labelled local invocation of the existing
real `74fe8` argument-source prefix on that same published Bus/Frame. This
is not a claim that the intervening cold/main initialization executed.
Its actual `72858→726a0→strcmp` path reads the DT **41 times**, finds no
`CL4-entry`, and reaches **PC`fffffff027094a44`, LR`fffffff027072908`,
SP`33ee0`, X0`fffffff027006b34`**. The CL4 arithmetic global586e0 remains
unwritten. Diagnostic state and committed publisher writes are preserved.

The earlier607-word draft used an explicit relocated-static-pointer prestate;
its output remains `runs/boot-dynamic-dt/`. The final683-word case replaces
that prestate with the actual target pointer-chain writer. Old checks were
not rerun; the extra entry/relocation prefix was the new case input.

## Reproduce or supply actual raw bytes

```sh
PY=/home/researcher/apple-research/.venv/bin/python
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
"$PY" -B research/boot_dynamic_dt/build.py --artifact-root "$P" --run-root runs/boot-dynamic-dt-relocated
timeout 90s "$PY" -B research/boot_dynamic_dt/check.py --artifact-root "$P" --run-root runs/boot-dynamic-dt-relocated
```

An optional `--dt-file /path/to/complete-raw.dtb` supplies every raw byte as
the caller's input. It is not an IM4P container or a property JSON list.
That observation mode executes the same real code and reports its boundary;
it does not rewrite the blob or fill missing dynamic entries. It has not
been run on a device DT snapshot. `--argument-root` selects the existing
SPTMArgs map; `adapter.run` accepts explicit map/artifact roots and preserves
the caller's PC, registers and Bus. Runtime callers materialize their complete
input storage and supply the corresponding actual entry state.

Limits:60 CPU seconds,2GiB memory,64MiB per output,45-second compilation and
90-second external timeout. The683 new words are independently aligned with
the original SPTM payload. Final output is
`runs/boot-dynamic-dt-relocated/{checks.json,source-receipt.json,
build-result.json,discovery.asm,map.so}`.

The next missing input is the actual dynamic memory-map producer/data.
The current XNU205-entry result remains at872d324, with complete188-byte
SPTMArgs construction and the60eb0 cross-monitor handoff still pending.
