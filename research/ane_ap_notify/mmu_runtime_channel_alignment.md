# Channel buffer alignment publisher

`508710` is the minimum buffer alignment consumed by `11BE8`/`11BF0`.
It is distinct from page bytes `508700` and page mask `508708`.

The actual startup caller is configuration constructor `1CB34`:
`1CC04` requests a 0x78-byte object, `1CC0C` calls `940B4`, and `1CC24`
calls `3B6FC` with the configuration parent and compiled name `B7C86`.
`3B6FC` sets X3=1, forwards the original X3 as X4, then calls `2B820`.
That constructor runs the named base, validates/publishes VM singleton
`508718` at `2B864`, and clears object+58 at `2B868`.

The independent alignment-producing fragment begins at `2B86C`:

1. `BL 3B590`, whose wrapper calls `9595C`.
2. `95960 LDR W0,[literal D9D7C]` reads a uint32 and zero extends X0.
3. `3B5A0 MOV W0,W0` preserves that zero extension.
4. `2B874 STR X0,[508710]` publishes all eight bytes.
5. Stop at the real next instruction `2B878`, before the page-size getter.

No object or live register is consumed by this fragment. It does not execute
the earlier VM base/singleton lifecycle or the later VM translation query.
The full constructor continues through `2B880` (page bytes), `2B8A0` (page
mask), and `3B29C`/`967E8` (architectural translation). Those dependencies
belong to the full VM lifecycle, not the independent alignment fragment.

`D9D7C` is in Mach-O `__DATA,__data`, VA `D9900..DA860`, section file offset
`DD900`, flags0 (`S_REGULAR`), zero relocation entries. The exact four bytes
at file `DDD7C` are `08 00 00 00`. The PC-relative literal load consumes
those bytes directly, with no pointer relocation. The explicit cold,
unpatched file-image branch uses this initializer. Native live DATA remains
unknown and is separately saved at its real missing read.

API in `mmu_runtime_channel_alignment.h`:

```c
runtime_channel_alignment_reference(bus, 0x2b86c, 0x2b878, &result);
```

The function reads/writes only the caller's Bus and supplies no bytes or
defaults. Other accepted entries are the complete `3B590` and `9595C`
getters, returning at the caller-supplied return PC. Missing source and
destination return their original PC/address/width. DAIF, CPU banks,
Device and counters are untouched. Helper-private stack saves are a C
function-ABI abstraction; the saved original target includes full Frames.

`../../ane-channel-alignment/checks.json` records three new function ABIs,
**28 original words/C PASS**, with original targets saved before C:

| Input | New words | Exact boundary |
| --- | ---: | --- |
| Native-live DATA absent | 5 | `95960`, missing `D9D7C`,4B |
| Cold file present, destination absent | 11 | `2B874`, missing `508710`,8B |
| Cold file plus unspecified destination backing | 12 | `2B878`, published alignment8 |

Only the last input admits 8B `CC` raw writable storage at `508710`; the
actual STR overwrites every byte. Ordered nonstack accesses, all declared
nonstack RAM, strict failures, Device receipts and DAIF match. No pool,
heap, VM object, PAR or architecture value is imported. Previous 533-word
consumer and 44574-word pool cases execute zero instructions in this check.

The new producer uses a separate Frame/SP=`pool_initial_SP-100`, on the
same pre-pool initial Bus. Its actual helper writes a 16-byte private
X29/LR spill at original `pool_initial_SP-110`. This spill is retained in
the original target and output. The only added nonstack ranges are the
four source file bytes and eight destination bytes.

`all-pools-input-after-alignment.json.gz` restores the original all-pools
incoming Frame from `ane-channel-pool-bootstrap/all-pools/producer-input`
and attaches this same sequential producer's actual RAM/Device output.
No pool/host instructions have run in that file. It is an explicit new
ordered software component ancestor; it is not a patch to the active
`11BE8` constructor. A composition may execute this real API before the
pool producer, or consume the saved sequential output after establishing
the original trace's independence from all changed ranges (including the
private spill). Native startup still requires the full VM/configuration
ancestry and its architectural inputs.
