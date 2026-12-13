# Same active pmap: SecureDT lookup and real caller return — 21G93

`pmap_bootstrap_dt.c/.h` continue the saved `8700A50` call from
`Q/pmap-bootstrap-kernel/C-v2` on each actor's own active-PAuth CPU, RAM
and nested pmap stack. `Q/pmap-bootstrap-dt/C-v2/checks.json` is
**PASS_PMAP_ACTIVE_DT_AND_SYMBOLIC_SPILLS**: 430 new original words,
209 ordered memory beats, 512963 applicable RAM bytes, all known CPU/Q/NZCV
fields and 13 architectural PAuth actions agree. Seven actual RETABs and
three plain RETs execute. The next strict dependency is the actual
`814CAAC BL 8726C8C`, with arguments `(0x3000200000,0x09B07D78)` and
LR=`814CAB0`. Outer `pmap_bootstrap` remains live at SP=`09B07D60`.

## Original algorithms and exact missing source-tree input

The public sources are
`P/sources/xnu-xnu-10063.141.1/pexpert/gen/device_tree.c:332`
(`SecureDTLookupEntry`), its property/child/skip/string helpers, and
`osfmk/arm64/sptm/pmap/pmap_data.c:1104` (`pmap_compute_pv_targets`).
Actual 21G93 KC words bind the register ABI and all effects in
`source.json` / `disassembly-initial.txt`.

The inherited **software raw ADT** is 684 bytes at `FFFFFE0006F00000`.
Its complete node set is `/device-tree`, `/device-tree/chosen`, and
`/device-tree/chosen/memory-map`; the root has one property and one child.
Its producer is `arm_vm_sptm_composed_check.py:28..45 shared_tree()`.
That producer serializes only the chosen/memory-map branch. It omits the
root-level **`/device-tree/defaults` node**, so lookup of `/defaults`
correctly returns **0xffffffff**. This is a missing node in the explicitly
constructed source tree, rather than an uninitialized DT root or a query
implementation failure. The initialized root/size/end are read from each
actor's own prior producer publications.

Lookup executes real root-property skipping, finds child name `chosen`,
compares it with `defaults`, exhausts the single child and returns at
`8700C1C` to `814CC9C`. The PV helper's own zero-initialized found-entry
slot remains zero. Three actual `SecureDTGetProperty(NULL,...)` calls
return 0xffffffff. The public source asserts lookup success at line1112;
the archived release instructions at `814CC9C` instead continue directly
with the entry load and the three property calls. Original KC execution
determines the release behavior here.

The PV helper actually returns at `814CD90` to `814CA78`, then the actual
`8727314` IO getter publishes this ancestor's declared empty software IO
inventory (pointer0, count0). The real caller rounds `avail_start` to an
even value and reaches its translation call. No DT/IO/translation success
callback supplies any completed result.

## Unknown X27/X28 and the actual active stack

The original and C independently replay their own saved kernel-parent
effects onto their own prior raw inputs (`parent-replay.json`); neither
parent guest nor parent C executes again. Original target RAM, register
frames and keys are not imported into C. Current original execution is
saved before compiling the reference.

An additive typed Bus and state API in `pmap_bootstrap_dt.h:8` carry an
opaque origin for unknown complete 64-bit values. Initial unknown GPRj
has origin j+1. X27/X28 therefore retain origins28/29 through real STP/LDP
slots; integer arithmetic and address formation require known inputs.
Known writes remove prior slot origins. Mixed or partially overwritten
symbolic loads stop strictly. Q knownness remains a per-register mask.

`C-v2/unknown-spill-proof.json` verifies all18 symbolic save/restore beats
against the actual original STP/LDP words, register order and original
unmodified X27/X28 identities. The final24 unknown RAM bytes retain their
byte-offset origins. They are compared symbolically; the other512939
applicable RAM bytes compare numerically. No unproduced ancestor-private
byte is read. All previously verified caller-frame bytes remain included.
The final GPR known mask is `67F8FF7F`; X27/X28 remain unknown. Q mask7,
NZCV10 and actual SP=`09B07D60` agree. The original six new PACIBSPs plus
seven RETABs execute on each actor's own architectural action CPU with
its own LR/SP and inherited active software PAuth context.

C-v1 is retained. C-v2 moves setjmp into `execute(H*)`; the mutated H
object belongs to its caller, so longjmp leaves saved CPU/state defined
under C11. C-v2 recompiles and executes only this changed reference;
the saved430-word original target is reused. GCC's
`-std=c11 -O2 -Wall -Wextra -Werror` build log and comparison difference
are empty. The checker's default reference version is C-v2.

## Existing J717AP defaults: independent input control

Offline `firmware-defaults-inspection.json` binds the existing299284-byte
`P/firmware/DeviceTree.j717ap.im4p.payload` (SHA256
`af97ea9828300e3b047f78e4788cd98421fb9012110ce0b6e98b1284d2f6ab23`).
Its `/device-tree/defaults` subtree is exactly `[277464,280808)`,
3344 bytes,31 properties, zero children. **None of these property lengths
has bit31 set**; this complete subtree can be copied byte-for-byte into
a separately labeled software raw-input control. No template conversion
is required for this subtree. It has no `pmap-pv-count`,
`pmap-kern-pv-count` or `pmap-kern-pv-min` property.

### J717AP positive control

`pmap_bootstrap_defaults_check.py` starts with the same software 2048-ASID
producer and appends the raw 3344-byte subtree after chosen. The memory-map
offset remains 108. The root child count changes from 1 to 2 and the raw
BootArgs tree length from 684 to 4028. The guest executes the affected
Args copy, PE/DT publication, VM protection, BootKC ranges and VM offsets
again (6305 instructions). The other ten stages reuse 170743 instructions
through entry-frame and ordered-read equality. The independent C prefix
matches 42902 public accesses. At the active lookup, the only changes to
existing RAM are the root child count and two bytes each at six locations
for the raw length, copied length, PE length, DT size/end and VM extra size.

On this input, `skipTree` passes chosen and its child. The original and C
write `FFFFFE0006F002AC` to the output slot at `09B07D28`, return 1 and
read it back in the PV caller. The name lookup inspects 16 property lengths,
then each PV query visits all 31 in order. The comparison covers 5968
instructions, 906 ordered beats, 12 RETABs and 24 symbolic RAM bytes.
The template includes 88 rows in `pmap-io-ranges`. This test sources the
IO getter from the separate software SPTM Args inventory, which is empty.
Both branches pass the same arguments to phystokv. X5, X10, X11 and X12
still differ at that point, so each branch continues on its own CPU.

Receipts are under `Q/pmap-bootstrap-defaults` in `tree.json`,
`prefix/C-v1/checks.json`, `{input,own-input}-replay.json` and
`C-v1/checks.json`. Run the checker from the same environment as below.

## Reproduction and saved continuation

Output `Q/pmap-bootstrap-dt` is a junction into
`G:/Hackergame/research/apple-research-results-20261212/pmap-bootstrap-dt`.
The only new complete execution is the430-word DT-to-phystokv scope.
Original and C inputs are `input.json.gz` and `own-input.json.gz`;
original endpoint is `same-active-DT-to-phystokv-target.json.gz`; the
independent reference endpoint is
`C-v2/same-active-DT-to-phystokv-C.json.gz`. The C endpoint includes typed
origins, complete own sparse blocks, actual CPU and pending-call ABI.
No source from another middle-frame ABI is inherited.

```
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -B research/vm_bootstrap/pmap_bootstrap_dt_check.py --reference-name C-v2
```

The two downstream translation, zero and PTD runs are described in
[pmap_bootstrap_phystokv.md](pmap_bootstrap_phystokv.md). The branch for
a present PV override property still stops at its caller boundary.
