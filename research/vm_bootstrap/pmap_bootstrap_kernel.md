# Same active pmap caller: kernel_pmap and data-bootstrap entry — 21G93

`pmap_bootstrap_kernel.c/.h` continue the actual **8141B10** return from
`pmap_bootstrap_lock_group/C-v2`. They publish kernel_pmap, actually call
`pmap_data_bootstrap`, enter its PV-target helper and stop at the first
unsupported active SecureDT callee. `Q/pmap-bootstrap-kernel/C-v2/checks.json`
is **PASS_PMAP_KERNEL_TO_ACTIVE_DT_DEPENDENCY**: **82 new original words**,
52 ordered accesses,512687 applicable RAM bytes and two active PACIBSP
actions match. Old guest/C reexecution is0.

## Original code and source

The public algorithm is
`xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1599` onward,
`pmap_data.c:276 pmap_data_bootstrap` and
`pmap_data.c:1104 pmap_compute_pv_targets`. Actual21G93 KC words determine
every register, width, offset and ordered effect. `source.json` binds the
three original function ranges and the actual calls:

| Caller instruction | Target | Actual LR |
| --- | --- | --- |
|8141BE0 BL|814CA24 `pmap_data_bootstrap`|8141BE4|
|814CA74 BL|814CC68 `pmap_compute_pv_targets`|814CA78|
|814CC98 BL|8700A50 `SecureDTLookupEntry`|814CC9C|

The82 retired original words comprise48 normal kernel-pmap instructions,
21 data-bootstrap instructions and13 PV-target-helper instructions. The
DT entry instruction is not retired.

## Same own CPU, memory and retained frames

The original input is reconstructed from the parent's own original input
plus its saved original accesses. C reconstructs from the parent's own C
input plus its saved C-v2 accesses and CPU state. `parent-replay.json`
records both sources and their ordered-read proofs. Neither side executes
the parent again. C imports no original target RAM, CPU Frame or keys.

Both continue at SP=`09B07DD0` with their own unchanged active software
PAuth configuration. The new PACIBSP instructions at814CA24 and814CC68
execute on each actor's own architectural action CPU using that actor's
actual LR/SP. Saved registers and freshly signed LRs are written to the
same real nested stack. The live frame chain at the pending DT call is:

| Frame | Base SP | Saved FP/LR slots | Original return |
| --- | --- | --- | --- |
|outer pmap|09B07DD0|09B07E30/09B07E38|8151298|
|data bootstrap|09B07D60|09B07DC0/09B07DC8|8141BE4|
|PV-target helper|09B07D00|09B07D50/09B07D58|814CA78|

No caller return, callee success or completed DT result is supplied. All
saved register operands are already known in the accepted own caller. The
known GPR mask remains **67F8FF4F**, Q0..Q2 remain known (mask7), NZCV=8,
and SP=`09B07D00`; all known fields match the original pending-call CPU.
LDR D0 at8141B88 also clears Q0's upper half as the original instruction
does. Unknown unconsumed GPRs/Q registers remain unknown.

## Produced ordinary startup state

The current software2048-ASID ancestor supplies its own roots, raw Args,
memory size, static constants and prior group. The new original/C code
independently writes the same kernel_pmap at `K+AB81820`:

* root VA=`FFFFFE0040048000`, PA=`3000048000`;
* virtual limits, reference count1, NX/64-bit/type fields;
* attribute pointer=`K+79D85B0`, cleared nesting/accounting fields;
* lock words from the actual cold lock-policy/literal inputs;
* group lock-reference count increment through the actual8141BA0 LDADD;
* own Args+68 ASID count2048 at `K+79D87B4`, bitmap size256 in X25.

The normal group attribute bit31 is clear, so the extra reference/panic
branch is not taken. The data-bootstrap body then writes
`ptd_per_page=0x275` and `ptd_info_offset=0x3B00`, reads its own
`mem_size=0x20000000`, derives32768 pages and `pv_bytes=0x40000`, and calls
the actual PV-target helper. These values are algorithm outputs, not
imported completed pmap/PV structures or guessed hardware properties.

The PV helper executes its own prologue, initializes its local node/
property pointers and length slots to zero, forms the actual immutable
`"/defaults"` path address, and executes814CC98 BL. At the dependency:

```
PC        FFFFFE0008700A50
status    4, unsupported actual callee
call PC   FFFFFE000814CC98
LR        FFFFFE000814CC9C
X0        0
X1        FFFFFE00070AF8DC       original "/defaults" literal
X2        0000000009B07D28       real output slot in current PV frame
SP        0000000009B07D00
```

The three-argument ABI matches public
`pexpert/gen/device_tree.c:332 SecureDTLookupEntry(searchPoint,path,found)`.
The existing `secure_dt` implementation uses profile7 opaque PAuth/helper
frames; it cannot act as a successful active-domain service here. The
new checker therefore leaves this real callee pending. No DT traversal or
property override is claimed in this scope.

## Evidence and continuation

`Q/pmap-bootstrap-kernel` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-bootstrap-kernel`.
The target was saved before compiling C-v1. The build log is empty under
`gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`; the difference JSON
is empty. All new accesses and writes, known CPU/PAuth effects, all
applicable RAM, and previously verified caller-frame bytes are compared.
Untouched old private bytes retain their accepted exclusion. The actual
LDADD's ordered read/write effects agree in the existing single-PE domain.

The continuation files are:

* `same-active-kernel-pmap-to-DT-dependency-target.json.gz`: original
  target RAM, pending-call CPU and access/PAuth receipts;
* `own-input.json.gz`: own raw recipient state reconstructed from own
  parent effects, before these82 instructions;
* `C-v2/same-active-kernel-pmap-to-DT-dependency-C.json.gz`: own current
  RAM, typed CPU state/known masks, accesses and actual pending call.

The next actor can check/replay those own C accesses onto own-input and
continue its own CPU state at8700A50. The first build is under
`source-freeze/`. C-v2 keeps the mutable CPU frame in the caller of the
setjmp scope so that the C standard guarantees its contents after longjmp.
Both versions use the same saved original.

```
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_kernel_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_kernel_check.py --reference-name C-v2
```

## Next shortest dependency

The next real closure is **active SecureDTLookupEntry@8700A50** on this
same stack. Its prologue8700A58 saves X28/X27, which remain unknown in the
current own typed CPU; their source or unknown-preserving save semantics
must be retained before those bytes can be materialized as known. Its
published DT inputs already belong to the current own Bus. The later IO/
DRAM/backing/cache/SPTM-CPU and MMFR1 dependencies remain downstream; the
outer pmap function has not returned.
