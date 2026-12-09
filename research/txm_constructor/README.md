# TXM constructor and DeviceTree inputs

Target: `txm.iphoneos.release.im4p.payload`, UUID
`fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34`. Addresses below are offsets from
`B = fffffff017000000`.

The complete constructor and UDID now also have a readable C implementation:
[constructor.c](constructor.c), [interface](constructor.h), and
[semantic comparison/results](SEMANTICS.md). Nine new differential cases compare
state writes, external calls, PACIA and stops. Normal constructor execution
returns under the explicit experimental PAC configuration in
[txm_pacia](../txm_pacia/README.md). The prefix cases below are retained evidence
from before logging and later dependencies were connected.

The map contains 1081 actual target instructions. It includes the complete
constructor `1b214..1b4d0`, model/flag helpers `20e64..21254`, bounded DeviceTree
lookup/property/traversal `41834..41e04`, target strcmp/strncmp/strlen/strstr and
their veneers, logging's varargs wrapper `1ccf8..1cd24`, DT publisher
`20d74..20e30` and context initializer `417e0..41834`, and bootargs publisher
`18438..18470`. The jump table at
`1b4d0` is file-backed data, not decoded as instructions.

The builder reuses the TXM context translator and machine. Local SIMD support
covers byte AND/ORR/EOR/CMEQ/CMHI, UMINV, and scalar FMOV used by these target
string functions. UMINV computes its source before clearing the destination,
including the `b0,v0.16b` alias case. Source words and each instruction's
assembly are retained in generated `source-receipt.json`.

`state.h` expresses the observed guest layout at `B+10428`, including the
16-byte DT context, 8-byte node header, 36-byte property header, constructor
fields, opaque gaps and signed guest address bits. C11 offset assertions pass
with strict C11 syntax checking (`-Wall -Wextra -Werror`). The compile result
is saved in `runs/txm-constructor/layout-check.json`. Field names describe observed use; unknown
bytes stay opaque. The earlier executed prefix below covers a subset of the
subsequently connected full constructor.

## Executed constructor prefix

One shared CPU frame and memory bus start at the real `1b214` entry:

1. `1b230` clears state byte `10688`.
2. `210a4` calls target DT lookup for `/chosen`, then target DT property lookup
   for `research-enabled`. A four-byte nonzero value yields 1; `1b238` writes
   that result to `104b8`.
3. `20e64` reads the root's `model`, verifies a NUL within the property length,
   and calls target string functions. `iPad16,3` is classified as type 2;
   `1b240` writes byte `1042d`.
4. `1b254` invokes actual logging. Its varargs wrapper computes the guest
   argument pointer, with u64 device type 2 at the caller's stack. Execution
   stops at the missing formatted logger `1cd24`.

DT lookup, property values, string comparisons and device type are produced by
target instructions. No host callback returns their values.

## Constructor cases

`runs/txm-constructor/checks.json` records:

| Input | Target result |
|---|---|
| Bounded root/`chosen`, research flag 1, NUL-terminated iPad model | Writes research=1 and device type=2; reaches `1cd24` with actual varargs |
| DT ready byte 0 | Reaches fatal handler `20bdc`, X0=`11`, X1=0 |
| Model bytes without an in-bounds NUL | Reaches fatal wrapper `20cec`, X0=`19`, after research=1 |

The DT bytes are explicit finite input. In these three prefix cases, context
`10458={base,size}` and ready byte `10468` are supplied. The
stack, SIMD read padding and identity PACIBSP/RETAB behavior are explicit
fixtures. The logger, restore/UDID helpers and normal embedded-DER path were
subsequently connected; see [semantic implementation](SEMANTICS.md). Real M4
PAC keys and complete constructor-to-boot integration remain open. The earlier
prefix run itself stops at the logger as recorded above.

## Actual boot-input publishers

The upstream function calls DT publisher `20d74` at `207e4`, bootargs publisher
`18438` at `207ec`, and constructor `1b214` at `20898`. The saved local
`runs/txm-constructor/upstream.asm` and `publishers.asm` identify that order.

Three additional cases in `publisher-checks.json` execute the publishers
individually, starting with an explicit handoff object and reset globals:

| Publisher input | Target writes/result |
|---|---|
| DT base `50000`, size `10c` | Validates a 16K-rounded span, stores original `{50000,10c}` to `10458`, sets ready byte `10468=1`; tail-calls logging and stops at `1cd24` |
| DT base `50004` | Calls fatal handler `20bdc`, X0=`c0`, before context/ready writes |
| bootargs pointer `62000` at handoff+58 | Writes `10670=62000` and returns to the explicit caller |

DT base and length come from handoff+10/+18. These publishers establish the
concrete source of the globals previously supplied directly. The DT publisher
has reached its real logger, so the full upstream sequence to constructor
still awaits that logger. No return value or PC skips the logging dependency.
The handoff object itself and identity AUTIBSP remain explicit inputs.
`state.h` also describes this observed handoff prefix without assigning types
to its unknown fields.

The later [logging/restore increment](../txm_log/README.md) executes the real
logger, connects both publishers through the actual caller, and advances a
constructor case through policy-table writes to PACIA `1b378`. The earlier
cases here retain their original map and precise pre-increment boundaries.

## Run

With the existing WSL analysis Python, set `P` to the artifact directory and
use its decoded TXM payload:

```sh
python research/txm_constructor/build.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --output runs/txm-constructor/map
python research/txm_constructor/check.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --context-map runs/txm-context/map \
  --directory runs/txm-constructor
python research/txm_constructor/publisher_check.py \
  --payload "$P/firmware/txm.iphoneos.release.im4p.payload" \
  --artifact-root "$P" --context-map runs/txm-context/map \
  --directory runs/txm-constructor
```

`runs/txm-context/map` is the existing local caller map documented in
[txm_context](../txm_context/README.md). The map handoff accepts extra maps
without rebuilding the original parser/evaluator maps.
