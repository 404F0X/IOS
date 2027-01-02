# Optional ASMB in relocated main

`vm_sptm_main_asmb_at_reference` implements actual `736F4..73788` and the
`73870..73878` join. The interleaved `7378C..7386C` fixup arm belongs to an
earlier branch and is excluded from this algorithm. Entry, data addresses,
helper calls and access PCs all use the explicit image base.

The block initializes `[FP-58]`, reads the existing wrapper at `589A0` and
calls the real SPTM `72440` path lookup for `/chosen/asmb`. On success it
calls the real six-argument `726A0` property helper for `lp-sip2`. Those are
the existing explicit-base, profile8 implementations in `sptm_io_ranges.c`
and `sptm_debug_header.c`; successful callee services are zero.

Missing node or property clears byte `A51B0` at the actual `73874` writer.
A present property requires length4; any other length branches to the
unimplemented diagnostic entry `74B78`. For length4, the original compares
the returned **property pointer**, not its payload: even a four-byte zero
payload sets `A51B0=1`, then `58221=7` and `58222=13`. Normal execution
reaches internal boundary `73878`; this is not a return from main.

## New actual-MMU results

`Q/sptm-main-asmb/checks.json` and `C-v2/checks.json` record four passing new
cases, **2,569 new original words**:

| Explicit software raw DT | Words | Ordered accesses | Real PAuth events | Boundary |
| --- | ---: | ---: | ---: | --- |
| chosen without asmb | 380 | 137 | 10 | `FFFFFE00186F7878` |
| asmb without lp-sip2 | 684 | 241 | 22 | `FFFFFE00186F7878` |
| lp-sip2 length4, zero payload | 759 | 258 | 24 | `FFFFFE00186F7878` |
| lp-sip2 length8 | 746 | 254 | 24 | strict4, `FFFFFE00186F8B78` |

Every ordered VA/PA access, translation path, architecture event, standard
PAuth key, applicable GPR and known SP/NZCV matches. All mutable physical RAM
matches (85,771/85,823/85,863/85,867 bytes respectively). The original uses
its own saved MMU/full438 ancestor; 32,234 ancestor words are reused through
CPU, bound-word and complete ordered-read proof. C independently recomputes
its own ancestor, page tables, keys and live backing before this new block.
The CPU installs physical mappings only; MMU translation and PAuth remain
active. No original target RAM or Frame is supplied to C.

The new raw software function ABI declares a complete small ADT root with
`chosen` and optional `asmb`, a raw wrapper, explicit GPR/SP/SIMD values and
raw stack/output bytes. These blocks reside in reserved DeviceTree physical
backing and are separately added after each side's own ancestor. This fixture
provides its own `589A0` environment; the C implementation itself installs no
query globals. Native finalDT and continuous main-caller admission remain
upstream. A main continuation uses its existing initialized wrapper and Bus.

## Integration

```
vm_sptm_main_asmb_at_reference(bus, image_base, entry, x31, sp, nzcv,
                              profile, invoke, opaque, result)
```

The fixed result exports `x[31]`, `known_mask`, `sp`, `nzcv`, `pc`, precise
strict fields, partial-publication observations, counts and pending call.
After a successful helper, caller-saved incidental values are unknown;
callee-saved X19..X29 retain their supplied values. The main block writes
X20=`base+58000`. A missing path writes X8=`base+A5000`. Normal missing paths
have mask `3FF80101`; positive length4 has mask `3FF80701`. SP and NZCV are
known on all four tested boundaries. Unknown incidental SIMD values are
not exported. Internal helper failures clear the GPR mask and SP/NZCV-known
flags instead of inventing a helper exit Frame.

The input GPR array is a declared raw function ABI. When chaining an earlier
partial C Frame, `output_known_mask(result,input_mask)` intersects inherited
callee-saved knowledge while retaining the independently written X20.
The caller must retain that resulting mask for future consumers.

Python exports `Result`, `bind`, `bindlib`, `build`, `declare_inputs`,
`fixture`, `abi`, `rawcall` and `reference(...,continuation=...)`.
`rawcall(lib,h,frame=...,base=...)` accepts an already live recipient context;
`reference` independently reconstructs ancestors and calls its continuation
with `asmb_result` on that same reader/domain/Bus. The implementation does
not call `declare_inputs` when entered on an existing main Bus. The helper
fixture's ABI supplies all GPRs explicitly; a real caller preserves its own
raw inputs, locals, DT publications and knowledge mask.

The target-first originals, raw inputs and bound words are under
`Q/sptm-main-asmb/{missing-asmb,missing-lp-sip2,present-zero,bad-size}`.
C snapshots, outputs and differences are under `C-v2`; `C-v1` preserves a
compiler-warning failure. Before the missing-node target was saved, trace
annotation was extended for the bound plain-register indexed byte loads and
stores. Its genuine 49-word partial checkpoint was resumed; those retired
words were not executed again. The checkpoint remains in `missing-asmb`.
No interleaved fixup instruction was executed by any of the four targets.

Run in the existing WSL venv:

```
python -u -B research/vm_bootstrap/sptm_main_asmb_check.py
```

Default output is the root-provided `Q/sptm-main-asmb` G-backed junction;
default reference is `C-v2`. Existing targets and C results are reused.
`Q=C:/Users/Color_Fox/apple-research-generated/20261210`.
