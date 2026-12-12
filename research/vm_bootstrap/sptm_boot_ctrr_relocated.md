# CTRR gather at the actual SPTM base

`vm_sptm_boot_ctrr_at_reference` rebases the real main gather `74DB0..74EFC`
and ordinary producer `76524..76740`. It calls the existing explicit-base
required/property/string bodies. Linked `vm_sptm_boot_ctrr_reference` and
profile7 retain the prior ABI. Profile8 executes actual standard PAuth using
the independently produced MMU recipient and its own generated keys.

The ordinary producer first requests action17 at `76524`, signing its actual
raw input X30 with caller SP. `76538` stores that signed LR in the producer's
private frame. `7672C` reloads it from this Bus; after all callee-save loads
and SP restoration, action18 at `76740` executes the actual RETAB with that
saved signed LR and caller SP. The gather sets raw LR=`base+74EFC` for its
actual `74EF8` BL. No return is supplied as a successful callee service.

## New target-first results

`Q/sptm-boot-ctrr-relocated/checks.json` and `C-v1/checks.json` record two PASS
cases, **14,787 new original words**:

| Raw function ABI / explicit vendor policy | Words | Ordered accesses | Real PAuth events | Vendor events | Boundary |
| --- | ---: | ---: | ---: | ---: | --- |
| Vendor bank unknown | 7,377 | 1,578 | 255 | 1 unknown | strict3, `FFFFFE00186FA6C0` |
| Pinned community shadow + maintenance | 7,410 | 1,597 | 256 | 16 | `FFFFFE00186F8EFC` |

Both cases query the source21 raw range pairs, enter the real producer and
write all twelve globals at `58818..58870`. The unknown case stops before
the first vendor MSR at `766C0`, raw word `D518B000`, preserving those stores
and its signed-LR frame. The positive case executes the explicit twelve-MSR
shadow policy, two ISBs, TLBI and DSB policy, then authenticates its return.

Every ordered VA/PA access, translation path, PAuth event, standard key,
vendor event/state, strict boundary and exported known GPR/SP/NZCV matches.
All **86,946 bytes** of mutable physical RAM agree, including every private
helper and producer stack byte. The common **32,234 original ancestor words**
are reused through CPU, bound-word and complete ordered-read proof. No
passed guest scope was executed again. C independently recomputes the entire
MMU/full438 ancestor, its tables, keys and live physical backing. Original
output RAM and Frames are comparison outputs only. Successful callee
services are zero. Compilation passes `-Wall -Wextra -Werror`.

## Inputs and vendor boundary

The software function ABI encodes the existing loader plan's complete21
memory-map pairs as raw ADT properties. It separately declares node/wrapper
pointers, a raw stack, compatibility flag `58810=0`, `A51B0=0`, raw twelve
output fields and explicit range-containment inputs. The containment inputs
use the same declared source range metadata; they are function arguments
through globals here. A continuous main integration retains its own actual
bounds producers and does not install these fixture globals.

The vendor policy is exactly the existing `sptm_boot_ctrr_check.Domain`, with
its PC set rebased. Its positive model is the pinned
`m1n1-1c6e5d8914628250709350418546f6bdc426f8cd` software SPRR shadow, including
its low12 masking rule, plus the existing explicit synchronous Normal-RAM,
one-PE, empty-model-TLB maintenance domain. The saved source adapter runs
`sprr_init_cpu` to initialize that separate software shadow. Standard PAuth
still runs actual Unicorn instructions on the independently produced MMU
CPU. Vendor MSR acceptance by Unicorn is never used as a protection-register
semantic. Unknown vendor context stops precisely; the native protection
bank remains unknown in both result sets.

The original vendor-word dispatcher reuses this already established CTRR
policy. It verifies each bound word and its own translation before the
explicit action; only known software-model actions advance PC. The original
CPU executes every ordinary instruction, stack access, PAC and RETAB. A
generated-driver quoting error was corrected before any new guest executed;
passing targets were saved before either C execution.

## APIs and continuation state

```
vm_sptm_boot_ctrr_at_reference(bus,base,entry,x31,sp,ret,profile,
                               invoke,opaque,result)
vm_sptm_boot_ctrr_state_at_reference(bus,base,entry,x31,sp,ret,profile,
                                     invoke,opaque,result,state)
```

The existing result layout is unchanged. Additional state has layout
`uint64_t x[31],known_mask,sp,nzcv; unsigned sp_known,nzcv_known;`.
Normal gather/producer boundaries export mask `3FF80001`: X0 and callee-saved
X19..X29. Incidental volatile and SIMD values remain unknown. Strict exits
export no invented inner-callee Frame. Compatibility-skip preserves unknown
input NZCV because this API does not declare an initial flags input.

The gather's actual state updates, verified against the new original target:

| Register | At the normal74EFC boundary |
| --- | --- |
| X0 | argument0, CL4-rx begin |
| X19 | argument8, TXM-rx begin |
| X20 / X21 | caller input preserved |
| X22 | argument9, TXM-bx inclusive end |
| X23 | argument10, BootKC-rx begin |
| X24 | argument4, SPTM-rx begin |
| X25 | argument5, SPTM-rx inclusive end |
| X26 | argument7, CL4-rx inclusive end |
| X27 | argument6, CL4-rx begin |
| X28 / X29 | caller phase pointer / FP preserved |

The producer restores its callee-save values from actual Bus stack loads.
The positive normal NZCV is the actual final unsigned range comparison;
subsequent vendor actions and epilogue do not alter it.

Python exports `Result`, `State`/`CTRRState`, `bindlib`, `build`,
`declare_inputs`, `fixture`, `abi`, `rawcall`, `vendor_domain`, `extra_action`
and `reference(...,continuation=...)`. `output_known_mask` intersects inherited
knowledge and retains independently produced gather values. A main caller
can invoke the C entry using its existing Bus and register state; the entry
itself installs no fixture inputs. The reference continuation receives
`ctrr_result` and `ctrr_state` on that same reader/domain/Bus.

Source binding ranges added by this module are `74DB0..74EFC`,
`76524..768B4`, with helpers `726A0..72924`, `6BE10..6BEF8`, `6DC94..6DC9C`.
Original inputs, targets and bound words are in each new case directory;
passing C source snapshots, results and differences are in `C-v1`.

Run in the existing WSL venv:

```
python -u -B research/vm_bootstrap/sptm_boot_ctrr_relocated_check.py
```

Output is the root-provided `Q/sptm-boot-ctrr-relocated` G-backed junction.
`Q=C:/Users/Color_Fox/apple-research-generated/20261210`. The actual main
caller integration and native bounds/bank admission are separate upstream
work; these two fixtures declare their raw software entry ABI explicitly.
