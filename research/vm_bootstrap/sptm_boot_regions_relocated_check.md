# Relocated region merge with active PAuth

The actual `88618` helper now has explicit-image-base APIs. Profile8 models
the merge, all private stack transfers and the PACIA/AUTIBSP tail sequence.
The real tail branch at `886A8` reaches the unimplemented generic qsort
entry `6D014`, retaining a strict dependency and its authenticated comparator
pointer. Profile7 keeps its existing Apple Libc algorithm-semantic sort.

## API

`vm_sptm_boot_regions_state_at_reference(bus,base,entry,x,input_known_mask,
sp,return_pc,profile,invoke,opaque,result,state)` exports the known GPR state.
The state layout is `x[31],known_mask,sp,nzcv` (u64), then
`sp_known,nzcv_known` (unsigned32). Unknown caller GPRs remain unknown until
the actual helper produces them; FP and LR must be supplied. `at_reference`
without state takes the ordinary fully declared register ABI, and the old
`reference` wrapper keeps its linked-base signature. Profile7's new State
output is all unknown because its semantic sort has no CPU-state model.

The profile8 architecture contract is:

* action17, `88618`: PACIBSP, operand raw LR, `*out` initially caller SP.
* action21, `88690`: PACIA X16,X17, operand raw X16, `*out` initially X17;
  output is the signed X16 pointer.
* action22, `886A4`: AUTIBSP, operand signed LR restored from this Bus's
  private stack, `*out` initially restored caller SP; output is authenticated
  LR. These actions execute their original words using each recipient's own
  PAuth keys. Unknown actions retain the instruction's strict stop.

The qsort dependency has PC `886A8`, target `6D014`, return_pc equal to the
authenticated original LR and argument mask F:
`(S+A5A60, published_count, 24, signed(S+88750))`. No qsort service executes.
Count0 preserves the actual diagnostic BL `8874C→94A84`, its escaping
stack argument and return PC `88750`.

## New raw function-ABI experiment

`sptm_boot_regions_relocated_check.py` uses the existing independently
produced actual-MMU/full438 ancestor. The target only executes the new
helper words; the saved ancestor is reused with CPU/word/ordered-read proof.
The C independently recomputes its own ancestor, tables and keys before
declaring the same raw helper inputs. The software ABI is separate from an
actual-main caller connection.

Raw five-row descriptors exercise contiguous merge, a zero-page skip,
VA-adjacent/PA-different and PA-adjacent/VA-different rows. Output slots have
raw A5 and distinct padding. The zero-count and unknown-PACIA cases are
separate new inputs. There are no completed region rows, query results,
inventory, root table or saved target registers in the C inputs.

All new results are in the G-backed
`Q/sptm-boot-regions-relocated` junction. The three original targets were
saved before C: normal114 words to `6D014`, count0 thirteen words to
`94A84`, unknown-PACIA107 words to `88690`, totaling234 new original words.
The checker compares every ordered VA/PA access, the complete applicable
physical RAM including private stack, actual PAuth events/keys, strict and
pending-call state, all defined GPR/SP/NZCV, Q0's actual pair load and
preserved Q1..Q31. Profile8 never enters the old PC0 semantic-sort bridge.

The checker exports `fixture`, `declare_inputs`, `abi`, `bind`, `build`,
`rawcall` and `reference(...,continuation=None)`. The continuation receives
the same live context with `regions_result` and `regions_state`.

Run from R in the existing WSL environment:

```sh
/home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_regions_relocated_check.py
```

The build uses `-Wall -Wextra -Werror`. Generic qsort's active-PAuth CPU and
fault behavior is the next helper boundary; the existing profile7 sort
algorithm remains available in its declared semantic domain.

## Saved result

`checks.json` and `C-v2/checks.json` report
`PASS_SPTM_BOOT_REGIONS_RELOCATED`, all three cases. The final C-v2 also
clears the new State for profile7's semantic boundary; C-v1 remains saved.
No original target executes a second time.

| New raw ABI | Words | Ordered accesses | Applicable RAM | PAuth | Stop |
| --- | ---: | ---: | ---: | ---: | --- |
| Merge five descriptors to three rows | 114 | 41 | 85972B | 3 | 6D014 qsort tail dependency |
| Count0 diagnostic | 13 | 4 | 85716B | 1 | 94A84 pending |
| Unknown PACIA domain | 107 | 39 | 85972B | 1 | 88690 status3 strict |

Every listed access, translated VA/PA path, applicable RAM byte and known
architecture field matches. The three targets total234 new original words;
32234 saved ancestor words are proof-reused, zero old guest scopes rerun,
and successful callee services are zero. Targets, raw inputs, firmware word
receipts, final C/header snapshots and per-case differences are preserved in
the new result directory. The old twelve profile7 targets are not rerun.
