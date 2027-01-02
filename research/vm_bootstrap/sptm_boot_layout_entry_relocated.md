# Actual layout entry before the BootKC-rs workspace read

`vm_sptm_boot_layout_entry_at_reference` reconstructs ordinary SPTM
`88770..88A78` with an explicit image base. The structured descriptor/group
algorithm reuses the semantics in `research/sptm_startup_memory/boot_layout.c`;
new Bus operations retain the actual instruction PCs and order from
`boot_layout_words.py` and the firmware. This is readable C with structured
loops, not the old word executor.

The scope includes the real PACIBSP, B0-byte private frame and six callee-save
pairs; both phase reads and actual validation branches; parameter publication;
serialized release-LSE phase writes; group20/40 min/max accumulation; linked
backward VA adjustment; excluded rows; isolated placements; final alignment;
initial pool counters and the real `88A54 ->87A74` VA-to-PA call. The normal
boundary is exactly `88A78`, before reading the BootKC-rs workspace. The
ordinary88770 frame remains active and `returned=0`.

## New target-first result

`Q/sptm-boot-layout-entry-relocated/checks.json` and `C-v1/checks.json` record
two PASS cases, **493 new original words**:

| Raw descriptor ABI | Words | Ordered accesses | Real PAuth events | Boundary |
| --- | ---: | ---: | ---: | --- |
| Groups, linked adjustment, excluded row, isolation | 338 | 103 | 3 | `FFFFFE001870CA78` |
| Third row has invalid group60 | 155 | 47 | 1 | strict4, `FFFFFE001870DAA0` |

The positive case visits six rows, assigns five, changes five min/max fields
and shifts two earlier assigned VAs. Phase3 becomes33 hex. The final cursor
is `FFFFFE0026000000`. The invalid-group case retains the first two actual
assignments, their group bounds and phase13 hex, then stops at the genuine
`89AA0` diagnostic boundary. No diagnostic return is supplied.

Every ordered VA/PA access, translation path, PAuth event, standard key,
strict boundary, four layout parameters and exported known GPR/SP/NZCV
matches. SIMD is preserved by these GPR-only routines and matches its raw
input. All **87,388 bytes** of mutable physical RAM agree in each case,
including outer/inner private frames and both signed LR slots.

The common **32,234 original MMU/full438 ancestor words** are reused by CPU,
bound-word and complete ordered-read proof. No passed guest scope was run
again. C independently computes its own ancestor tables, keys and live
backing, then executes this producer. No original output Frame/RAM, old LAB,
page inventory or root table is installed into C. Successful callee services
are zero. Compilation passes `-Wall -Wextra -Werror`.

## Raw function ABI

Each input explicitly supplies the four arguments `(virt,phys,first,size)`:
`FFFFFE0010000000`, `3000000000`, `3000180000`, `10000000` hex. SP and the
31 incoming GPRs are separately declared software function-ABI values on the
existing actual-MMU domain. This is not a same-main caller admission.

The six incoming40-byte descriptors contain raw name, kind, PA, page-count
and flag fields. Assigned VA and padding start as A5; remaining row storage
is likewise raw A5. Incoming phase3, count6, lower-bound accumulator MAX,
upper-bound accumulator0 and isolated accumulator0 are explicit function
inputs, not native initial-state claims. Output slots and caller stack start
as raw storage. The invalid-group variant changes only the third row flags
from41 to61 hex, exercising the new group-validation path.

The original own CPU and independent C each consume their own identical raw
blocks after their own ancestor. No BootKC-rs workspace pointer/span, native
page stock, metadata inventory or produced root is included. The checker
confirms neither `59250` nor `59218` is accessed before the boundary.

## PAuth and the real helper

Profile8 requests action17 at outer `88770`, signing its actual input X30
with caller SP. `8878C` saves that signed LR through the Bus. The outer
function has no RETAB in this prefix.

The nested `87A74` helper signs its actual `88A58` return address, saves its
own signed LR at `87A80`, performs the actual phase and linear VA-to-PA reads,
reloads its signed LR at `87B28`, restores SP and requests action18 at
`87B34`. Original and C execute the real PAuth instructions on their own
MMU/key domains. No high-VA CPU alias or guessed register bank is installed.

The helper's linear branch is part of the passing scope. Its published-row
lookup is a structured transcription of the existing va_pa semantics and
bound helper words; when no row matches, it retains the real `87AF0` root
read and `87AF4 ->8C08C` pending call. It does not supply a root or successful
page-walk result. That active-row/fallback branch is outside these two cases.

Phase LDAPR/LDSETL callbacks retain actual read/write order under an explicit
serialized one-PE Normal-RAM software ABI, preserving all other flag bits.
The ordinary CPU executes the actual original atomic words.

## API and continuation

```
vm_sptm_boot_layout_entry_at_reference(bus,base,entry,x31,sp,ret,profile,
                                      invoke,opaque,result)
vm_sptm_boot_layout_entry_state_at_reference(bus,base,entry,x31,sp,ret,
                                            profile,invoke,opaque,result,state)
```

Result exports pending/strict fields, counts, the four supplied parameters,
descriptor observations, phase and completed-prefix cursor. Partial state
is retained in the Bus; a strict exit exports no invented inner Frame.
State layout is the existing convention:

```
uint64_t x[31],known_mask,sp,nzcv;
unsigned sp_known,nzcv_known;
```

At normal88A78, mask=`3FF80003` exports X0/X1 and X19..X29. X0 is the actual
VA-to-PA result; X1 remains the physical-base argument. X19 is the phase
pointer, X20=`base+5B000`, X21=firstAvailable, X22/X23/X25=`base+59000`,
X26=`base+A5418`, X27=`base+A5000`, X28 preserves its caller value and
X29 is the active outer FP (`entrySP-10`). For a nonempty inventory,
X24=`base+59248`; empty inventory preserves input X24. SP=`entrySP-B0`.
Caller-saved incidental values and LR remain unknown; both actual signed LR
values remain in their own stack storage for later genuine continuation.

Python exports `Result`, `State`/`LayoutState`, `bindlib`, `build`, `fixture`,
`declare_inputs`, `abi`, `rawcall`, `output_known_mask` and
`reference(...,continuation=...)`. `output_known_mask` intersects inherited
X1/X28/X24 knowledge while retaining independently produced values.
The continuation receives `layout_entry_result` and `layout_entry_state`
on that same reader/domain/Bus. Existing main integration calls the C entry
with its own produced arguments, descriptors, phase and SP; it does not call
this software fixture's declaration routine.

Source bindings add `88770..88A78` and `87A74..87B68`. Targets, raw inputs
and words are under the two case directories; passing C source snapshots,
outputs and differences are under `C-v1`.

Run in the existing WSL venv:

```
python -u -B research/vm_bootstrap/sptm_boot_layout_entry_relocated_check.py
```

The result directory is `Q/sptm-boot-layout-entry-relocated`, a junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-boot-layout-entry-relocated`.
`Q=C:/Users/Color_Fox/apple-research-generated/20261210`.
