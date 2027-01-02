# SPTM boot-argument constructor on the retained source state

Target: T8132 SPTM from iPadOS 17.6.1. Offsets below are relative to
`S = 0xFFFFFE0018684000`; they name instructions in the preserved target image.

The implementation in `sptm_boot_args_state.c/.h` binds the real caller
`75D50 BL 75E14`, constructor words, DT property helper and shared-export
suffix. It uses the supplied actor's CPU, RAM, translation roots, signed stack
and architecture provider. The checker selects the constructor's actual BL as
an **explicit function ABI**; the continuous main caller currently remains at
the UAT missing-`/arm-io/sgx` diagnostic.

## Executed constructor

| Scope | New target words | Ordered memory accesses | Result |
| --- | ---: | ---: | --- |
| Body from actual BL | 2715 | 595 | Before `760F0 MRS CNTVCTSS_EL0` |
| Declared-counter tail | 7 | 9 | Real `76108 RETAB` to `75D54` |

The body records 83 architecture events; the tail records two. Three
constructor PA-to-VA lookups resolve through the actor's existing inline
inventory. The fallback resolver is available through
`vm_sptm_physical_record_va_reference`; this positive constructor did not
call that fallback.

Important fields in the argument object at `S+A5018`:

| Offset | Width | Actual producer and retained value |
| --- | ---: | --- |
| `+108` | 8 | Shared-export root PA `30086A8000` |
| `+110` | 8 | Shared-export VA `FFFFFE003E004000` |
| `+128` | 4 | Summary-record count `77` |
| `+130` | 8 | Summary-record table `FFFFFE00186A4000` |
| `+138` | 8 | Raw I/O-table VA `FFFFFE003E1E8000` |
| `+140` | 4 | Raw I/O-row count `88` |
| `+180` | 8 | Counter supplied at the actual `760F0` instruction |

The raw I/O table has 88 rows of 24 bytes. The 77 summary records describe
70 ordinary ranges (269 pages) and seven SKIO ranges. Their counts have
different meanings.

The tail requires `--counter`; the positive software case supplies
`0x0123456789ABCDEF` to both actors. This is a declared external ABI input,
not a captured native M4 counter. C obtains it through Bus.action at the
bound word `D53BE0C9`. A missing provider stops at `760F0` with status 3,
zero RAM accesses and the retained CPU unchanged.

Saved callee-register values are loaded from each actor's actual stack.
Known-bit tags come from that actor's retained entry, including the LR
created by the actual BL/PACIBSP. The tested restored callee mask is
`21F80000`. Padding and all argument bytes outside the real stores remain
unchanged. Full SIMD comparison and the native AP world transition are pending.

## Physical-address fallback

`sptm_physical_record_va.c/.h` implements the actual `8D558` resolver.
With phase bit 11 clear it reads the original inventory and scan bound,
preserves the 14-bit page offset, restores its signed stack and returns
through RETAB.

| Explicit function ABI | New target words | Ordered accesses | Result |
| --- | ---: | ---: | --- |
| PA `281020123` | 45 | 21 | VA `FFFFFE004A060123`, offset `123` preserved |
| PA `3000000000` | 2668 | 599 | Actual `8D658 BL 94A84` diagnostic |

The phase-bit-11 path now uses the firmware's signed `8D520` comparator and
shared `6CF54` binary search through additive callback APIs. The default
resolver remains independently linkable; default SART users retain their
existing comparator and link dependencies.

| Binary-search function ABI | New target words | Ordered accesses | Result |
| --- | ---: | ---: | --- |
| PA `281020123` | 274 | 67 | Seven authenticated BLRAA comparisons, same VA and page offset |
| PA `3000000000` | 224 | 51 | Six comparisons, actual `8D658 BL 94A84` diagnostic |

Both actors retain their own existing 77 summary records in their existing
order. The explicit ABI changes only the eight-byte phase word from `37F`
to `B7F`; the actual startup producer of bit11 remains pending. This scope
has `actual_main=false`. The checker is
`sptm_physical_record_va_check.py --binary`. The passed linear scopes were
not rerun.

## Constructor return and world exit

The retained return address is75D54. Its caller prepares the world-exit
path through60E50. The target word at60EB0 is **GEXIT `00201400`**;
the already supported GENTER at6B8AC is the different word `00201420`.
The pinned m1n1 patcher defines both separately at lines312/313 and
dispatches GEXIT to the original `hv_gxf_gexit` body.

That body requires the SPTM context and reads its saved ELR/SPSR/ASPSR.
When ASPSR is unguarded it switches to the XNU context before returning
the physical PSTATE and updating PAC controls. A world-frame result
must carry PC, SP and PSTATE together; treating it as a PC-only branch
would discard real architectural changes. Native AP handoff remains
a separate dependency from this software function-ABI continuation.

`sptm_boot_args_return.c/.h` now executes the retained caller and original
source GEXIT on each actor's own handle. The comparison passes49 caller
instructions plus five actual-CPU maintenance instructions, five memory
accesses and13 architecture events. Maintenance executes DSB, TLBI, DSB,
ISB and the PAC update's second ISB on the retained CPU.

The actual software frame changes from SP `FFFFFE003E0A0000` to
`FFFFFE001873FF30` and PSTATE `200003C4` to `600003C4`. The source context
changes from SPTM to XNU. PC becomes zero because this function-ABI inventory
still has zero at586F0; execution stops at that unbound entry with status4.
The complete Args object, explicit counter, current CPU keys and roots match.
The checker is `sptm_boot_args_return_check.py`.

The XNU exit target has its own real producer at75088..750D8:

1. Required DT helper72858 reads `BootKC-entry` (75094) and `BootKC-ro`
   (750A8), each as the original 16-byte memory-map pair.
2. The real872B0 helper translates the BootKC-ro PA through the current
   phase/alias inventory; it can fall back to8D558.
3. The required `BootKC-virt` pair is read at750C4. Instructions750CC/750D0
   compute `translated(BootKC-ro.base) + BootKC-entry.base - BootKC-virt.base`.
4. 750D8 stores that value to586F0. 60E70 loads it and60E74 writes ELR_GL1.

This is distinct from the CL4 target produced at75030 into586E0. Both
producers lie after the continuous main's current UAT boundary.
The source loader also keeps computed entry/slide fields unpublished when
its runtime-blob prefix is incomplete; see `sptm_loader_plan.md` and the
existing separate late-publication implementation.

## File-derived BootKC target and its ABI composition

`sptm_boot_entry_targets.c/.h` now executes75088..750D8 with the existing
DT and PA-to-VA services. The unchanged-input missing-entry case executes
1717 words/302 accesses/53 PAC events to the actual72904 BL94A44.

The positive component input is produced by `sptm_boot_entry_inputs.py`.
Each actor rebuilds its own live ADT using the already checked original
codec or independent C writer. Two explicit, file-computed/unpublished
parameters are added: BootKC-entry=`38C0000`, BootKC-virt=zero. Its own
BootKC-ro PA and mapping are retained. The tree grows18728 to18832 bytes
inside311296-byte capacity; the chosen/memory-map address, query range,
existing properties and cleared entropy bytes remain valid.

The original/C positive producer executes4472 words,835 accesses and136
architecture events. Its actual750D8 store publishes586F0=
`FFFFFE003BF48000` in this component ABI. Actual source21 main publication
still requires the missing runtime blobs.

`sptm_boot_entry_handoff_check.py` consumes those two own-recipient producer
states, selects the actual constructor BL75D50 as an explicit ABI connection,
and executes the constructor, declared-counter tail and source GEXIT. These
new inputs execute2776 instructions, including five source maintenance
helpers, and609 memory accesses. Both GEXIT frames reach the actual produced
`FFFFFE003BF48000`; Args, own keys and roots remain consistent.

The new exit mapping resolves that address to PA `300496C000`. Both actors'
first64 bytes exactly match the same KC file at offset `38C0000`, original
linked entry `FFFFFE000A8C4000`. This backing inspection executes no kernel
instruction. The caller interval750DC..75D50 remains an explicit connection
gap, and the continuous main still stops at its UAT input boundary.

Each own GEXIT state now continues directly into the mapped XNU cold entry,
dual stack producers and first signed KC fixup. The successor's4681 new
instructions and retained boundaries are documented in
[sptm_xnu_startup.md](sptm_xnu_startup.md).

## Evidence and replay inputs

Results retain the original execution and independent C execution, each
actor's input/state, target-word bindings, architecture inputs, ordered
VA-to-PA accesses, known CPU tags and all mutable RAM.

- `Q/sptm-boot-args-state/new-source-abi/{checks.json,fields.json,target.json.gz,C-v1/}`
- `Q/sptm-boot-args-state/new-source-abi/tail/{checks.json,fields.json,target.json.gz,C-v1/}`
- `Q/sptm-physical-record-va/source-abi/{positive,negative}/`
- `Q/sptm-physical-record-va/binary-abi/{positive,negative}/`
- `Q/sptm-bsearch-state/api/build.json` records strict standalone linking.
- `Q/sptm-boot-args-state/new-source-abi/tail/return/entry-target-binding.json`
  binds the future BootKC target producer to its raw words without executing it.
- `Q/sptm-boot-args-state/new-source-abi/tail/return/actual-source-maintenance/`
  retains the passed caller/GEXIT frame and maintenance execution evidence.
- `Q/sptm-boot-entry-targets/new-source-abi/{missing-entry,positive,file-computed-inputs}/`
  retains the actual target producer and both own-input writer receipts.
- `Q/sptm-boot-entry-targets/new-source-abi/positive/handoff/`
  retains the constructor/tail/GEXIT composition and `exit/entry-backing.json`.

`Q` is the generated-results root recorded in STATE.md. These scopes consume
the preserved source-published ANS/NVMe predecessor; they execute no old
guest prefix. Recovery archives carry the checkpoints and their dependencies.
