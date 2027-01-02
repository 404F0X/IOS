# Source-published BootArgs versus the real SPTM consumers

`Q/sptm-loader-handoff-publication/handoff-checks.json` reports
`PASS_SPTM_LOADER_HANDOFF_ALL`: three new scopes, 409 actual guest words.
The **earliest revision-3 boundary is cold entry 6B01C**, not the later main
copy. Revision is a preserved explicit raw caller input. The pinned m1n1
writer supports revision1/2/3; only the selected r2 input produces736 bytes.

| New scope | Original words | Strict boundary | C evidence |
| --- | ---: | --- | --- |
| r2 source -> main73670 function ABI |162|6BBF0, PA`300907C2E0`,8B|`C-v2/checks.json` |
| r3 source -> main73670 function ABI |239|6BC04, PA`300907C480`,8B|`revision3/C-r3-v1/checks.json` |
| r3 source -> actual physical cold entry |8|6B01C, PA`300907C480`,8B|`revision3/cold-entry/C-cold-v1/checks.json` |

All original targets were saved before independent C execution. Every source
producer starts from raw input and publishes into that runner's own recipient.
No original completed tree, BootArgs bytes, Frame, RAM, CPU bank or PAuth keys
are supplied to the C side. Old passed guest/source/C check suites were not
rerun. The previously validated algorithms are used as dependencies in this
new publication-domain composition.

## What the producer actually publishes

`sptm_loader_handoff.produce(raw_inputs, recipient_read, recipient_write,
source_services)` performs the tail allocation/copies, late fields and actual
2252 BootArgs writer, then the explicit2327..2330 final-ADT data component.
`source_services['implementation']` selects unchanged original AST or the
independent tail/late algorithms and existing C oslog/BootArgs/ADT components.
It also supplies original host `devtree_size`, and on the C side the existing
late component callbacks and final ADT library. The API preserves the raw
BootArgs revision. `fixture(revision=2|3)` declares complete software r2/r3
caller fields before either writer runs; it supplies no post-structure trailer.

The successful result includes entryPA, BootArgs address/reservation/retired
length, ADT address/retired length, top, rows/map, ordered effects and exact
write records, plus complete partial producer states if a stage fails. Its
actual publications are:

- BootArgs slot`0x300907c000`, reservation`0x4000`; r2 publishes`0x2e0=736B`,
  r3 publishes`0x480=1152B` by the original1837 branch.
- Final ADT at`0x300863c000`,3664B; software top`0x3009080000`.
- The selected software runtime inventory is copied in original order.
  Source cl4-entropy remains192B, TrustCache length remainsF600 with itsA00
  allocation gap. No compatibility rewrite, Aux sentinel or entropy128 edit
  is added. Current raw blobs, resolved small tree, love and deterministic
  entropy are explicitly software inputs, not native runtime observations.

Only actual `recipient_write` calls publish bytes. Test A5 storage, reserved
BootArgs space and the extra424/8B are never copied into the recipient.
`PublishedBootArgs` additionally guards every read in the reserved span against
the byte registry made solely from actual BootArgs writer retirement records.
It checks underlying values for published bytes and rejects all other bytes,
even if the CPU's mapped host page exists.

## Earliest r3 cold boundary

The new cold scope starts at source-produced physical entryPA, X0 equal to
this producer's BootArgs slot, explicit SP`77770000`, EL1/MMU-off software CPU.
The actual source-backed instructions branch68388 ->6B000, execute two standard
MSRs, retain X20, zero X5, read the first64 BootArgs bits and compare signed
against3. For the explicit revision3/version0 raw input,6B018 takes the path
that reads the debug-record pointer at BootArgs+480. The source r3 writer ends
at that exact address, so physical PC`0x30086ef01c` strictly reads missing
`0x300907c480/8B`.

The independent side directly calls the existing
`vm_sptm_entry_seed_reference`; no seed algorithm is reimplemented. Its two
standard MSR action requests execute their bound original words on a fresh
explicit software CPU. Full publication/RAM, one retired read, both actual
MSRs, defined GPR mask`100021`, PC/SP/NZCV/PSTATE/SCTLR and exact strict failure
match. All21304 mutable physical bytes match. No tables, PAuth setup, MMU or
main instruction is reached, and no debug-record pointer or zero is supplied.

## Later main-copy ABI controls

These controls explicitly enter main73670 after the existing raw software
MMU/full438 ancestor; only X1 is constrained to this own producer's high-VA
BootArgs pointer. They are function/data ABI controls, not a claim that a r3
cold entry passed its missing pointer. The32234 old ancestor words are reused
by existing full-read proof; independent C recomputes its own ancestor and
keeps its own keys/page tables live.

Both cases execute the actual phase-bit1 publication, real PACIBSP, and
vector memmove requesting`0x488=1160B` to internal S+58258. r2 stops at actual
VA`FFFFFE00186EFBF0` (linked6BBF0), unpublished copy interval
`[300907C2E0,300907C488)`,424B. It has736 retired store bytes, including vector
overlap, and712 unique destination bytes. r3 stops at actual
VA`FFFFFE00186EFC04` (linked6BC04), interval`[300907C480,300907C488)`,8B, with
1120 retired store bytes. Neither reaches RETAB or the DT initializer.

All189/289 ordered VA/PA accesses, page-walk paths, complete90868/91668 mutable
physical bytes, actual signing event, keys, SP/NZCV, all SIMD at the fault and
every known GPR match. No private stack/RAM access is excluded. X6 is untouched
by this vector path and remains unknown under the ancestor C API; the initial
`C-v1` failure incorrectly promoted it to known. That artifact is retained;
`C-v2` fixes the exported mask without changing guest instructions or C data
semantics, and reuses the saved162-word target.

## Evidence, commands and remaining connection

Q is a junction to
`G:/Hackergame/research/apple-research-results-20261212/sptm-loader-handoff-publication`.
Each scope has experiment/raw input, source-original producer records, target,
C source snapshots/results and checks. The checker exports `fixture`,
`source_services`, `original`, `reference`, `cold_original`, `cold_reference`.

```text
python -u -B research/vm_bootstrap/sptm_loader_handoff_check.py --reference-name C-v2
python -u -B research/vm_bootstrap/sptm_loader_handoff_check.py --revision 3 --reference-name C-r3-v1
python -u -B research/vm_bootstrap/sptm_loader_handoff_check.py --revision 3 --cold-entry --reference-name C-cold-v1
```

Commands identify saved versions; unchanged passed scopes need no rerun.
Changed checker snapshots require a fresh reference-name. Native revision,
extra debug-record pointer, complete native caller BootArgs/resolved ADT,
runtime blobs/LPOL/entropy and the loader2254..2325 hardware connection remain
inputs. The later source192B/target128B entropy and TrustCache adjacency
conflicts are preserved and have not been reached by these consumers.
