# Same-MMU main to DT initialization

The new checker continues the real software-loader/MMU/full438/main-copy Bus
at actualVA `FFFFFE00186F6924` (linked72924). `dt.bind(base=fixups.base(c))`
supplies the complete original helper words; every word is checked against
its source-loader physical backing before target execution. The existing
structured `vm_sptm_dt_initialize_reference(profile8)` runs on the independently
recomputed live C Bus. Its signing/return actions use the ten actual key MSRs
and page tables independently produced by the C ancestor. No successful helper
or copy service is installed.

## Source-template result

`Q/sptm-main-dt-initialize/target.json.gz` preserves156 retired words. The
original whole BootArgs/ADT publication is reused from its unchanged raw
template,21 committed edits, and layout by source-input proof. All24,945+7,289+
245 predecessor words are reused by ordered-read proof; no old guest scope
runs again. The C whole publication component separately parses/builds the
same raw inputs into its own physical reader.

The actual initializer publishes the root/length wrapper and enters directory
lookup, then skip-properties72654 reads the first root property length
`0x80000011` at root+0x28. Its next pointer becomes
`FFFFFE009863C040`, beyond wrapper end `FFFFFE0018688000`.
Actual BL7269C remains pending at79418, actualVA `FFFFFE00186FD418`.
Root is `FFFFFE001863C000`, the node output stays zero, and the earlier main
phase bit remains1. This is the IPSW template's bit31 property-format input;
the pinned m1n1 parser/builder preserves that template flag. Its runtime
`self.u.get_adt()` input is a separate producer dependency.

`C-source-v1/C.json.gz` and `C-source-v1/checks.json` pass all56 ordered
accesses (24 public),372,140 mutable physical bytes, all3 real PACIBSP events,
and the exact diagnostic PC/return boundary. The complete failure Frame and
retired writes remain in the target. The current primary `checks.json` is
regenerated from cached evidence when run; existing passed evidence is retained.

## Explicit software-tree control

`--software-tree` declares a different raw recursive tree: unused/grandchild
followed by chosen/memory-map. No template flag is changed in the main input.
Both the original whole ADT parser/builder and independent C publisher rebuild
this tree; the BootArgs caller/layout and its424-byte raw trailer stay fixed.
The target `software-tree/target.json.gz` executes939 new words, including
recursive skipping and actual strcmp, and returns via RETAB729B8 to73698.
The published node is `FFFFFE001863C0D8`; phase becomes3.

The initial C control (`C-software-v1`) preserves the real failure:136 public
accesses and applicable RAM match, but strcmp's12 PAuth events are absent.
After its owner corrects the shared debug helper, `C-software-v2` passes against
the same saved939-word target: all330 ordered accesses,72,196 mutable physical
bytes, and34 real PAuth events match. This includes every helper stack access,
callee-saved slot and signed LR. `full-stack-offline.json` records the first
all-stack comparison; `Q/sptm-main-dt-initialize/full-stack-checks.json` contains
both final all-stack results, derived offline without another guest/C run.

## CPU and continuation contract

The final comparison covers every access with actual VA/PA walk proofs, all
mutable physical RAM, exact strict/pending arguments, and every real PAuth
event. Helper and caller stacks are included with zero excluded bytes.
No diagnostic argument escapes a private frame in these cases.
The positive original additionally proves X19..X29 and
SP are preserved by the actual retired prologue/epilogue, recorded in
`callee-saved-return-proof.json`.

The helper Result does not export all volatile GPRs or SIMD state. These remain
unknown after the C helper; this checker makes no full volatile CPU equality
claim. Signed LR is reported separately from the raw return PC.

`reference(c,stages,out,continuation=None)` invokes the next continuation before
the ancestor closes the Bus. Its live context adds `dt_bus`, `dt_result`,
`dt_accesses`, `dt_callbacks`, `entry_frame`, `defined_preserved_mask` (X19..29),
and `dt_signed_lr`; the existing reader/domain and earlier producer results
remain available. The next main consumer must overwrite unknown volatile
arguments before using them. Its original Frame is available at
`target['helper_return']`; C does not consume that Frame. The target retains
its complete mutable physical overlays and standard key bank, while the
unchanged MMU register state is the ancestor's actual architecture state.

The original oracle annotates indexed/literal loads and preindex stores from
the architectural before-Frame. An initial fp-alias adapter exception escaped
serialization; the next adapter failure saved53 retired words and their Frame.
`53-word-adapter-checkpoint.json.gz` reconstructs its original-only writes and
the two signed LR stores; execution resumes at the unretired indexed LDRB.
`adapter-experiment.json` records this correction. No completed target is
reexecuted to repair annotation or C behavior.

Run using the established WSL venv from R:

```
python -u -B research/vm_bootstrap/sptm_main_dt_initialize_check.py --reference-name C-source-v1
python -u -B research/vm_bootstrap/sptm_main_dt_initialize_check.py --software-tree --reference-name C-software-v2
```

Builds use `-Wall -Wextra -Werror`; changed shared C needs a new reference-name.
The main result remains the source-template range diagnostic. The software
control supplies the actual return seam for root's next main consumer.
