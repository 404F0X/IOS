# Actual main arm-io to CTRR on a newly published raw tree

`Q/sptm-main-arm-io-ctrr/checks.json` reports
`PASS_SAME_MAIN_ARM_IO_CTRR`. The actual main continuation executes **9261
new original words**, publishes compatibility flag 0 for the original T8132
string, performs all 12 required CTRR queries, enters `76524`, and publishes
all 12 range globals. Its first strict boundary is the original vendor MSR
at actual **`FFFFFE00186FA6C0`** (`base+766C0`, word **`D518B000`**).
The native protection-register bank is unknown; no pending callee occurs.

The original/C comparison passes all **2048 ordered accesses**, effective
VA/actual PA/page-table walks, **319 real PAuth events**, the attempted vendor
event, all **320486 mutable physical bytes**, exact strict state and the known
entry/arm-io-seam registers. Every helper private stack and signed LR is
included. The `74DB0` original Frame is recorded in the target's `seams` field
and matches the arm-io C state. The CTRR failure exports an empty final state
mask; incidental volatile GPRs/SIMD are not claimed.

## Raw input and complete producer lineage

The fixture starts from `sptm_main_image_descriptors_check.fixture()`. It
retains that fixture's source21 plan, explicit disabled-Aux and TrustCache /
BootArgs controls. Before either original or C whole-ADT publication, it
increments the plain raw root's child count from 2 to 3 and appends a raw
`arm-io` node with `name` and `compatible` properties. The compatible bytes
are read from the original
`DeviceTree.j717ap.im4p.payload:/device-tree/arm-io/compatible`:
`arm-io,t8132\0`. The other root bytes remain unchanged. This appended node
is an explicit software raw-tree declaration; native boot admission remains
false.

Both source and independent C ADT publishers consume this new tree and the
existing raw edits. The actual DT initializer, entropy copies/erasures,
workspace, range/order phase, image/optional/runtime descriptors, arm-io and
CTRR then operate on their own same-recipient results. No completed tree,
query global, descriptor, target RAM or target Frame is supplied to C. The
actual caller SP and all preserved registers flow through the State APIs;
register overrides, query-global overrides and added CTRR bound inputs are
all zero.

The new original stages and their independent C checks are:

| Stage | New original words | Boundary |
| --- | ---: | --- |
| DT initializer | 953 | `73698` |
| first entropy | 875 | `736CC` |
| entropy tail | 914 | `736F4` |
| ASMB/workspace | 17790 | `73914` |
| complete range/order | 13011 | `73B4C` |
| image/optional/runtime | 32297 | `74D38`, 20 descriptors |
| arm-io/CTRR | 9261 | strict `766C0` |

Total: **75101 new original words**. The unchanged physical/MMU/full438,
BootArgs-copy and seed-header ancestor contributes **32514 read-proven words**
(`24945+7289+245+35`) with zero guest reruns. Each changed-input target is
saved before the corresponding independent C comparison. C produces all
ancestors once in its own live reader/domain before continuing into the new
consumer. Frozen source/header snapshots and successful `-Werror` build logs
are under `C-v1`.

## First real architectural dependency

The original firmware provides the four containment sentinels at
`59230/59238 = UINT64_MAX`, `59240/59248 = 0` through the already loaded
SPTM-ro source. The actual flag-0 path reads them and passes both containment
checks. Their producer/source binding is documented separately in
`sptm_ctrr_bounds_producer.md`; this experiment adds no bound values.

The original `76524` prologue executes PACIBSP and stores its signed LR.
All 12 stores at `765A4..76600` retire before the attempted `766C0` MSR.
The original and C use the same existing CTRR vendor-policy implementation
with `community_model=None` and `maintenance_domain=None`; its first event
is unknown and both stop status 3 at that instruction. The original vendor
instruction is not accepted merely because Unicorn can decode it.

## Evidence and reuse

All results use the existing Q-to-G junction:
`Q/sptm-main-arm-io-ctrr` points to
`G:/Hackergame/research/apple-research-results-20261212/sptm-main-arm-io-ctrr`.
The only repository files added are this document and
`sptm_main_arm_io_ctrr_check.py`.

- `experiment.json` declares the hypothesis and rejection criteria before
  the new source/guest run.
- `lineage/input.json.gz` contains the new raw tree and unchanged source plan.
- `lineage/producer/prefix` contains original source publication, immutable
  ancestor proofs and the new DT/first-entropy targets.
- `lineage/{workspace,range}-target.json.gz`, `lineage/target.json.gz` and the
  producer tail target preserve all intervening original scopes.
- Root `target.json.gz` contains the 9261-word arm-io/CTRR trace, original
  Frames, actual PA fetch bindings, all accesses, PAuth/vendor events, keys,
  complete mutable overlays and the strict boundary.
- Root `*-read-proof.json` proves original-only CPU/fetch/read/RAM continuity
  when replaying each saved producer.
- `C-v1/C.json.gz` is one independent complete C lineage; its nested
  `scope='same-main-arm-io-ctrr'` record contains both component results/states.
- `C-v1` includes separate DT, first-entropy, tail, workspace, range and
  descriptor comparisons, followed by `difference.json` and `checks.json`.

The checker exports `fixture()`, `prepare(c,out)`,
`reference(c,stages,out)` and `find(g)`. `prepare` returns the raw/full input,
original ancestor stages, original-only `74D38` parent and the tail/workspace/
range/descriptor targets. It reconstructs the original parent by proving saved reads/fetches;
the C path always recomputes from raw inputs. `find` locates the final
arm-io/CTRR record in a saved C lineage.

Reproduce in the existing WSL environment from IOS:

```text
python -u -B research/vm_bootstrap/sptm_main_arm_io_ctrr_check.py --reference-name C-v1
```

Existing original targets and C results are cached. Changed C/header code
requires a fresh reference name. Advancing past `766C0` requires an explicit
vendor protection-register semantic; native register state remains unknown.
