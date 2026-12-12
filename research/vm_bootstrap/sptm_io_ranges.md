# SPTM DT IO range producer

The21G101 SPTM words `S+8A004..S+8A234`, S=`0xfffffff027000000`,
are implemented as two explicit software component entry ABIs. The first entry
executes real72440 path lookup of `/defaults`, real726A0 property lookup of
`pmap-io-ranges`, checks each24-byte row, writes59138, then stops at the actual
`8A0F4→87334(2, ceil(count*24/16384), 2)` call. Allocation remains pending.

The second entry `8A0F8` takes the caller's explicitly supplied allocation-result
PA in X0. It executes the actual PA→VA row scan or linear branch, writes59130,
repeats both DT queries, copies each24-byte row in the original load/store order,
and stops at `8A230→6D014(dest,count,24,S+86660)`. The count input59138 and
allocation result in this standalone ABI are explicit software inputs. These
two standalone fixtures are separate invocations; they have no fabricated
successful allocator or sorting service between them.

72440/72610/727C4 traversal is structured C with actual PCs.726A0 and strcmp
link the established `sptm_debug_header.c` implementations; no AP SecureDT PC
substitution is used. The range validation/copy algorithm follows
`research/sptm_startup_memory/io_ranges.c`. Immutable file-backed words are
bound in `source.json` against `dt_words.py` where that table supplies them.
No old allocation inventory, MMU bank, PAC tokens or runtime RAM is imported.

Integration:

```python
import sptm_io_ranges_check as io
c = io.fixture(k, template=True)       # original88-row DT with explicit projection
# Or, on an earlier recipient Bus:
g = io.declare_inputs(k, c, tree=whole_raw_adt, tree_address=dt_address,
                     wrapper=wrapper_address, stack=stack_address,
                     physical_start=0x3000000000,
                     physical_end=0x3000400000)
stage = io.abi(c, io.ENTRY)             # 8A004, distinct SPTM component Frame
w, decoded, source = io.bind(k)
```

`Result` matches the fixed `sptm_io_ranges.h`; C symbol is
`vm_sptm_io_ranges_reference`. Link `sptm_io_ranges.c` and
`sptm_debug_header.c`. All calls are reported in `Result.pending`; the component
never calls a successful Invoke callback. Count/pointer/partial writes remain
on the same caller Bus at dependencies and strict read/write faults.

`declare_inputs` adds the whole raw DT, its explicit root-covering16-byte
wrapper, managed PA bounds, raw59130/59138 output storage, immutable literal/
strcmp/guard input windows and a private16KiB stack. Existing recipient bytes
retain ownership; immutable overlapping input bytes must agree. Geometry gives
`tree`, `tree_bytes`, `wrapper`, `sp`, `fp`, `destination`, `allocated_pa`,
`private_ranges`, `post_allocation`. X22 is the full-root wrapper, X24=S+A53F8,
X21=S+A5000, X20/X27=S+59000. Default SP=0xA203E00,
X29=0xA203ED0; this is the enclosing89ED8 caller frame after its prologue.
Its memory-map node is not passed as the DT root.

Default raw DT=0x1B00000, wrapper=0x1B80000. `fixture(template=True)` loads
`../recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload`; the existing
`device_tree.project_template` clears only the86 property-length bit31 markers.
The complete299284-byte tree,88 original rows/2112B numeric payload, and every
projection offset are retained in the input provenance. Actual iBoot conversion
remains an upstream native dependency. `tree=bytes` permits a caller's larger
shared software tree, including its chosen/memory-map node.

For the standalone post-entry use `fixture(k, template=True,
post_allocation=True)` or `declare_inputs(...,post_allocation=True,
post_count=88,allocated_pa=pa,destination=va)` then `abi(c,io.POST)`.
This mode adds raw destination storage and one explicit software translation
row. A composition whose allocator genuinely returns instead uses its resulting
same-Bus PA/metadata/rows and actual caller continuation Frame, without importing
the standalone post-entry outputs. The present first-entry scope stops before
allocator permission/page-table dependencies.

SPTM software CPU is Unicorn MAX/CPU3, profile7, inactive PAuth and opaque
return.8A224 PACIA leaves the comparator's raw pointer under that profile;
the sorting callee remains pending. No MMU/native admission is claimed. A missing
property/short payload follows the actual8A3E0 internal boundary, whose later
initialization suffix is outside this component. Bad row paths keep the actual
94A84 diagnostic dependency; missing input stops exactly before its access.

Run with the existing WSL environment:

```powershell
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_io_ranges_check.py
```

Evidence is under `C:/Users/Color_Fox/apple-research-generated/20261210/sptm-io-ranges/`.
The experiment precedes every new original execution. Each `*-input.json.gz`
and `*-target.json.gz` was saved before C compilation/execution; they are reused
on subsequent checker runs. Seven cases,178561 new original words,17744 public
accesses pass in `checks.json` and `C2/checks.json`:

| Case | Words | Actual dependency |
|---|---:|---|
| firmware-88-row-query |87821|87334;59138=88 |
| software-two-row-query |894|87334;59138=2 |
| software-unaligned-row |865|8AC80→94A84 diagnostic |
| software-two-row-post-allocation |898|6D014;48B copied |
| firmware-88-row-post-allocation |87223|6D014;2112B copied |
| missing-managed-physical-start |853|8A094 strict read5BB40/8B |
| missing-post-translation-row |7|8A120 strict readA5A60/8B |

Comparisons cover complete ordered public accesses, all declared non-private RAM,
strict status/PC/address/width, pending call/return PCs and defined arguments,
pending X0, and architecture event sequence. Private caller/helper stack is
excluded from public replay/RAM comparison. All existing passed original scopes
remain unexecuted. Full allocator return, sorting and the remaining89ED8 body
are downstream dependencies; the full native handoff is upstream.
