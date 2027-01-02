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
excluded from public replay/RAM comparison.

## Live J717AP continuation (21G101)

`sptm_io_live_check.py` continues the two independent 8A004 snapshots from
`sptm_io_inventory_check.py`. Each uses its own stack, page tables, allocator,
software register banks and authentication keys. The retained analysis ADT
contains no `/defaults`. It reaches the diagnostic call at 8AE00 after
1,525 instructions and 426 accesses. The callee at 94A84 is pending.

For the second path, `sptm_io_defaults_input.py` appends the 3,344-byte
`/defaults` subtree from the J717AP firmware template and increments the
root child count at 8A004. It clears the template's length marker on copied
properties and uses the existing loader reservation. The tree grows from
12,420 to 15,764 bytes. This branch inherits the single-PE software controls
and has no observed runtime ADT or native handoff to XNU.

| Original execution | Words | Ordered accesses | Architecture events | Produced state |
|---|---:|---:|---:|---|
| 8A004 → 87334 | 9,412 | 1,614 | 190 | 88 rows, allocator arguments 2, 1, 2 |
| 87334 → 8A0F8 | 1,764 | 2,205 | 16 | One kind-2 page at PA `3009264000` |
| 8A0F8 → 6D014 | 8,814 | 1,884 | 191 | 2,112 bytes at VA `FFFFFE003E1E8000` |
| 6D014 → 8A234 | 32,125 | 11,902 | 647 | 527 calls to 86660 and 175 swaps |

The copy re-reads the property and publishes the pointer at S+59130 and
the count at S+59138. The signed callback comes from the executed 8A224.
The sorted multiset matches every 24-byte firmware row including attributes
and signature. Adjacent out-of-order pairs fall from 27 to zero. Comparisons
cover ordered accesses and translations, mutable RAM, architecture events,
known GPRs, SP and NZCV. The C string helper leaves some volatile registers
unknown. These stages do not compare SIMD state.

Snapshots are under `sptm-entry-slot-cpu/io-ranges/<stage>`. The corrected
`copy/C-v2` reports the observed count in the C result as well as RAM. Its
continuation state matches the earlier input to `sort/C-v1` byte for byte.

### From 88 ranges to 77 records

`sptm_io_records_check.py` continues each side from the sorting return at
8A234 to 8A3E0. The caller reads each 24-byte range in sorted order. It
emits a 16-byte record for the SKIO signature or attribute bit 14. It
increments the count at S+594C8 after processing each selected range.

| Input group | Rows | Record kind at +2 | Page offset at +4 |
|---|---:|---:|---|
| Ordinary, attribute bit 14 set | 70 | 0x1A | Running page count before 8829C |
| SKIO | 7 | 0x36 | 0xFFFFFFFF |
| Other | 11 | — | — |

Both emitted kinds carry the physical page number at +8, the page count at
+12 and a byte of value 7 at +14. The normal mapper advances the cursor by
269 pages of 16 KiB, from index 24 to 293. On each side an independent
walk from the saved TTBR1 root matched all 269 level-3 translations to the
input physical ranges. The walk reads RAM descriptors only. The device
contents and live I/O behavior remain unknown.

The full segment retires 161,374 target instructions and matches 50,749
ordered accesses, 2,572 events and 2,495,886 bytes of mutable RAM. There
are 70 commit barrier pairs in the single-PE RAM model. After all 87
adjacent checks, the next instruction is the first descriptor setup at
8A3E0. See `sptm-entry-slot-cpu/io-records/C-v1/checks.json`.

### First registered device (SART)

`sptm_io_owner_check.py` takes the first descriptor from S+5B5D0. Its two
size fields encode one 312-byte record. The guarded CPU reads use the
saved GXF status and the SCXTNUM_EL1 host slot populated at 6B838 through
the pinned m1n1 TPIDR_GL2 remap. Both actors share those register semantics.
Each reads its own retained bank and supplies its own pointers and keys.

| Stage | Words | Accesses | Result |
|---|---:|---:|---|
| 8A3E0 → 87334 | 63 | 26 | Store owner field 2, request (10, 1, 2) |
| 87334 → 8D6CC | 1,764 | 2,205 | Allocate one kind-10 page at PA `3009268000` |
| 8D6CC → 8E56C | 47 | 20 | Publish VA `FFFFFE003E1EC000` in slot 1 |
| 8E56C → 7A604 | 95 | 43 | Register entry zero, retrieve it and publish S+58AB0 |
| 7A604 → 7A630 | 3,147 | 961 | Find `arm-io`, then return W0 = 0xFFFFFFFF for `arm-io/sart-ans` |

The firmware's BLRAA selects 7A5A8 using the descriptor value loaded at
8E564. The first entry carries owner ID 1 and a pointer to the string
`SART`. The registration routine increases the slot's record count from
zero to one. The callback then retrieves that exact record and clears its
fields at +0x132 and +0x110. The recursive device-tree walk retains the
cursor shared by sibling subtrees and restores each signed stack frame.
The corresponding data is in `sptm-entry-slot-cpu/io-owner/<stage>`.

### Why the SART lookup stops

The reduced analysis tree contains `arm-io` and lacks its `sart-ans` child.
The actual caller takes nine further instructions, stores the error arguments
and calls the diagnostic at 94A84. That is the current end of the continuous
software path. From the explicit 8A004 defaults projection through this call,
the 11 matched stages account for 218,614 original instructions, 71,612
ordered accesses and 3,775 architecture events.

`sptm_io_sart_check.py` also starts two isolated copies at 7A604 with the
full 299,284-byte J717AP firmware template. The adapter clears 86 property
length markers. Each copy uses the original wrapper and the existing
311,296-byte reservation. The lookup returns the address of the serialized
`arm-io/sart-ans` node after 75,758 instructions. A further 113 instructions
read its four-byte `sart-version` and store 3 at record offset +0x114.
Both comparisons cover 15,610 ordered accesses and 2,570 architecture
events in total. The isolated copies end at 7A684. Their input replaces the
earlier tree contents, so the checkpoints are marked `isolated_lookup_only`.
The live device's boot-time tree and hardware state remain outstanding.

The three results are in `io-owner/sart/{missing,template,version}/C-v1/checks.json`.

### SART address translation

`sptm_sart_parse_check.py` continues the template experiment from 7A684.
It reads the 16-byte `reg` property through the shared 726A0 implementation
and stores the 0xC000-byte aperture size at record +0x120. The requested
address is `0x285C50000` in the device-tree bus address space.

`sptm_sart_translate_check.py` executes 8E674 on each side. It uses the
actual 72440 path lookup and 726A0 property lookup for the root address
widths and the `arm-io/ranges` tuples. The first tuple maps bus base zero
to physical base `0x200000000`, so the result is `0x485C50000`. The real
RETAB returns at 7A6E0. This is a 16,021-instruction, 2,745-access comparison.
The caller then finds no `exclusive-bounds`, writes the byte at S+589A8
and requests 8D8F8 with that physical address, three pages and mode zero.

The property API now exposes separate state entries for 72440 and 726A0.
Both retain the current Bus, private stack, signed LR and exact return PC.
The failed first `reg/C-v1` run passed an out-of-range caller boundary.
The corrected driver uses the actual pending call and passes at `C-v2`.

### Earlier publication of I/O nodes

`sptm_io_boot_tree.py` constructs an additional input branch at 896A8,
before the second DT initialization and the first CPU lookup. It appends
the 284-byte firmware `sart-ans` subtree under the existing `arm-io`,
then adds `cpus` and `defaults` at the root. Each actor's own serializer
produces the tree, and its own RAM receives three deltas at offsets
4, 1788 and 1888. The serialized tree grows from 1,888 to 16,048 bytes.

`sptm_io_boot_cpu_check.py` executes the affected second initialization
and CPU lookup on that branch. Both comparisons pass with 5,705
instructions and 1,385 accesses. CPU0's record is S+9C030 and its three
resource lengths correspond to 3, 17 and 4 pages. The results are under
`sptm-entry-slot-cpu/io-boot-tree/{branch,dt,lookup}`.

The reduced input still needs its parent address properties before the
first query. Its root has `name`, and `arm-io` has `name` and `compatible`.
SPTM's 8E674 needs the root address-cell widths and the arm-io ranges.
Those properties move existing child nodes when serialized. The next
publication point is 73670, before the first DT initialization has cached
node addresses.

`sptm_io_source_tree_check.py` now implements that earlier publication.
It copies the five property payloads from the J717AP template into the
existing publication edits. The original and C serializers produce the
2,732-byte tree before the first 72924 lookup. Copy and DT initialization
then match through 73698 with 1,226 instructions, 628 accesses and 92,024
bytes of mutable RAM. The original physical prefix supplies the same
natural source pointer. Results are in `io-source-tree/checks.json`.
`sptm_io_source_layout_check.py` consumes this tree from each actor's
retained first-DT return. Header, entropy, workspace, range/image
descriptors, arm-io/CTRR and layout execute through 88A78. The seven
comparisons match 75,496 new instructions and 257,778 ordered accesses,
including each actor's source protection bank. The earlier 1,226
instructions are read from their saved checkpoints. Results are at
`io-source-layout/checks.json`. Its new layout must next feed the table
inventory and CPU continuations.

`sptm_io_source_tables_check.py` now takes the new 88A78 recipient to
89094. This run executes 712,124 original instructions and proves a further
5,903,175 saved instructions against all their current reads. It performs
34,798 reservations and 20 commits. The 13,287 mapped pages, ordered
translated accesses, known CPU state, keys and 1,039,198 mutable bytes
match the independently recomputed C result. Original execution accounts
for 539,780 inventory instructions and 172,344 commit instructions.
Its checkpoints are in `io-source-tables`.

`sptm_io_source_cpu_check.py` next carries these tables through region
coalescing, root installation and pointer relocation to 896A8. Its
explicit parent arguments keep every continuation on the new source
branch. The original J717AP sart/cpus/defaults tail is appended there
without moving earlier runtime nodes. The serialized tree is 16,892
bytes. Second DT initialization matches 982 instructions and 330 accesses,
and CPU0 lookup matches 4,890 instructions and 1,080 accesses.

The same new branch then completes resource mappings and CPU initialization.
The first stack page accounts for 1,834 instructions, followed by 115,712
instructions and 142,272 accesses for the remaining 64 allocations.
All ten CPU records receive their stack/context pointers and phase
becomes 0x37F. Its last checkpoint is
`io-source-cpu/lookup/reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks`,
with 2,135,186 mutable bytes. The next continuation consumes this exact
74F90 checkpoint for SPRR/GXF and guarded setup.

`sptm_io_source_guarded_check.py` now executes that continuation to
8A004 with 38,348 instructions and 46,744 accesses. The first control
initializer handoff follows its actual stop at 75634. The earlier
five source-backed stages and saved thread-pointer target are reused.

`sptm_io_source_ranges_check.py --through records` consumes the
already-present defaults node with zero tree publications at 8A004.
It matches 213,727 instructions and 68,366 accesses through 8A3E0.
The inherited 88 rows produce 70 ordinary mappings covering 269 pages,
seven SKIO summaries and eleven skipped rows, for 77 records total.
Both actors retain their own roots, source bank and tree. Final mutable
RAM is 2,497,014 bytes. Target SIMD registers may change through the
real helper calls; the existing C API compares defined GPRs and all RAM
without exporting a complete SIMD bank.

`sptm_io_source_sart_check.py` now consumes those 77 records. The
owner request, allocation, publication, authenticated callback and
lookup run directly on the inherited tree. At 7A630 the lookup returns
one and finds `sart-ans` at `FFFFFE001863CAAC`. The normal version
path then writes 3 at record `FFFFFE003E1EC000` +0x114.
These six stages match 5,884 instructions and 3,454 accesses, ending
at 7A684 with 2,513,425 mutable bytes. There is no tree publication at
8A004 or 7A604 on this branch. Results are in `io-source-owner`.

### Resolve the SART aperture

The template continuation reaches the existing-mapping branch of 8D8F8.
It finds the 0xC000-byte SRT3 range at physical `0x485C50000` and its
kind-0x1A record. The real 6CF54 binary search executes five authenticated
calls to the existing 86660 range comparator. It publishes owner ID 1
and returns virtual address `FFFFFE004A348000` at 7A728. Each side's
own TTBR1 walk resolves all three pages to the expected physical pages.
The 757 original instructions and 193 accesses match at `sart/map/C-v2`.

The initial C attempt stopped because the architecture adapter's opcode
list omitted BLRAA X20,X17. The corrected list admits the bound D73F0A91
word. The failed `C-v1` snapshot is retained alongside the passing result.

`sptm_sart_return_check.py` completes the callback from 7A728. The
actual stores publish that virtual address at record +0x118, choose the
version-three operations table at S+FBD8 and clear the flags at +0x130.
The real signed return at 7A774 reaches 8E570 with status zero and the
original caller's stack. The 20 instructions, 13 accesses and one RETAB
event match at `sart/return/C-v1/checks.json`. Saved-register known bits
come from each actor's own callback-entry snapshot. The translated and
mapped branch retains its explicit full-template input.

`sptm_sart_dispatch_check.py` then executes 8E570 through the owner
return at 8A3F8. It authenticates the runtime handler, registers
S+8EFC8 with flags 2, restores the owner context to 8 and returns X0=5.
The 64 original instructions, 25 accesses and nine architecture events
match, including PACIZA and XPACI on each actor's own CPU. The next
caller operation selects the descriptor at S+5B670.

### Next owner: NVMe

`sptm_io_next_owner_check.py` continues from 8A3F8 and resolves that
descriptor's name to `NVMe`. Its count is one, stride is 0x7C0 and
runtime index is six. The existing owner implementation now accepts
the actual 8E4C0 entry, so this descriptor follows its own prologue and
kind-0x0A allocation. It publishes owner ID two at
`FFFFFE003E1F0000` and stops at the real 8E56C BLRAA with its signed
callback still in X8. The 1,872 original instructions, 2,250 accesses
and 23 architecture events match. The callback target is S+78338.
These results inherit the explicit SART template branch, before any
NVMe hardware operation.

`sptm_nvme_initialize_check.py` authenticates that callback and enters
78338. It registers and retrieves its record through the new live
8D7E0/8DD0C state entries, then publishes S+58978. The actual DT queries
consume `/defaults/nvme-iboot-sptm-security`,
`/arm-io/ans` properties and `chosen/carveout-memory-map`, including
two 8E674 translations. The 185,272 original instructions, 30,460
accesses and 4,393 architecture events match through the pending
6CEF0 call. The formatter receives `region-id-%d`, the actual stack
argument 55 and capacity 32. Its signed caller return is 788A8.
The record remains `FFFFFE003E1F0000`. The comparison includes the
vector zero stores through their RAM accesses, and does not export
the complete SIMD bank. Results are at
`io-owner/next-owner/nvme/C-v1/checks.json`.

`sptm_format_decimal_check.py` completes this actual formatting call.
It produces `region-id-55\0` with return value 12 and returns at 788A8
while keeping the 78874 wrapper frame. The 801 instructions, 272 accesses
and 16 architecture events match. Other formatter branches retain their
actual unsupported PC.

`sptm_nvme_resume_check.py` then returns from the wrapper and queries
that key. The template has no `region-id-55` property, so the normal
branch initializes the queue state for 64 entries. It calls 8D674 with
eight pages, and the real 8D6C8 BL reaches 87334 with arguments
(kind=10, pages=8, pool=2), LR=8D6CC. These 653 instructions, 264 accesses
and ten events match. The new 8D674 entry reuses the existing owner
implementation. Its own PACIBSP callback captures the caller's saved
known bits for the later authenticated return.

`sptm_nvme_queue_pages_check.py` completes that actual request through
the new `vm_sptm_nvme_queue_pages_allocate` entry. The original
8753C metadata/clear/permission loop runs for all eight pages before
the real allocator RETAB at 87708 returns to 8D6CC. The pool counter
increases once by eight, each metadata kind is 0x0A and every page
resolves through its own actor's TTBR1 to the contiguous physical
allocation at `3009270000`. All eight pages contain zero at this point.
The 13,706 instructions and 17,423 accesses match, including eight
actual translation-maintenance issues. Results are at
`nvme/resume/queue-pages/C-v1/checks.json`.

`sptm_nvme_queue_publish_check.py` returns all eight pages through the
actual 8D674 frame. It restores the saved-register known bits from that
actor's own call entry, marks the pages with owner ID two and returns
to 78654. The following VA-to-PA query and two existing mapping lookups
publish the queue's physical and virtual pointers. The 1,874 original
instructions, 497 accesses and 31 architecture events match through
the next real 87334 request: kind 10, one page, pool two. That new
8D674 frame will return to 78710. Results are at
`nvme/queue-publish/C-v1/checks.json`.

`sptm_nvme_ring_initialize_check.py` completes the following one-page
request and returns through 8D674 to 78710. It publishes the ring head
at `FFFFFE003E214000` and tail at `FFFFFE003E216000`, backed by
PA `3009290000`. The stack guard compares equal, the original
callee-save frame is restored and 78770 RETAB returns to 8E570 with
status zero. The 1,824 instructions, 2,238 accesses and 18 events match,
with no pending call and no MMIO access. The second 8D674 saved-tag
capture is at `queue-publish/C-v2/queue-call-entry-tags.json`; that
C-only update retains the original target and C-v1. The ring result
is at `ring-initialize/C-v1/checks.json` and keeps this branch's
explicit template provenance.

### SART on the inherited source tree

`sptm_io_source_sart_check.py` consumes the new
`io-source-ranges/records` checkpoint. Its five owner/lookup/version
stages execute 5,884 instructions and 3,454 accesses to 7A684. The
existing tree contains the SART node published at 896A8, and its
version three is written to the new owner record. These stages keep
the root and arm-io address properties published before the first
DT initialization.

`sptm_io_source_sart_finish_check.py` then feeds each actor's own
checkpoint into the six existing SART implementations. Reg parsing,
bus-address translation, mapping request, existing-range mapping,
callback return and dispatcher return execute another 3,510 original
instructions and 962 accesses, ending at 8A3F8. The original and C
paths agree on 2,513,442 mutable bytes, known CPU state, ordered
accesses, authentication events and the source-register bank.

These source results have `actual_main=true`, `inherited_ADT=true`
and `explicit_defaults_input_at_8A004=false`. No full-template
replacement is made at the callback. The retained original template
branch and its downstream NVMe results remain separately identified.
The source results are at `io-source-owner/sart/checks.json`.
Complete SIMD-register comparison and native runtime ADT acquisition
remain pending.

`sptm_io_source_nvme_check.py` continues that exact source checkpoint
through the next owner selection and allocation. Its 1,872 original
instructions and 2,250 accesses match at the real 8E56C BLRAA, with
2,529,845 mutable bytes and the inherited-tree flags retained. The NVMe
callback is pending on this source branch. Results are at
`io-source-owner/nvme/checks.json`; the completed callback described
above belongs to the retained explicit-template branch.

### Source NVMe input gap and later owners

`sptm_io_source_nvme_initialize_check.py` reaches the real missing-ANS
path on that source tree. Its 8,989-instruction, 1,759-access prefix
ends at 787BC. The six-instruction diagnostic then writes its argument
and makes the actual 787D0 BL94A84. The format is
`%s: Could not find /arm-io/ans`, with `read_edt_properties` as the
argument. Both actors agree on 2,529,853 mutable bytes and the known
CPU/source-bank state. The retained gap is under
`io-source-owner/nvme/initialize`.

The explicit-template branch has the ANS node and completes NVMe.
`sptm_nvme_dispatch_check.py` continues that callback's 8E570 return
through the owner tail in 64 instructions, 25 accesses and nine events.
This owner's actual BL is at 8A404, so its authenticated return is
8A408. The new shared owner-dispatch API accepts the actual caller
return explicitly; the original SART wrapper retains 8A3F8.

The next 7,484 instructions and 1,160 accesses query the existing
tree and select `uat`: descriptor S+5B6F0, runtime index seven,
count one and stride 0xB8. They stop at the real 8A484 BL8E4C0 with
owner ID three and LR=8A488. That branch keeps its isolated-template
provenance. Results are at
`io-owner/next-owner/nvme/dispatch` and its `next-owner` child.

`sptm_uat_initialize_check.py` continues that pending owner call.
The owner prologue, one-page allocation and publication match across
1,868 instructions, 2,250 accesses and 23 events. Its own signed
callback authenticates to S+7139C and publishes the UAT record pointer
at S+593D8. Another 58,294 instructions, 9,668 accesses and 1,606 events
match through the actual 722A0 BL94A44 diagnostic call.

The fixed template lacks `/arm-io/sgx:gfx-shared-region-base`.
The property service returns `0xFFFFFFFF`, selecting that diagnostic.
The record is `FFFFFE003E218000`, while LR at the pending call is
S+722A4. The two results, source inputs and stop frames are under
`nvme/dispatch/next-owner/uat/{owner,initialize}`. This path retains
its explicit-template provenance. Its next input is the missing
runtime GPU region and the producer that owns it.

### ANS published before the second DT initialization

`sptm_io_source_ans_check.py` starts from the retained source
relocation checkpoint at 896A8. The explicit `include_ans` input adds
the fixed J717AP ANS subtree (1,836 bytes, including its child) beside
SART before the second DT initialization. Each actor's original writer
serializes its own input. The root and arm-io child-count changes and appended
tail preserve the old node starts and entropy within the existing
311,296-byte physical DT reservation.

The new branch runs second DT initialization (982 instructions,
330 accesses), CPU lookup (5,369 instructions, 1,135 accesses), CPU
resources and all stacks. The latter 64 allocations execute 115,712
instructions and 142,272 accesses. Guarded startup executes 38,348
instructions, and the inherited I/O pipeline executes 215,271
instructions and 68,652 accesses through its 88 original ranges,
77 mapping records and 269 mapped pages.

SART version handling and its six remaining scopes execute
5,884 + 3,510 instructions on this same tree. The following NVMe owner
executes 1,872 instructions and 2,250 accesses to the real 8E56C callback
entry, with 2,531,681 mutable bytes. The branch retains
`actual_main=true`, `inherited_ADT=true` and
`explicit_defaults_input_at_8A004=false`. Inputs and all downstream
checkpoints are under `io-source-ans`. The unchanged relocation prefix
is reused; no later tree replacement supplies the ANS node.

`sptm_nvme_source_complete_check.py` continues that actual callback
and its owner return. The source initializer executes 20,957 original
instructions and 4,501 accesses to 785D0. The source tree has no
`chosen/carveout-memory-map`, so the original normal branch reaches
queue initialization directly. Another 496 instructions and 216
accesses make the real eight-page request at 87334.

The existing allocator, publication, ring and dispatcher implementations
then consume this branch's own inputs and saved tags. In total,
38,921 original instructions and 24,900 accesses match from the callback
entry through the actual owner RETAB to 8A408. The callback status is
zero, the eight queue pages and one ring page are published, and no
formatter or MMIO operation executes. Every stage retains the inherited
source-tree provenance. The summary is
`io-source-ans/owner/nvme/complete-checks.json`.

`sptm_source_post_nvme_check.py` continues that retained return through
the actual next DT query, UAT owner allocation and callback. These
three new scopes execute 811 + 1,868 + 2,712 instructions and
270 + 2,250 + 662 accesses. On this source tree, the
`/arm-io/sgx` node is absent. The original lookup returns
`0xFFFFFFFF`, and 720E4 calls the real 94A84 diagnostic with
LR=720E8. This source branch has not queried the GPU-region properties.
The inherited-tree flags, source bank, known CPU state, ordered
accesses and complete mutable RAM match. Results are in
`io-source-ans/owner/nvme/dispatch/next-owner`. The full-template
branch described earlier has the SGX node and reaches a different,
later missing-property diagnostic.
