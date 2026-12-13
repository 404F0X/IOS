# Actual same-main descriptor commit in software RAM

`Q/sptm-main-source-commit/C-v1/checks.json` records
**PASS_SAME_MAIN_SOURCE_COMMIT** at actual **`89094`**. The original retires
**2,230,003 new words in 13 resumable segments**, reusing the passed
3,845,516-word reserve/first-commit scope without executing it again.
The actual caller processes **22 descriptors**: **20 commit calls** map
**13,287 virtual pages**, including the 19 pages already stored before the saved
first DMB. All **20 DMB and 20 ISB** complete in the declared software domain.
The outer layout frame remains active.

The saved final root resolves all 13,287 leaf slots to **13,286 distinct
physical pages**. The software BootArgs descriptor and AVAILABLE[7135]
both resolve to PA `0x300FFFC000` through distinct slots `0x30090F0000`
and `0x30090FDF00`. The source loader had reserved `0x300907C000`, outside
the 16,374 distinct descriptor pages in this run. Root metadata byte +4
stays zero. The little-endian halfword +8 changes from 512 to 514 before
the first DMB and stays 514 through commit. The historical inventory
report's label `level` referred to byte +9. Its original bytes are intact.

Run `python sptm_main_page_inventory.py Q` with the analysis root as Q.
The offline result is in `Q/sptm-main-source-commit/report-v2/page-inventory.json`.

The independent raw C chain matches **2,577,598 ordered accesses and
translation paths** (1,648,253 prefix plus 929,345 new), **149,518 architecture
events**, complete **1,039,934-byte mutable RAM**, own keys, known registers
(`0x7ff80101`), SP/NZCV and empty strict/pending state. Its first-DMB
RAM/key snapshot and complete inventory predecessor also pass. C flushes
158 bounded stream blocks. Final software counters are order/fetch epochs
20/20, 2,577,598 public accesses and 853,843 public writes.

The experiment continues the saved own `88208` first-DMB frame, following
the real 22-descriptor main caller to `89094` or its next strict dependency.
The existing `sptm_boot_barriers.SerialDomain` admits these two bound leaf
instructions for one PE, synchronous program-order Normal RAM, no device,
DMA or asynchronous observer, and unchanged bound instruction fetch.

The original executes only new words. Every 1,024 leaf stores it saves the
complete own machine state and starts a fresh bounded journal. Its barrier
public-access/write counters begin with its own passed reserve/first-commit
journals; epoch counters continue between saved segments.

C recomputes the entire source-to-main-to-inventory/reserve/commit chain
from raw inputs on one Bus. Its existing `89028` consumer needs no new
state entry or shared hook. The software barrier domain starts before its
first DMB and derives counters from its own actual accesses. Journals flush
every 16,384 accesses; the live upstream arrays retain their prefix lengths.

Comparison covers the whole passed reserve/first-commit prefix and all new
continuation rows, paths and events. The old unknown DMB observation is
replaced by this execution's first known software DMB event. The independent
C RAM/key snapshot immediately before that event must match the passed own
original boundary. Final complete RAM, keys, known registers, SP/NZCV and
strict/pending state also match. No original state enters C.

The first running original logger reused the PAuth scratch variable for
software barriers, appending the same event twice and adding an unrelated
register `value`. Raw journals are retained. Offline comparison collapses
only exact adjacent identical known-barrier pairs bearing that scratch
field, removes the field, and records its correction count. Guest execution
and checkpoints are reused. The source now uses a separate barrier variable.
The saved proof removes exactly **40 duplicate rows**; the corresponding
40 original scratch fields are discarded. All raw events remain available.

Results and resumable checkpoints are under G-backed
`Q/sptm-main-source-commit`. `--targets-only` and `--reference-only` permit
independent runs; completed artifacts are reused. Native ordering completion
and hardware protection remain separate unresolved domains.

The next actual instruction is **`89094 BL88618`**, which builds this
recipient's regions and tail-calls genuine qsort before returning `89098`.
The existing region/sort consumers can take the current live Bus and state;
their former function-ABI descriptor inventories are separate inputs.
