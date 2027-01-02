# Source top reaches actual main layout

`Q/sptm-main-source-layout/C-v1/checks.json` is
`PASS_SOURCE_TOP_MAIN_COLD_CTRR_LAYOUT`, with eight producer checks passing.
The actual main chain consumes source-produced `top=0x3009080000`, publishes
7,136 AVAILABLE pages, returns from cold CTRR and executes the real
`74F8C BL88770` to the layout boundary `88A78`.

## Continuation

The original continuation starts from the passed
`sptm-main-source-top/first-entropy-target.json.gz` recipient. Its new source
writes and copied top remain in that predecessor. The previously proved
914-word second entropy target is reused directly. Each later old scope is
reused only after checking the complete CPU contract, own PAuth keys, every
fetch and VA/PA path, and every ordered data read. Only its logged writes
are applied to the current recipient; its old final RAM image is discarded.

| Saved original scope | Reused words | Proved ordered reads |
|---|---:|---:|
| Second entropy | 914 | 216 |
| Actual main ASMB/workspace | 17,790 | 488 |
| Range checks | 13,011 | 2,226 |
| Image/optional/runtime descriptors | 32,297 | 5,152 |
| Arm-io/CTRR before first unresolved MSR | 9,261 | 1,657 |

The last checkpoint is the unretired `766C0` MSR. The original rebuilds its
cold source instance by replaying its source-call journal, then executes
1,201 new words through cold CTRR, post validation and layout. The resulting
combined arm-io/CTRR/post/layout target has 10,462 words, 2,385 ordered
accesses, 337 PAuth events and 339,826 mutable physical bytes.

The independent C run recomputes source publication and every raw ancestor
and producer. The existing prepublication hook feeds its own source top to
its own software BootArgs writer. `ColdRangeDomain` borrows that same cold
source/host handle at CTRR; all twelve range fields complete. The post/layout
wrapper receives `ctx.ctrr_state` and `ctx.ctrr_bus` directly. Its ctypes
pointer cast accounts for two Python declarations of the same public C
state structure and changes no register value.

## Products and boundary

Main first produces its actual 20 descriptors. Post then adds AVAILABLE and
PHYS_SLIDE, leaving 22 descriptors. Post queries TXM-ro to calculate the
slide. Its `first_avail` and actual layout argument
X2 both equal the independently produced source top. AVAILABLE covers
`[0x3009080000, 0x3010000000)`, kind 0, flags 0. The layout processes all 22
records, assigns 20 and reaches `88A78` with phase `0x3B`, no pending call,
no strict dependency and known GPR mask `0x3FF80003`.

All producer access/RAM/PAuth comparisons pass, including the complete
private stack and the defined CPU state. The source producer's full events
and writes also match the first milestone's original source output. The
original and C each retain their own source bank and keys.

This milestone reuses 73,273 later words and 34,342 predecessor words;
1,201 original words execute for the new scope. It introduces no helper
register or query-global override. The BootArgs writer/analysis ADT remain
the explicit component ABI documented in `sptm_main_source_top.md`; native
startup is still unresolved.

The following `88A78` workspace consumes the actual main-produced
workspace globals with VA bounds
`[0xFFFFFE00158F8000, 0xFFFFFE0015930000)`, from BootKC-rs
`[0x30058F4000, 0x3005930000)` (kind 2, flags `0x41`). A subsequent allocator
must consume these actual bounds and the new AVAILABLE extent. No missing
predecessor remains in the closed chain through `88A78`.

Run using the project's WSL Python environment and a pre-existing G-backed
output directory:

```text
python -u -B research/vm_bootstrap/sptm_main_source_layout_check.py
```

`--targets-only` prepares the read proofs and new original suffix. Failures
are retained in `failure.json` and the original runner's checkpoint files.
