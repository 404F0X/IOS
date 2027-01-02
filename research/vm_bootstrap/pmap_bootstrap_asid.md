# Actual ASID bitmap initialization to its first CPU input — 21G93

`pmap_bootstrap_asid.c/.h` implement the original **`8141C88..8141D70`**
continuation. The software2048-ASID scope initializes32 bitmap words,
clears reserved ASID0 and reaches the first unknown hardware input:

```
PC       FFFFFE0008141D70
word     D5380728
meaning  MRS X8, ID_AA64MMFR1_EL1
status   3, missing architecture input
```

The original instruction does not retire, and neither side reads Unicorn's
implicit CPU feature value. Action8 requests this precise raw word at this
PC. No CPU feature value is supplied or guessed. If a caller later supplies
one, the finite implementation remains strict at the following unimplemented
word8141D74. The existing pmap/bootstrap/virtual interfaces and all frozen
files are unchanged; this module adds its own entry/state/result API.

## Preserved-register seam and its explicit control

The preceding `pmap_bootstrap_virtual` experiment used an independent
mid-function caller ABI. Its raw X24 was unconstrained because the interval
through8141C84 never consumed it. That saved Frame remains unchanged: this
experiment executes its real next read at **`8141C8C`** and retains the
strict read of `33440000000007CC/4B`. No address-domain fallback is installed.

The two additional scopes explicitly extend the new caller ABI with the
source-preserved X24 fact. The original **`8141BCC ADRP X24,K+79D8000`** and
**`8141BD0 STR W8,[X24,7B4]`** already executed in the accepted ancestor.
Their original KC words are bound in `source.json`. Each actor independently
derives X24 as its own existing8141BD0 write address minus7B4. The original
uses its original ancestor's receipt; C uses its own C ancestor's receipt.
The decoded original ADRP independently agrees with that page address.

This is a separately recorded **source-preserved caller ABI**, not a
normalization of the saved raw Frame, a hardware register observation, or a
claim that the earlier blocked data-bootstrap callee returned. Each input's
`x24_source` records the raw prior value, producer PC/word, write address,
ASID count and derived page. The unchanged raw-Frame control remains in the
same final result. No old file or interface hook was needed.

## Exact original effects

The algorithm follows public
`xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap.c:1667` onward, with registers,
SIMD pairs, loop conditions and access widths taken from21G93 KC words.

For2048, actual vector stores at8141CC8/8141CCC initialize24 words, the
scalar loop at8141CEC initializes7, and8141D18 writes the last word.
The actual alias-reservation loop at8141D2C..8141D48 clears bit0. Its10000
ASID stride and2000 bitmap-byte stride are instruction constants. The final
**256-byte bitmap contains2047 set bits**, first word `FFFFFFFFFFFFFFFE`,
all remaining31 words `FFFFFFFFFFFFFFFF`; ASID0 is its only clear bit.

The continuation also executes the original lock writes:
`AB819B8=0`, `AB819C0=11`, followed by32 bytes of FF at`ABEa810` from the
actual Q0 pair store8141D6C. Raw CC output backing for those48 bytes is
declared separately. Q0's actual MOVI effects and all other Q registers are
compared at the strict boundary.

The original0-ASID resource ABI is retained. It executes the real32-bit
count-minus-one underflow and vector-arm selection, then stops on the first
unbacked bitmap write at **`8141CC8`, `K+40254000/8B`**. It initializes no
word and clears no bit. The checker does not change0 to a usable budget or
materialize new bitmap storage for that case.

## Independent state, with no upstream execution

Inputs come from the two successful saved endpoints in
`Q/pmap-bootstrap-virtual/`, for the original0 and separately declared
software2048-ASID raw inputs. The original side reconstructs its memory by
checking the parent's ordered reads and applying its corresponding writes;
its new initial CPU is its own saved8141C88 Frame.

The C side starts from each **own raw**
`ancestor-asids-{0,2048}/raw-input.json.gz`. It checks/replays only its own
saved C ancestor effects, adds the previous component's original raw input
declarations, then checks/replays its own saved virtual-component effects.
Its new CPU comes from its own C endpoint state. It imports no target blocks,
target bitmap, target Frame or decoded CPU feature. These reconstruction
receipts are `C-v1/own-C-asids-*-raw-rebuild-proof.json`. Neither upstream
guest instructions nor upstream C functions execute again.

The inherited ancestors retain their established old private-frame ranges.
All new accesses, all applicable RAM including the existing new caller
stacks, and every31 GPR/SP/NZCV/Q field are compared. Strict read/write faults
use the original before-instruction CPU state, preserving the unretired
instruction's register semantics. These remain explicit software component
ABIs, with no native TTBR/MMU/DRAM/SPTM-return admission.

## Saved original/C results

`Q/pmap-bootstrap-asid` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-bootstrap-asid`.
Original targets were saved before the C build. `C-v1/build.log` is clean
under `gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.
`C-v1/checks.json` is **PASS_PMAP_BOOTSTRAP_ASID_TO_CPU_INPUT**:

| Scope | New original words | Ordered8B beats | Applicable RAM | Boundary |
| --- | ---: | ---: | ---: | --- |
| unchanged raw X24 |1|1|546051B|8141C8C strict read |
| source-preserved X24, ASIDs0 |12|2|546051B|8141CC8 strict write |
| source-preserved X24, ASIDs2048 |79|43|611587B|8141D70 strict MRS |

Total: **92 new original words**,0 upstream guest/C reexecution,0 admitted
hardware feature values,0 target state imports. Original and C match every
new ordered access, all applicable RAM and complete known CPU state. The
four final new files are frozen in `source-freeze/`.

```sh
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_bootstrap_asid_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python -u -B \
  research/vm_bootstrap/pmap_bootstrap_asid_check.py --reference-name C-v1
```

## Remaining predecessor

The next input is the real **ID_AA64MMFR1_EL1** value at8141D70; its
downstream feature test8141D74/flag publication8141D80 and BootArgs parsing
are unexecuted. The native earlier data-bootstrap IO/SPTM CPU/DRAM gap,
actual bootstrap return and arm_vm_init page-table chain still precede
`first_avail@815153C`. No first_avail, free page or stolen_count is produced
by this ASID continuation.
