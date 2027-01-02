# Ordinary pmap feature selection and inherited empty BootArgs — 21G93

`pmap_bootstrap_features.c/.h` implement the finite original interval
**8141D70..8141E54**, ending at **8141E58** before the outer saved-frame
restore. `Q/pmap-bootstrap-features/C-v1/checks.json` is
**PASS_PMAP_BOOTSTRAP_FEATURE_FIELD_AND_EMPTY_BOOTARGS**: two software
controls execute **228 new original words**, three real parser calls and
three authenticated helper returns per control. Upstream guest/C execution
is zero. C starts with its own raw ancestors and saved own-C effects.

## CPU input and its precise software alternatives

The saved ASID endpoint is strict at `8141D70`, word `D5380728`,
`MRS X8,ID_AA64MMFR1_EL1`. Searches of the local source/recovery files and
saved Q JSON/text receipts found instruction bindings and strict-boundary
receipts, with **no target-origin MMFR1 value**. The inspected original CPU
profile contains CurrentEL/SPSEL/DAIF, and the old retained-foundation/LAB
receipts supply no admitted observation. `MMFR1-source-search.json` records
the locations and result. The missing-input control reuses that exact saved
endpoint, executes zero guest words, and remains strict at8141D70.

The next original instructions are:

```
8141D74  TST  X8,#0xF0000000000
8141D78  CSET W8,NE
8141D80  STRB W8,[K+79D87D8]
```

Only MMFR1 bits43:40 influence this interval. The two explicitly software
inputs declare `known_mask=0x00000f0000000000`, with tested-field values
`0` and `1<<40`. All other fields remain unknown. The MRS adapter carries
the masked software value; the actual TST/CSET discards unknown fields
before their next observable effect. No full MMFR1 register or M4 hardware
profile is inferred. Action8 in the new header has this narrow field
contract; an absent callback value stays strict. The resulting byte is0
or1 at `K+79D87D8`, respectively. A single raw CC output byte is the only
new RAM declaration.

The original0-ASID resource input retains its previously saved
`8141CC8` missing-bitmap-write boundary. It does not reach CPU selection;
its accepted target is not run again. Both new field controls continue
the already saved software2048-ASID endpoint.

## Actual BootArgs producer and parser

The parser's five-argument ABI is
`PE_parse_boot_argn_internal(args,key,out,max_len,force_string)` at
**870136C**. It corresponds to public
`xnu-10063.141.1/pexpert/gen/bootargs.c:61`; the public wrapper at196
supplies `PE_boot_args()` and `FALSE`. Actual21G93 call operands and
prologue/epilogue words are bound in `source.json` and the saved disassembly.

The current BootArgs pointer is independently produced at `K+7AD5568`.
Its inherited `CommandLine` starts at bootArgs+6C and is empty. At each
actual BL, original code reads that first NUL, executes the false return
path, restores its real saved registers, and executes active PACIBSP and
RETAB under the already explicit software PAuth profile. C performs those
same stack writes/reads and uses its own input values for each architectural
action. There is no successful parser callback.

The three original queries are `arm_maxoffset`, `arm64_maxoffset`, and
`pmap_panic_dev_wimg_on_managed`, with max lengths8,8,4. All return0. Numeric
override and nonempty string paths remain strict at the first unsupported
original parser word **87013AC**; no generic string/number implementation
is introduced. Public pmap.c's final queries and rounding match the actual
caller suffix. The actual MMFR1 test itself is taken from the21G93 words.

After the three calls, `8141E40..8141E54` reads and page-rounds its own
`avail_start`, publishing **0x3000258000** at `K+79D90E8`. The checked
addition's overflow branch remains strict at8141E84.

## Saved evidence and independent reconstruction

`Q/pmap-bootstrap-features` is a junction to
`G:/Hackergame/research/apple-research-results-20261212/pmap-bootstrap-features`.
Both original controls were saved before compiling C-v1. The C build is
clean with `gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC`.

| Scope | New original words | Ordered8B beats | Flag | Parser returns | End |
| --- | ---: | ---: | ---: | ---: | --- |
| original missing MMFR1 |0|0|unknown|0|8141D70 strict |
| software tested field0 |114|84|0|3|8141E58 component endpoint |
| software tested field1 |114|84|1|3|8141E58 component endpoint |

All31 GPRs, SP, NZCV and all Q registers agree. Each scope compares611588
applicable RAM bytes, including the new raw byte and full new nested parser
stack. The accepted ancestors' private frame exclusions are inherited;
every new ordered access is compared. Six active PAuth actions per software
control agree. `C-v1/*-difference.json` files are empty.

The original actor checks/replays its own saved ASID accesses. C rebuilds
from `pmap-bootstrap-virtual/ancestor-asids-2048/raw-input.json.gz`, checks
and applies only saved own-C ancestor, virtual and ASID effects, and uses
its own C endpoint CPU state. `C-v1/own-C-asids-2048-raw-rebuild-proof.json`
and `C-v1/own-ASID-read-proof.json` identify these receipts. No original
target RAM or CPU Frame is imported into C. Old guest/C functions are not
reexecuted. Final source snapshots and hashes are in `source-freeze/`.

```
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_features_check.py --targets-only
/home/researcher/apple-research/.venv/bin/python \
  research/vm_bootstrap/pmap_bootstrap_features_check.py --reference-name C-v1
```

## Next actual producer

8141E58 is an explicit finite component endpoint. Its outer saved frame
belongs to the original pmap_bootstrap entry; the inherited independent
mid-function ABI has A5 raw backing in those slots. A real retained caller
frame and matching PAC domain must be produced before the outer
LDP/RETAB8141E58..8141E70 can close ordinary bootstrap. The result's
`native_bootstrap_returned` is0. The earlier native IO/DRAM/free-page/cache
and SPTM CPU inventory dependencies remain upstream, and the original
MMFR1 observation remains required for the hardware path.
