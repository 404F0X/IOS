# Kind0x23 boot page allocation

The existing complete one-page allocator now admits W0=0x23 alongside 1, 2
and 0x22, with the existing W1=1/W2=2 contract. Its API and strict maintenance,
PAuth and deferred-call handling are unchanged.

## Target evidence

All addresses below are target SPTM offsets; payload file offset is offset-0x4000.
`firmware/sptm.t8132.release.im4p.payload` is the bound T8132 image.

* 89F74..89F80 is `MOV W0,#0x23; MOV W1,#1; MOV W2,#2; BL 87334`;
  the true return address is 89F84. `inventory.json` retains the original words.
* 87384..8739C selects pool2 start/used at 59200/59204. 874DC commits used+1.
* 874EC..874FC computes `5BB57 + kind*0x38`; 87544 stores the kind byte in
  `metadata_base + page_index*16 + 2`, and 875AC calls the real page-zero helper.
* 87504..87510 constructs and shifts mask 0x0048000002000002. Its bit35 is
  zero. With the inherited phase37F, 875C0 reads kind0x23's descriptor byte
  at 5C2FF, whose actor-owned value is 4. 875D4 therefore reaches 87678's
  BL877A8, preserving the actual descriptor-derived W1=4.
* The normal existing writer 877A8/87100 updates the real leaf PTE at 87820,
  orders it at 87824, and calls the metadata-selected dispatcher 86C4C at
  8783C. The allocator has no additional kind0x23 initializer. Its caller
  89F84 translates/publishes the returned page separately.

This agrees with `research/sptm_startup_memory/allocator.c:84..97`'s generic
metadata/zero/descriptor/mask algorithm. Only the explicit kind gate needed
extension in `sptm_cpu_page_allocate.c`; all actual producers were already
implemented in the existing composed allocator.

## New direct scope

```text
wsl -d Codex-AppleResearch -u researcher --cd /mnt/c/Users/Color_Fox/apple-research-generated/20261210/source-recovery/IOS -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_cpu_page_kind23_check.py
```

Outputs are under `Q/sptm-cpu-page-kind23`. Each actor independently inherits
its own `cpu-init/stacks/all-stacks/{target,C-v1/C}.json.gz` RAM, MMU inventory,
PAuth keys, SP and preserved registers. The checker supplies only the explicit
allocator function ABI, including LR89F84. `actual_main=false`: this scope does
not execute 89ED8 or its preceding kind1 allocation. It executes no old stack
or 65-page producer. Input snapshots, inventory/word evidence, original result,
independent C result and build receipt are saved separately.

Result: `PASS_KIND23_ACTUAL_GENERIC_PERMISSION_PATH`. Original execution retired
1764 instructions. Both sides have identical 2205 ordered/translated accesses
(117 reads, 2088 writes), 16 actual architecture/PAuth events, all 2147098 RAM
overlay bytes, known GPR/SP/NZCV, architecture bank and PAuth keys. The counter
advances 100→101; metadata at 0xfffffe003e028842 becomes 0x23; returned physical
page is 0x3009210000; the original authenticated return reaches S+89F84. The
descriptor-derived PTE write is checked explicitly, as is the single actual
TLBI. GCC completed with `-Wall -Wextra -Werror -Wl,--no-undefined`.

The subsequent actual-main 89ED8 continuation consumes this implementation
using its own live counter and page inventory.
