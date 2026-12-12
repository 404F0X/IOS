# Earliest software inventory through SPTM mapping

`sptm_boot_mapping_composed_check.py` connects the original BootKC-rs workspace
query/clear/publication, three real `883D4` descriptor calls, the reused `88770`
layout prefix and actual `88F14..890A4` outer mapping on one recipient Bus.
The initial descriptor count is the original cold zero; all descriptor rows and
workspace output fields start as A5. Extra inputs are target immutable fields
and absent raw backing admitted by the mapping component.

Independent C executes the producers once from that earliest input, then feeds
its own root/pools/metadata/descriptor outputs to the mapping implementation.
It imports no target output RAM or CPU Frame. The mapping bridge derives its
live constant register addresses and stack convention from the prefix ABI.
Original stage reuse requires identical entry CPU, bound words and every
ordered read on the recipient. Witnessed writes are then replayed into that
recipient. DMB/ISB effects are recomputed from this recipient's proven accesses
and fresh domain epochs at their witnessed positions.

Workspace/descriptor, outer mapping, table reserve/commit and region merge are
checked at their actual public access PCs. The old layout prefix and the reused
Apple Libc qsort variant retain their declared algorithm semantic boundaries;
qsort output bytes/order/comparison count are checked separately. The original
main caller that schedules the workspace and descriptor calls remains a
separate control-flow dependency. Native BootArgs/loader and architectural
TTBR/TLB state remain inputs to later reconstruction.

Evidence: `Q/sptm-boot-mapping-composed/`, including each raw stage input,
read-proof, target and independent C result. Run:

```sh
python -u -B research/vm_bootstrap/sptm_boot_mapping_composed_check.py
```

Result: **PASS**. All 372670 logical original instructions were reused through
CPU/word/read proofs; composition executed zero new guest instructions. The
independent C matched 320289 PC-aware public accesses and 604215 applicable
RAM bytes through `890A4`, with 2528 reserve calls, three commits, two regions
and software phase flags `0x173`. The six DMB/ISB effects were recomputed for
this recipient. The normal L3 holds 240 committed leaves; the protected L3
was reserved and retains zero leaves.
