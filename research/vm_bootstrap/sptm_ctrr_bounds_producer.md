# SPTM CTRR bound initialization and runtime writers

Static analysis of the existing T8132 target identified two distinct producers:
file-backed cold initializers and the later descriptor-envelope loop. No guest
execution or prior fixture was used for these conclusions.

## Cold values consumed by the first main CTRR call

For linked image base `S=0xfffffff027000000`, the preserved target file is
`../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload`. Its
`LC_SEGMENT_64 __DATA_CONST` has VM address `S+0x10000`, VM/file size `0x50000`,
and file offset `0xc000`. These four words are actual file bytes:

| Global | File offset | Original little-endian bytes | Cold value |
| --- | --- | --- | --- |
| S+59230 | 55230 | ffffffffffffffff | UINT64_MAX |
| S+59238 | 55238 | ffffffffffffffff | UINT64_MAX |
| S+59240 | 55240 | 0000000000000000 | 0 |
| S+59248 | 55248 | 0000000000000000 | 0 |

They are not absent runtime inputs and are not zero-fill guesses. The existing
source-driven `Q/sptm-loader-plan/large-prefix.json` commits `SPTM-ro` at
`0x3008688000`, length `0x5c000`; its second extent covers source/file offsets
`0xc000..0x5c000`. Thus all32 bytes are already source-backed at row offsets
`0x55230..0x55250`. In any relocated fixture their PA is
`image_load_base + linked_offset - 0x4000`, independently of its software PA
choice. Use that same loader-backed recipient, not values from old CTRR ABI
fixtures.

Actual first-main ordering is `74EF8 -> 76524`, return74EFC, then the post-CTRR
block and `74F8C -> 88770`. The first call reads59238/59248 at76550/7655C;
unlessA51B0 is nonzero it reads59230/59240 at7657C/76588. Cold `low=UINT64_MAX`
and `high=0` satisfy its unsigned containment checks for every argument; the
subsequent independent range validity checks still execute. The descriptor
loop88770 is later in this main sequence, so it must not be moved before76524
to fabricate an earlier producer. Missing backing at76550 is a source-byte
availability issue, rather than a need to supply external numeric bounds.

Evidence: `sptm_boot_ctrr.c:58..62`, `sptm_boot_post_ctrr.c`,
`sptm_startup_memory/boot_layout_words.py:393..434`, and the exact segment/file
geometry above (read directly with Python struct; no emulator).

## Actual descriptor-derived writers

`88770` consumes BootArgs-derived X0=virtBase, X1=physBase,
X2=firstAvailable and X3=memSize. It checks phaseA53F8 bits0/1 set and bit9
clear,16KiB alignment and memSize<2^46. The bound loop starts88848:

- Count: u32 atA5410; rows: A5418, stride40 bytes.
- Input row fields: physical PA+16/u64, page count+32/u32, flags+36/u8.
-888D8 skips flags bit2.888E4 uses `group=flags&0x60`.
- Group0 leaves both envelopes alone; group0x60 diagnoses at89AA0.
- Group0x40 selects low59230/high59240; group0x20 selects low59238/high59248
  (`888F8..88900`).
- `88910 STR X19,[X20]` publishes a smaller physical base.
- `88928 STR X19,[X7]` publishes a larger exclusive physical end,
  `PA + ((uint64_t)page_count << 14)`, with actual64-bit wrapping arithmetic.

The source algorithm already exists in
`sptm_startup_memory/boot_layout.c:99..113`. Exact target words, including
ADR bases88880/88888/88890/88898 and stores88910/88928, are in
`boot_layout_words.py:393..435`.

The rows are produced by actual main73B4C..74664 image stores,883D4 descriptor
publisher, optional/runtime phases, then74F38/74F70 for AVAILABLE/PHYS_SLIDE.
Image flags put DeviceTree/SPTM in group0x20, TXM/BootKC/TrustCache in0x40;
CL4 flags06 have skip bit2. The real upstream inputs are the raw ADT
memory-map `(PA,length)` pairs plus the previously produced phase/count and
BootArgs fields. No content from a finished descriptor table is needed.
See `sptm_boot_image_descriptors.c:178..188`,
`sptm_boot_descriptor.c:23..27`, `sptm_boot_post_ctrr.c`, and
`sptm_startup_memory/boot_caller.c:101..117`.

## Minimal next implementation step

Continue the current same-main CTRR block with the four already-file-backed
cold words. After its real return and the existing post-CTRR publisher,
implement the actual88770 loop to889D0 on the same Bus: this replaces
the cold extrema with envelopes computed from the independently produced
rows. The later complete layout initializer has other dependencies outside
this bounded producer; they are unchanged by this static finding.
