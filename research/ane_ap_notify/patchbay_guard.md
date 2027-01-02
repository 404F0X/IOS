# Complete RTBuddy STKG handler and ANE guard publication

`patchbay_guard.py` executes the complete target handler
`K+a698318..a69842c`, the actual cached-patchbay getter
`K+a698070..a6980fc`, and STKG record/view lookup
`K+a67b2f0..a67b400`. Ordinary control, memory and arithmetic instructions
execute in Unicorn from the target words. The handler returns through its
actual `RETAB` using the declared PAC abstraction.

The function ABI supplies a cached patchbay handle with one STKG record and
finite OSData services. `getBytesNoCopy(offset,size)` checks the 16-byte record
range. The actual target lookup reads the tag/length and passes record+8,
length8 to `OSData::withBytesNoCopy`; that external service returns a finite
view handle. Its getters and release are explicit services. No native OSData
allocator or runtime object startup is claimed.

PAC is an explicit plain-pointer abstraction: PACIBSP/AUTIBSP/AUTDA retain
declared pointers; RETAB/BLRAA use them. BLRAA checks the actual vtable slot
and target diversity (af97/d240/bb9b/3a87). Native key/authentication behavior
remains outside this function ABI.

Entropy has **no default**. The executed caller supplied payload
`6d42b8e1937ca54f` and selector `e5`, both labeled
**synthetic-entropy/non-native**. The original UDIV/MSUB/STRB sequence at
`a6983e4..3ec` computes `229 % 8 = 5`, yielding:

```text
header:  474b545308000000
payload: 6d42b8e19300a54f
```

Both unknown-input boundaries were saved and resumed:

- `ap-needs-payload.json`: first `read_random@K+8138a3c`, 8 bytes required.
- `ap-needs-selector.json`: second call, 1 byte required.

AP execution totals **126 target words**, in stages **94 + 3 + 29**. The
readable C model independently agrees on the complete header/payload and all
nine service calls, arguments and ordering. Target callee-saved GPRs, SP and
all Q registers are preserved. `ap-checkpoint.json` contains initial/final
Frames, sparse RAM, target PCs/accesses, service writes and entropy provenance.

## Value interface to the retained ANE Frame

`EXPLICIT_PATCHBAY_WRITEBACK_VALUE_ABI` transfers only the produced eight
payload bytes to `da888` in a new branch of the existing ANE method Bus.
AP RAM, object handles and register state are not imported. Native AP/firmware
transport is still a separate dependency.

The retained `937f8` Frame executes the original memcpy, including the real
`937fc` guard store, and returns at `75080000`. **Eight new firmware words
PASS** against original-word Unicorn: one saved/read prefix plus seven
publication/return instructions. Complete GPR/Q/SP/PC/NZCV, RAM and ordered
write bytes match. Readable C agrees on the copied guard bytes.

The first store paused because destination storage was undefined; the exact
saved `937fc` Frame then resumed with an eight-byte writable output extent.
The output extent supplies no read value. Its bytes become defined by target
stores. The previously compared load was reused.

The only new firmware bytes are the eight input payload bytes and eight
target-written guard bytes at `d9cb0`. All existing heap bytes and original
allocator/NID/slot Frames are preserved. The allocator remains paused.
`Q/ane-stack-guard-header` and its strict `937f8` branch remain unchanged.

Results are under `Q/ane-patchbay-guard/`: `checks.json`, `source.json`,
`ap-target.asm`, `ap-checks.json`, `firmware-target.json`,
`firmware-publication-target.json` and the final `checkpoint.json`.

Run on a new output directory using the existing WSL venv:

```text
python -B research/ane_ap_notify/patchbay_guard.py
  --parent Q/ane-stack-guard-header --output Q/ane-patchbay-guard
  --payload P/firmware/h16_ane_fw_leto_j7x.im4p.payload
  --artifact-root P --base-map Q/ane-task-slot-producer/map
```

Resume the first pause with `--entropy-hex 6d42b8e1937ca54f`; resume the
second with `--selector-hex e5`. Supplying both explicitly runs the same
complete function branch without intermediate pauses. A completed result
refuses execution. Native entropy, native PAC/object lifecycle and actual
AP-to-firmware patchbay transport remain unresolved.
