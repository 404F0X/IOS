# Source-derived loader descriptor component

The fixed source is m1n1 `1c6e5d8914628250709350418546f6bdc426f8cd`:
[load_macos_sptm](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hv/__init__.py#L1998-L2207),
[ExclaveBundleLoader](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hv/__init__.py#L25-L73),
[MachO.prepare_image](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/macho.py#L149-L177).

`loader_layout.py` preserves that loader's fileoff-based slice cuts on its
vmaddr-based prepared image. Sparse source extents and zero gaps describe each
slice; no Mach-O/Exclave image is materialized. Actual target XNU/SPTM/TXM contain
every required segment. Target ExclaveBundle is version3: RX source `(0,2d0c000)`
and RW `(2d0c000,334000)`; RO/LE are empty as in the pinned loader. Independent C
reads the three Mach-O headers and the Exclave header, then recomputes lengths
and aligned allocation bases.

The explicit LAB allocation ABI is guest base `810000000`, physical base
`800000000`, capacity `20000000`, 16KB alignment. These are component allocation
addresses. The descriptor stream reaches 21 entries through `BootKC-le`, using
`7058000` bytes. Its next input is the runtime `RTBuddySeg` blob, followed by SEP,
preoslog and optional remaining boot blobs. Their missing source/length inputs
are exposed; the source loader's descriptor stream stops there. All CTRR/CTXR
inputs precede this boundary. The required TrustCache comes from the target
BuildManifest `StaticTrustCache` ZIP member; the 62999B IM4P contains 62976B data.
`loader_layout_acquire` saves only this small source and pinned loader text.

The generated 300012B raw Apple DT retains template contents outside the
memory-map properties and clears the 86 property-length bit31 markers for the
target runtime reader. Its projected memory-map contains the computed entries,
slide/entry/virt metadata and SPTM-rm; later loader-only entropy/manifest edits
are outside this descriptor component. The actual `73694 BL72924` publishes its
wrapper/node/flags using the explicit BootArgs DT input at `582b8/582c0` and the
separate read-only LAB DT storage at `B+410000`. Target output globals are not
seeded.

New execution: 10780 instructions publish this new DT; 8333 run actual74db0's
12 property queries and complete76524, including 12 original register writes,
ISB/VMALLE1/DSB NSHnXS/ISB and authenticated return74efc. Default missing register
context stops766c0. Explicit pinned-m1n1 LAB masked shadow registers and the
existing cold finite/pipeline ABI allow the full producer return. The final
maintenance request is70 and fetch epoch80.

The saved75318 prologue Frame supplies unchanged live SP/FP/signedLR/X19/X20 to
the new753b8 suffix; scratch registers are overwritten before consumption.
Accepted setup instructions/TLBI are not replayed. The new84 instructions
validate all six target-produced ranges, then stop at actual75634
`MRS X7,S3_0_C11_C8_2` (ACC_CTRR_C_EL1). There is no ready/locked control sample.
Unicorn maps VA pages using an independent actual page-table walk and shared PA
buffers. Original full Frame/physical/stack match in all three new phases;
independent readable C matches the layout, 12 field/register values and full
consumer Frame. Original76524 MSRs/maintenance use an explicitly bounded
software bank/receipt in the oracle.

Output is
`C:/Users/Color_Fox/apple-research-generated/20261210/sptm-loader-layout`.
`checks.json` is authoritative; `failure.txt` records the earlier harness-only
boundary-label assertion before the successful case. There is no big trace.
`continued.json` references the immutable prior4MB PA file and55 changed bytes
as ordered overlays, plus one64KB stack and the raw DT. Load with
`loader_layout_check.restore(args, expected_pc=B+0x75634)`; a restore-only check
verified Frame/fields/bank without target execution. Real boot remains at890b0
with its original loader/TTBR transition unexecuted.

Run (WSL researcher, repo cwd):

```sh
PY=/home/researcher/apple-research/.venv/bin/python
OUT=/mnt/c/Users/Color_Fox/apple-research-generated/20261210/sptm-loader-layout
P=/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202
$PY -B -m research.sptm_startup_memory.loader_layout_acquire --artifact-root "$P" --output "$OUT"
$PY -B -m research.sptm_startup_memory.loader_layout_check --artifact-root "$P" --output "$OUT"
```
