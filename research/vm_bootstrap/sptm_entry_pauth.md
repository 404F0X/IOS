# Physical SPTM entry: PAuth state and metadata relocation

Target: fixed M4/T8132 SPTM carried by the source-driven loader plan, linked
`6B610..6B748`. The successful component stops before `MSR SCTLR_EL1` at748.
Its first successful case executes68 new original words:58 actual Unicorn
instructions and10 instructions using the explicitly selected m1n1 software
sysreg model. It produces six public reads/writes and22 architecture actions.

## API and producers

`sptm_entry_pauth.h` exports
`vm_sptm_entry_pauth_reference(bus, image_load_base, &input, &result)`.
The input contains `x[31], defined_mask, sp, nzcv`. The result's prefix is the
existing control result through `status`, followed by `service_table_call
pending`, `waiting`, and `reached_mmu`.

The normal independent C path starts with a fresh source-backed loader Bus and
raw partial BootArgs. It calls the existing real seed, table, and control C
producers in that same Bus before calling this new function. Original target
Frame, RAM and source-component state never become C inputs. The predecessor's
saved complete ordered access list is reused as the prefix proof. The original
machine path starts from its saved same-domain610 Frame and parent overlays;
its pinned source component is reconstructed through its recorded source calls.
No old predecessor machine instruction executes again.

Actions11/12/13 retain the existing barrier/MRS/MSR contracts. Ordinary literal
and metadata accesses use the Bus with actual instruction PCs. The new C
consumes the literal at6B8E8, executes key-value progression and MPIDR masking,
then performs the actual cold metadata publication:

-6B6F4 reads the relocation flag at linked6A028.
-6B700 stores1 on the fresh path.
-6B70C/718 reads and relocates the image pointer at6A010 by `virt_base-phys_base`.
-6B724 reads the optional debug pointer at6A020; nonzero uses6B72C..734.
-6B738..744 construct the actual SCTLR operand `0x10001000fc14713d`.

## Architecture source and separate banks

The pinned community source remains m1n1
`1c6e5d8914628250709350418546f6bdc426f8cd` (GPL-2.0-or-later).
The extended adapter builds only in `Q/sptm-entry-pauth/source-build/`;
the previous `Q/sptm-entry-sprr-source/source_adapter.so` remains frozen.

`sptm_entry_sprr_source.py` keeps its previous API and adds optional
`SourceSPRR(..., extended=True)`. Extended state includes the actual source
shadow slots and separately stored EL20/EL10 PAC-key arrays. The target uses:

- APSTS_EL1: original generic shadow-default read, initialized by original
  `sprr_init_cpu`. Poll-zero uses an explicit software test write through that
  same source-default handler.
- APCTL_EL1: original MMU handler and `sprr_update_pac`; this publishes the
  community model's host SCTLR/PAC-enable changes.
- KERNKEYLO/HI and S3_4_C15_C15_4 / S3_4_C15_C10_0..3: original generic shadow
  storage. The unnamed slots have no assigned M4 hardware meaning.
- Ten standard EL1 key writes and MPIDR MRS: actual Unicorn instructions,
  with key CPR readback checked immediately. Their live values remain separate
  from m1n1's stored context-switch key arrays. The extracted original EL12 key
  cases are available as `guest_key`; this target does not execute those cases.

Three explicit state roles are retained: guest logical registers, the community
source model's callback host registers, and the Unicorn backend's privileged
access controls. Guest VBAR stays separate from source-model host trap vectors.
The backend access profile uses SCR_EL3=0x30401 and HCR_EL2=0x30080000000 to
admit actual nonsecure AArch64 EL1 standard PAuth key instructions. These private
backend inputs were not read by the saved prefix. The backend's SCR readback
includes its RES1 bits. They do not replace the source callback host HCR input.

Unicorn MAX MPIDR is0x80000000. Attempting to set0x80000102 leaves that register
unchanged, so the normal case explicitly admits the actual backend value.
Missing MPIDR input stops before the MRS, even though the backend has a value.
The test uses software CPU/model assumptions, with `native_boot_admission=false`.
No pointer authentication instruction or native Apple PAC algorithm is claimed.

## Results and boundaries

`Q/sptm-entry-pauth/checks.json`: **5 cases PASS,169 new original words**
(138 actual Unicorn,31 source-model). Each target was saved before independent
C execution. Comparison includes all ordered public accesses, complete mutable
overlays, guest/source/host state and events, defined GPRs, SP/NZCV and strict
boundaries.

| Case | New words | Stop | Result |
|---|---:|---|---|
| cold-source-ready |68|6B748|`reached_mmu=1`|
| APSTS-poll-zero |3|6B610|one actual iteration, `waiting=1`|
| missing-MPIDR |36|6B6A0|strict missing CPU input|
| warm-raw-component |49|6B6D4|real pending callee6B7AC, return6B6D8|
| missing-backend-PAuth-access |13|6B644|strict standard-key access context|

The warm case explicitly overrides X24 through a raw component ABI after its
independently produced prefix. The continuous cold producer sets X24=1.
The normal raw BootArgs have no debug pointer: the zero-pointer branch executes;
the implemented nonzero-debug relocation and already-relocated-flag branches
remain outside the executed coverage.

`cold-source-ready-target.json.gz` retains complete Frame, all ten standard key
CPRs, MPIDR, backend controls, source state and host events, and complete inherited
plus new overlays for the next same-domain748 consumer. `C/*-difference.json`
retains the independent C comparisons. `backend-access-diagnostic.json`,
`mpidr-backend-input-correction.json` and the initial input files preserve the
two backend-input failures and their focused single-instruction findings.

Actual commands use WSL's existing research venv:
`python -u -B research/vm_bootstrap/sptm_entry_pauth_check.py --targets-only`,
then the same command without `--targets-only`. Subsequent invocations reuse
saved original targets; changed C needs a new `--reference-name`.

Next real boundary is the actual SCTLR write at6B748. Warm callee6B7AC and native
Apple sysreg/PAC semantics remain external dependencies.
