# UAT runtime inputs in T8132 21G93/21G101

The original callback at S+7139C consumes firmware-produced GPU regions.
The retained template branch stops at 722A0 BL94A44 because
`/arm-io/sgx:gfx-shared-region-base` is absent. Its property service
returns `0xFFFFFFFF`; that status selects the diagnostic path.
The target/C evidence is under
`Q/sptm-entry-slot-cpu/io-owner/next-owner/nvme/dispatch/next-owner/uat`.

The original words require the following eight-byte properties under
`/arm-io/sgx`. Base values are physical addresses, sizes are bytes.
The mapping request shifts the size right by 14 to obtain a page count.

| Property prefix | Base / size call PC | Size requirement | Map call PC / mode |
| --- | --- | --- | --- |
| `gfx-shared-region-` | 71444 / 71494 | at least 0x4000 and 0x4000 aligned | 714D8 / 1 |
| `gfx-shared-l2-region-` | 71500 / 71550 | exactly 0x4000 | 7158C / 1 |
| `gpu-region-` | 715B4 / 71604 | at least 0x4000 and 0x4000 aligned | 71648 / 2 |
| `gfx-handoff-` | 716F4 / 71744 | at least 0x4000 and 0x4000 aligned | 71788 / 2 |

Each prefix has `base` and `size` properties. Instructions
71650–716BC also translate the GPU physical region through the current
mapping inventory. Later optional `gfx-data-base/size` and
`gfx1-data-base/size` queries may return missing; a present region must
have eight-byte properties and aligned storage.

The local fixed m1n1 source is
`P/sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd`.
Its `proxyclient/m1n1/hw/uat.py:284` consumes the context TTBR0/TTBR1
pairs from `gpu-region-base` and the firmware TTBR1 from the shared
region. `fw/agx/handoff.py:25` consumes the independent handoff region,
while `trace/agx.py:388` reads the same ADT properties. These local
sources contain consumers and no writer for the required ADT regions.

The original `Heap.memalign` in `malloc.py:29` can allocate a declared
analysis region. Its arena is supplied by `proxyutils.py:71`;
`agx/object.py:208` distinguishes GPU virtual allocation from the
physical allocation through `u.memalign`. A future source branch needs
the arena producer, original page-table initialization and handoff
contents in addition to the ADT properties. M4 native addresses and
contents remain missing. The failed original and C states are retained.

## Mapping service and the actual WIMG rejection

All four UAT map calls target8D8F8. The new additive
`vm_sptm_uat_initialize_with_services_reference` accepts caller-owned mapping
and PA-to-VA services on this same Bus. NULL services retain the real pending
callee. The fixed callback words now extend through the fourth map call at
71788; their positive execution still requires the runtime inputs above.

The shared mapper now implements the missing8DCC4..8DCE8 diagnostic setup.
Two new helper-ABI cases use each actor's real88-row table and kind1A summary
inventory. Existing PA `281020000`, three pages, is classified as mode0.
Requests for mode1 and mode2 both execute the original8DCE8 BL94A84 with
the actual requested/observed modes, PA and page count in the saved frame.

Each case passes332 original instructions,88 ordered accesses and11
architecture actions; all2679165 mutable bytes and known CPU/source state
match. These cases exercise genuine classification refusal and provide no
runtime GPU region. The new positive caller branches are statically bound,
with their execution still pending actual compatible inputs.

Evidence: `Q/sptm-uat-mapping/source-abi/checks.json` and
`sptm_uat_mapping_check.py`. Existing SART and UAT cases were reused.

## Fixed J717AP SGX input reaches the real property consumer

The earlier source-tree branch stopped at720E4 because the input builder
selected SART/ANS but omitted the static SGX node. The original payload
`DeviceTree.j717ap.im4p.payload` contains SGX at[20F74,21464):1264 bytes,
26 properties and no children. Its compatible is `gpu,t8132\0`; all
properties and the raw subtree are retained unchanged by the new additive
`include_sgx` input option. The detailed offsets and bytes are in
`sptm-io-source-ans-sgx/cpu/tree-input.json`.

This declaration occurs at896A8 before the second DT initialization.
Each actor runs its own existing parser/build/publication and retains its
own keys, page tables and stack. The complete new input branch passes CPU,
guarded initialization, I/O ranges, SART, NVMe and the UAT owner. The UAT
callback then executes5370 instructions,1076 ordered accesses and178
architecture events; all2696840 mutable bytes and known CPU/source state
match. It finds SGX and takes the actual722A0 BL94A44 because
`gfx-shared-region-base` is missing. No runtime GPU region address or
contents was added.

Evidence: `Q/sptm-io-source-ans-sgx/sgx-chain-checks.json` and
`owner/nvme/dispatch/next-owner/uat/initialize/C-v1/checks.json`.
Run: `sptm_io_source_sgx_check.py --output <G-backed-new-scope>`.
Closed stages resume from saved outputs; the old ANS-only scope is preserved.
