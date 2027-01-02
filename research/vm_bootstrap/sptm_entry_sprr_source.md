# Pinned m1n1 SPRR source adapter

This module compiles and executes original functions from AsahiLinux/m1n1
`1c6e5d8914628250709350418546f6bdc426f8cd`, licensed GPL-2.0-or-later.
It implements the community hypervisor's software model. Native M4 state stays
unknown by default.

## Source and extraction

The primary preserved files are under
`../recovered-artifacts/runs/sptm-ctrr-control-source/`:

- `src_hv_hv_sprr.c`, `src_hv_hv_sprr.h`, `src_cpu_regs.h`.
- `proxyclient_m1n1_apple_regs.json` identifies APSTS_EL1 and APCTL_EL1.

The fixed source tree under `P/sources/m1n1-...` contains Python files;
its `src/hv` directory does not exist. The actual C paths above are the inputs.
Build additionally retrieves the same commit's `src/arm_cpu_regs.h`,
`src/memory.h`, `src/hv/hv.c`, `src/gxf.c`, and `src/exception.h` into the
build directory's `source/` cache.

`source-extractions.json` identifies each original declaration/function/macro
and source line. Generated `source_adapter.c` preserves original function bodies,
CPU/MMU/shadow/exception structs, vreg/context enums, permission tables and named
constants. `#line` directives retain the original file/line identities. The
adapter glue changes MRS/MSR/sysop operations into strict named callbacks.

Executed source includes:

- `sprr_init_cpu:177`; `sprr_perm_nibble:25`, `sprr_leaf_bits:616`,
  `sprr_leaf_init:632`.
- `sprr_prepare_cpu:91`, `hv_sprr_emulate_mmu_sysreg:1472`,
  `hv_sprr_activate:1011`, `hv_sprr_deactivate:1049`.
- Original pstate conversion, VBAR/TTBR helpers, PAC update, HCR writer,
  `gxf_enabled`, shadow release and empty retired-table inventory traversal.
- Original `VBAR_EL1` switch case at1747 and generic shadow-storage default
  at1791, exposed separately for VBAR and APSTS.

## API

```python
from research.vm_bootstrap import sptm_entry_sprr_source as source

# Build separately from any library currently loaded by another process.
so = source.build(out_directory)
cpu = source.SourceSPRR(so, software_cold=True)
host = source.RuntimeArchInputs(
    registers=explicit_host_registers,
    writable=explicit_writable_register_names,
    sysops=explicit_admitted_host_sysops,
    symbols={"hv_sprr_vectors": explicit_opaque_host_vector_address},
    capabilities={"supports_gxf": explicit_host_capability},
)

# Replay the actual predecessor's guest VBAR write through its original case.
prefix = cpu.call("guest_vbar", host, value=actual_6B08C_guest_vbar)
enable = cpu.call("sysreg", host, register="SPRR_CONFIG_EL1", value=1)
guest_vbar = cpu.call("guest_vbar", host, is_read=True)
status = cpu.call("guest_shadow", host, register="APSTS_EL1", is_read=True)
bank = cpu.state()
leaves = cpu.permissions(perm_el1, perm_el0, user=False)
cpu.close()
```

`sysreg` supports SPRR_CONFIG, GXF_CONFIG, APCTL, the named source permission
registers, TTBR0/1, TCR, SCTLR and MAIR. `is_read=True` invokes the original read
branch. C source calls kernel permission storage `SPRR_PERM_EL1` and user
permission storage `SPRR_PERM_EL0`; use these C names in this API. `locked=True`
is the hypervisor handler's lock argument.

`RuntimeArchInputs.callback(kind,name,operand)` optionally supplies each host
operation: an integer for a read/symbol/capability, literal `True` for an admitted
write/sysop, and `None` for missing input. Its callback must maintain the same
host state. Unknown source-function dependencies always stop. The built-in
dictionary bank requires explicit read values, writable names and sysop names.

Results contain `completed`, `pending`, ordered `events`, `state`, and read
`result`. Partial source mutations remain visible after a strict stop. A pending
instance is terminal: calling it again returns `SOURCE_CONTINUATION_REQUIRED`
without replaying its earlier operations.

## State boundaries

`software_cold=True` creates fresh zero-initialized CPU/shadow storage and executes
the original initializer: active bank EL20, APCTL=8, APSTS_EL1=1, SPRR_CONFIG and
permission fields=0, plus its explicit protection-register constants. EL10 stays
a separate bank. The native constructor default reports unknown context and
admits no guest sysreg operation.

Guest `exc[XNU].vbar` and host `SYS_VBAR_EL12` are separate. The predecessor VBAR
write updates the former and, while SPRR is disabled, publishes it to the host.
Activation later installs the separate host vector symbol; guest VBAR reads keep
returning `exc[XNU].vbar`. SYS_SPSR_EL12/ELR_EL12 and other host exception fields
are explicit inputs, separate from the current guest instruction's PC/PSTATE.

The MMU-off path executes real prepare, activation and deactivation bodies. Its
fresh shadow/retired inventories remain empty because no allocator or shadow
builder has been admitted. Original release loops execute on that inventory.
MMU-on shadow building, GL2 host transitions, retired backing release and source
panic paths stop at named dependencies. The callbacks expose the community
model's control/data flow; M4 hardware permission/lock/PAC effects require their
own architecture implementation. In particular, m1n1's APSTS=1 is a software
initializer, and its APCTL PAC handling approximates an opaque extra key.

## New results

`Q/sptm-entry-sprr-source/checks.json`: **9 cases PASS**. The initial eight
scopes cover native-unknown, cold initializer, 64 permission outputs, missing
prepare input, missing HCR, complete MMU-off flow, MMU-on dependency and missing
vector symbol. Complete flow recorded52 host events and preserved separate guest
and host VBARs. The added APSTS case executes the original shadow default and
reads the initializer's1.

Actual commands: `python -u -B -m research.vm_bootstrap.sptm_entry_sprr_source_check`
then `...sptm_entry_sprr_source_check --only-shadow`. A checker assertion initially
used GL permission index0 where the original table denies access; the saved
source result was reused and the assertion corrected to index4. Passed source
scopes were reused during that continuation. Each case retains
`source-original.json`; `build.json`, `source_adapter.c` and `source_adapter.so`
retain the compiled-source evidence. No firmware machine words execute in this
source-component check.
