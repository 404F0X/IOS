# Ordered BootArgs and ADT publication

One finite recipient memory now receives the two actual source writers in
original publication order: `HV.load_macos_sptm:2252` calls the entire
`HV._write_boot_args:1823-1837`, then `HV.start:2327-2330` builds, checks and
publishes ADT. Source pin is m1n1
`1c6e5d8914628250709350418546f6bdc426f8cd` (GPL-2.0-or-later).

The independent C component directly calls `sptm_bootargs_source.c` and
`sptm_adt_source.c` with the same publication callback. It recomputes from the
original complete caller BootArgs, original T8132 wire tree and explicit raw
property edits. Neither original completed output nor another recipient's RAM
is an input. A pending second producer preserves an already committed first
publication; there is no rollback or successful callee service.

## Reusable interface

`vm_sptm_boot_publication_reference(rawBA,nBA,rawDT,nDT,edits,nEdits,
&ba_layout,&dt_layout,write,opaque,&result)` is in the adjacent header.
Result contains both existing producer results, stage/status and independent
`bootargs_retired/adt_retired` flags. Link the three source files directly.
Layouts are explicit caller declarations: the two DT addresses must be the
same and declared capacity must equal inherited caller `devtree_size` when
that source context is known. No native capacity/address is guessed.

Python integration is exported from `sptm_boot_publication_check.py`:

```python
c = fixture(capacity=declared_capacity,
            bootargs_address=declared_bootargs_PA,
            dt_address=declared_DT_PA,
            top_of_kernel_data=declared_top,
            plan=source_prefix_plan, caller_raw=optional_original_full_bytes)
lib = load_library(Q / 'sptm-boot-publication/build/boot_publication.so')
result = reference(c, recipient_write, lib)
```

`recipient_write(address, bytes)` is invoked at the actual C publication point
and must return a commit boolean. It can write the downstream consumer's own
backing directly. `fixture.outputs` and the checker's A5-filled private output
storage are test declarations, not RAM to import into another Bus.
`build(output_directory)` compiles the same three C files if required.

With no `caller_raw`, fixture explicitly creates software revision2/version0
caller input from the prior complete raw caller fixture and the supplied DT
capacity. All other inherited fields remain those explicit software caller
values. Provided `caller_raw` bytes receive no supplementation. The real tree
input is the T8132 original template with21 committed loader fields supplied
as an ordered raw edit sequence. The RTBuddySeg frontier remains in fixture
provenance. Component parsing occurs at each raw writer boundary; earlier
HV.init and runtime acquisition are outside this finite publication ABI.

## Results

`Q/sptm-boot-publication/checks.json`: **PASS_SPTM_BOOT_PUBLICATION**, five
new combined scopes; original source writes were saved before compiling C.
Every case compares full ordered write data/addresses and complete recipient
memory, as well as both retirement states.

- Complete explicit T8132+source21 case: BootArgs736 bytes then ADT300376
  bytes, with declared DT capacity0x4C000. Published BootArgs obey
  `devtree_VA = DT_PA - phys_base + virt_base`; `devtree_size` retains caller
  bytes and equals that explicitly declared capacity.
- Capacity0x4000: the original ADT assertion fails after BootArgs has retired;
  BootArgs contains the inherited0x4000 capacity and DT storage is untouched.
- Current known32-byte input: parser stops before either publication, at
  missing `top_of_kernel_data` offset0x20/width8. Remaining bytes stay unknown.
- Missing source `devtree_size` context: BootArgs remains published; original
  ADT capacity-field access is pending and DT storage stays untouched.
- Unknown ADT backing: BootArgs remains published and no ADT write commits.

```text
wsl -d Codex-AppleResearch -u researcher --cd <R-under-/mnt/c> -- /home/researcher/apple-research/.venv/bin/python -u -B research/vm_bootstrap/sptm_boot_publication_check.py
```

No old scope was rerun. Results/builds use the root-provided Q-to-G junction.
Native BootArgs/finalDT, RTBuddySeg/LPOL acquisition and the continuous loader
handoff remain separate inputs; all successful combined cases are explicit
software raw-component ABIs. No other source parser was expanded.
