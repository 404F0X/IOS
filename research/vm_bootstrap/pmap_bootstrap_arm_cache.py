"""21G93 do_cacheid code, cold compiler declarations and strict MRS sites."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY = B + 0x8154464
BITMAP, ARRAY = B + 0xABEB928, B + 0xABEB92C
BOOT_POINTER, COLORS = B + 0x7A64C58, B + 0xAB81B40
TYPE_TABLE = B + 0x7015634
MUTABLE_STORAGE = ((BITMAP, 1), (ARRAY, 3 * 0x30), (BOOT_POINTER, 8), (COLORS, 4))
REGISTERS = {
    B + 0x8154484: (0xD53800AB, "mpidr_el1"),
    B + 0x81544FC: (0xD539002E, "clidr_el1"),
    B + 0x8154518: (0xD5390010, "ccsidr_el1"),
    B + 0x81545D4: (0xD539000D, "ccsidr_el1"),
    B + 0x8154630: (0xD5390009, "ccsidr_el1"),
}
SELECTORS = {
    B + 0x8154510: (0xD51A000B, 11),
    B + 0x81545CC: (0xD51A000E, 14),
    B + 0x8154628: (0xD51A0009, 9),
}
ISBS = {B + pc: 0xD5033FDF for pc in (0x8154514, 0x81545D0, 0x815462C)}


def bind(k, out):
    """Return (words, decoded, cold), without supplying hardware registers.

    Fill missing MUTABLE_STORAGE bytes only, retaining all live RAM and typed
    origins. Immutable lookup bytes must match the KC. The current topology,
    stack and architectural register bank are inherited. The caller provides
    actions 32 (CSSELR write) and 33 (ISB), with synchronized selector
    state governing CCSIDR reads after each ISB. Missing MRS input stays strict.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [ENTRY])
    assert len(words) == 161 and max(words) == B + 0x81546E4
    for pc, (word, name) in REGISTERS.items():
        assert int.from_bytes(words[pc], "little") == word, name
    for pc, (word, register) in SELECTORS.items():
        assert int.from_bytes(words[pc], "little") == word and word & 31 == register
    for pc, word in ISBS.items():
        assert int.from_bytes(words[pc], "little") == word
    assert int.from_bytes(words[B + 0x81544E0], "little") == 0x38E8314B
    cold, declarations = {}, []
    for address, size, role in (
        (BITMAP, 1, "mutable cpuid_cache_info_bitmap compiler declaration"),
        (ARRAY, 3 * 0x30, "mutable cpuid_cache_info[3] actual compiler storage"),
        (BOOT_POINTER, 8, "mutable cpuid_cache_info_boot_cpu compiler declaration"),
        (COLORS, 4, "mutable vm_cache_geometry_colors compiler declaration"),
        (TYPE_TABLE, 32, "immutable optimized CCSIDR cache-type switch table"),
    ):
        data, proof = section(k, address, size)
        if address == TYPE_TABLE:
            assert data == bytes.fromhex("0300000002000000040000000100000004000000040000000400000000000000")
        else:
            assert data == bytes(size)
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, data=data.hex(),
                                 role=role, source=proof,
                                 mutable=address != TYPE_TABLE))
    save(out / "arm-cache-source.json", dict(
        build="21G93", entry=ENTRY, runtime_return="inherited caller X30",
        public=["osfmk/arm/cpuid.c:79..84,289..408", "osfmk/arm/cpuid.h:205..226",
                "osfmk/arm64/machine_routines.c:1252..1289"],
        functions=source["functions"], declarations=declarations,
        mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill missing bytes only; preserve all live values and typed origins",
        immutable_overlap_policy="lookup-table overlaps must equal actual KC bytes",
        registers=[[pc, word, name] for pc, (word, name) in REGISTERS.items()],
        selectors=[[pc, word, register] for pc, (word, register) in SELECTORS.items()],
        isbs=[[pc, word] for pc, word in ISBS.items()],
        atomic=dict(pc=B + 0x81544E0, word=0x38E8314B, operation="LDSETALB",
                    width=1, memory_order="acquire-release",
                    software_domain="one CPU, serialized bus read/OR/write; W11 receives the previous byte after successful write"),
        inherited_topology=dict(info=B + 0x7A65238,
                                count_read=B + 0x7A6523C,
                                rows_pointer_read=B + 0x7A65250,
                                row_stride=0x78, phys_id_offset=4,
                                cluster_type_offset=0x10,
                                MPIDR_lookup_mask=0xFFFF),
        inspected_upstream=dict(
            directory="startup-locks/arm-init-return",
            files=["source.json", "input.json.gz", "step-target.json.gz"],
            topology_source="topology-publication/ten-running6-arm-io/publish-target.json.gz",
            published_rows=10, selected_row=6, phys_id=0x100, cluster_type=2,
            BootCpuData=B + 0xAB4C630, BootCpuData_cpu_number=6,
            architecture_bank=["tpidr_el0", "tpidrro_el0", "tpidr_el1"],
            missing_hardware_inputs=["MPIDR_EL1", "CLIDR_EL1", "selector-dependent CCSIDR_EL1"],
            first_strict_boundary=B + 0x8154484,
            cache_storage_before_this_binding="absent; supplied here as actual cold compiler declarations"),
        expected_data_flow=dict(
            row="search live topology rows for MPIDR_EL1 & 0xffff",
            bitmap="OR 1 << cluster_type into the real previous byte; skip an already-published type",
            CPU6_slot=ARRAY + 2 * 0x30,
            first_type_boot_pointer="original 8154508 store only when previous bitmap byte was zero",
            selectors="0 for L1 data/unified, then 4 for CLIDR L3 unified or 2 for L2 data/unified; 1 for separate L1 instructions",
            geometry="derive sizes, line size and associativity from actual selected CCSIDR fields",
            completed_boot_slot="original 81546BC publication of c_valid=1",
            supplied_hardware_values=0),
        external_boundary=dict(nonboot_cluster_rw_lock=B + 0x802DC10,
                               caller_return_PC=B + 0x8154670,
                               actual_argument=B + 0xABEB918),
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
