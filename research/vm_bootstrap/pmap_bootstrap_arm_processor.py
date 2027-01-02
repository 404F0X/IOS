"""Bind normal CPU6 processor_bootstrap through its scheduler-load handoff."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

CALLER, ENTRY, PSET_INIT, PROCESSOR_INIT = (B + n for n in (0x814FABC, 0x8038514, 0x8038608, 0x8038838))
HANDOFF, UNLOCK = B + 0x8043138, B + 0x802FB84
PSET, NODE0, NODE1 = B + 0xAB52400, B + 0xAB81CF0, B + 0xAB81D40
PCORE, ECORE, MASTER = B + 0xAB521E0, B + 0xAB521E8, B + 0xAB4C028
NODE_LOCK, PSET_ARRAY = B + 0xAB522C0, B + 0xAB56A90
BOOT_CLUSTER, MASTER_CPU = B + 0x7A65268, B + 0x7A78DB8
QUEUES = (B + 0xAB815C0, B + 0xAB569B0, B + 0xAB82100, B + 0xAB56A68, B + 0xAB56B30)
REGISTERS = {
    B + 0x80387B4: (0xD538D081, "tpidr_el1"),
    B + 0x802FB94: (0xD538D088, "tpidr_el1"),
}
MUTABLE_STORAGE: tuple[tuple[int, int], ...] = ()


def _ranges(rows):
    merged = []
    for start, size in sorted(rows):
        end = start + size
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return tuple((start, end - start) for start, end in merged)


def bind(k, out):
    """Return (words, decoded, cold), saving arm-processor-source.json.

    Mutable declarations fill missing bytes only; retain all existing values
    and typed origins. Immutable literals must agree. The initialized node
    lock, live thread/CPU, boot-cluster pointer and master_cpu are inherited.
    The C include uses existing timer_store_q0 and load_vector helpers.
    Normal handoff is status=0, stop=8043138, X30=8038900, own frame retained.
    """
    global MUTABLE_STORAGE
    out.mkdir(parents=True, exist_ok=True)
    caller_raw, caller_proof = k.word(CALLER)
    caller_word = int.from_bytes(caller_raw, "little")
    assert caller_word & 0xFC000000 == 0x94000000
    displacement = caller_word & 0x3FFFFFF
    if displacement & (1 << 25):
        displacement -= 1 << 26
    assert CALLER + displacement * 4 == ENTRY
    words, decoded, source = boot.dt.vr.source(k, [ENTRY, PSET_INIT, PROCESSOR_INIT, UNLOCK])
    spans = ((ENTRY, PSET_INIT), (PSET_INIT, PROCESSOR_INIT),
             (PROCESSOR_INIT, B + 0x8038900), (UNLOCK, B + 0x802FBD0))
    words = {pc: word for pc, word in words.items()
             if any(start <= pc < end for start, end in spans)}
    decoded = {pc: decoded[pc] for pc in words}
    assert len(words) == 270
    for pc, (word, name) in REGISTERS.items():
        assert int.from_bytes(words[pc], "little") == word, name
    cold, declarations, mutable = {}, [], []

    def declare(address, size, role, writable=True):
        data, proof = section(k, address, size)
        if writable:
            # master_processor is a real zero initializer in __percpu;
            # the other touched objects use zero-fill sections.
            assert data == bytes(size), role
            mutable.append((address, size))
        for offset, value in enumerate(data):
            field = address + offset
            assert field not in cold or cold[field] == value
            cold[field] = value
        declarations.append(dict(address=address, bytes=size, role=role,
                                 mutable=writable, data=data.hex(), source=proof))

    # Admit only the fields touched by this scope. Unrelated runqueue and
    # scheduler state stays with its own producer rather than a whole pset.
    pset_fields = (
        (0, 0x50), (0x58, 0x60), (0x100, 0x10), (0x850, 8),
        (0x3CF0, 0x50), (0x3D48, 0x40), (0x3DC0, 0x85),
    )
    for offset, size in pset_fields:
        declare(PSET + offset, size, "pset0 actual compiler storage fields")
    for address, size, role in (
        (NODE0, 0x30, "pset_node0 touched compiler fields"),
        (NODE1 + 0x20, 4, "pset_node1 cluster type compiler field"),
        (PCORE, 16, "pcore_node and ecore_node pointer compiler storage"),
        (PSET_ARRAY, 16, "pset_array first two slots for the published two-cluster tree"),
        (MASTER, 0x58, "master_processor touched initial fields"),
        *((address, 16, "actual global task/thread queue head compiler storage") for address in QUEUES),
    ):
        declare(address, size, role)
    declare(B + 0x700D958, 8, "actual pset timer queue constant", False)
    declare(B + 0x700E7C0, 16, "actual processor initial deadline/priorities literal", False)
    MUTABLE_STORAGE = _ranges(mutable)
    assert all(address + j in cold for address, size in MUTABLE_STORAGE for j in range(size))
    save(out / "arm-processor-source.json", dict(
        build="21G93", entry=ENTRY,
        caller=dict(pc=CALLER, word=caller_word, target=ENTRY,
                    return_PC=CALLER + 4, source=caller_proof),
        routing=[dict(call_PC=B + 0x80385A4, target=PSET_INIT, return_PC=B + 0x80385A8),
                 dict(tail_PC=B + 0x8038818, target=UNLOCK,
                      LR="authenticated pset caller 80385A8"),
                 dict(tail_PC=B + 0x8038604, target=PROCESSOR_INIT,
                      LR="authenticated original arm_init caller, normally 814FAC0"),
                 dict(call_PC=B + 0x80388FC, target=HANDOFF, return_PC=B + 0x8038900)],
        public=["osfmk/arm64/sptm/arm_init_sptm.c:729",
                "osfmk/kern/processor.c:191..234,243..266,570..640"],
        functions=source["functions"], bound_spans=spans,
        declarations=declarations, declared_bytes=len(cold), mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill absent bytes only; retain all existing live values and typed origins",
        immutable_overlap_policy="actual literal bytes must agree",
        reused_implementation="pmap_pte_page.c hw_lock_unlock algorithm adapted to Context/typed caller spills; shared timer_store_q0/load_vector",
        registers=[[pc, word, name] for pc, (word, name) in REGISTERS.items()],
        inherited_inputs=dict(boot_cluster_pointer=BOOT_CLUSTER,
                              boot_cluster_fields="published target cluster_id u32 +0, cluster_type u32 +4",
                              master_cpu=MASTER_CPU,
                              pset_node_lock=[NODE_LOCK, 8, "actual LOCKS-initialized owner; cold replacement omitted"],
                              current_thread="actual TPIDR_EL1 bank",
                              thread_preemption_count_offset=0x1A8,
                              thread_CpuDatap_offset=0x1A0,
                              CPU_urgent_AST_byte_offset=0x44,
                              stack="retain caller backing and typed origins through entry SP-0x70",
                              PAC="inherit each actor's existing IB key/control bank"),
        normal_CPU6=dict(boot_cluster_id=1, boot_cluster_type=2, master_cpu=6,
                         pset=PSET, pset_cluster_type=2, node0_type=2, node1_type=1,
                         pcore_node=NODE0, ecore_node=NODE1,
                         pset_array_slot=PSET_ARRAY + 8, node0_pset_map_or=2,
                         global_queues=[[address, address, address] for address in QUEUES],
                         processor=MASTER, processor_cpu_id=6, processor_state=0,
                         processor_pset=PSET, pset_cpu6_state_address=PSET + 0x3D60 + 6 * 4,
                         pset_cpu6_state_value=6,
                         preemption_count="increment before node lock, real unlock restores original depth",
                         handoff=dict(status=0, stop=HANDOFF, X0=PSET, X1=0,
                                      X30=B + 0x8038900, SP_delta=-0x40,
                                      processor_init_frame="retained; PAC/signature and callee-saved origins preserved")),
        strict_boundaries=dict(nonboot_pset=B + 0x80386DC,
                               node_lock_wait=B + 0x803881C,
                               node_lock_slow=B + 0x802F9CC,
                               preemption_underflow=B + 0x8736D80,
                               urgent_AST=B + 0x815E44C,
                               nonmaster_processor=B + 0x804A368),
        words=[[pc, value.hex(), *decoded[pc]] for pc, value in sorted(words.items())]))
    return words, decoded, cold
