"""Bind processor_init's ordinary CPU6 membership and global publication."""
from __future__ import annotations

from pmap_bootstrap_cpu_selection_check import B, boot, save, section

ENTRY, RETURN = B + 0x8038A54, B + 0x814FAC0
TICKET_UNLOCK, INTERRUPTS, UNLOCK = (B + n for n in (0x802F5D0, 0x815AB30, 0x802FB84))
CPU_ID = 6
PSET, MASTER, THREAD = (B + n for n in (0xAB52400, 0xAB4C028, 0xAC15D88))
LIST_LOCK, LIST, TAIL, COUNT, ARRAY = (B + n for n in (0xAB51E70, 0xAB56908, 0xABC7998, 0xAB5D8E8, 0xAB81EF8))
REGISTERS = {
    B + 0x802F5EC: (0xD538D088, "tpidr_el1"),
    B + 0x815AB40: (0xD53B4233, "daif"),
    B + 0x815AB50: (0xD538D094, "tpidr_el1"),
    B + 0x802FB94: (0xD538D088, "tpidr_el1"),
}
# Every other touched byte is inherited from the saved running-timers
# producer, including LOCKS' list lock and the complete active pset lock.
MUTABLE_STORAGE = ((LIST, 8), (TAIL, 8), (COUNT, 4), (ARRAY + CPU_ID * 8, 8))


def bind(k, out):
    """Return words, decoded, cold; fill only missing compiler declarations.

    Include after arm_processor.inc and the existing vector/LDADD helpers.
    The sole new top-level route is ENTRY -> arm_processor_publish. All
    ordinary nested calls execute directly on the same Context and bus.
    MRS uses action 8; nested PAC/RETAB use the existing actions 17/18.
    The normal DAIF=0x3c0 path performs no interrupt-mask write.
    """
    out.mkdir(parents=True, exist_ok=True)
    words, decoded, source = boot.dt.vr.source(k, [B + 0x8038838, TICKET_UNLOCK, INTERRUPTS, UNLOCK])
    spans = ((ENTRY, B + 0x8038BC4), (TICKET_UNLOCK, B + 0x802F628),
             (INTERRUPTS, B + 0x815AB98), (UNLOCK, B + 0x802FBD0))
    words = {pc: word for pc, word in words.items()
             if any(start <= pc < end for start, end in spans)}
    decoded = {pc: decoded[pc] for pc in words}
    assert len(words) == 159
    for pc, (word, name) in REGISTERS.items():
        assert int.from_bytes(words[pc], "little") == word, name
        assert decoded[pc] == ("mrs", ("x19, " if pc == B + 0x815AB40 else
                                      "x20, " if pc == B + 0x815AB50 else "x8, ") + name)
    cold, declarations = {}, []
    for address, size, role in (
        (LIST, 8, "processor_list compiler declaration"),
        (TAIL, 8, "processor_list_tail compiler declaration (read even for empty list)"),
        (COUNT, 4, "processor_count compiler declaration"),
        (ARRAY + CPU_ID * 8, 8, "only processor_array[6], the selected CPU's actual destination"),
    ):
        data, proof = section(k, address, size)
        assert data == bytes(size), role
        cold.update(enumerate(data, address))
        declarations.append(dict(address=address, bytes=size, role=role,
                                 data=data.hex(), source=proof, mutable=True))
    assert len(cold) == 28
    save(out / "arm-processor-publish-source.json", dict(
        build="21G93", entry=ENTRY, return_PC=RETURN, functions=source["functions"], bound_spans=spans,
        public=["osfmk/kern/processor.c:291..316", "osfmk/kern/processor.h:198..217,421",
                "osfmk/kern/lock_ticket.c:939..962", "osfmk/arm/machine_routines_common.c:1019..1073"],
        routes={str(ENTRY): "arm_processor_publish"},
        nested_calls=[dict(pc=B + 0x8038AF8, target=TICKET_UNLOCK, LR=B + 0x8038AFC),
                      dict(pc=B + 0x8038B00, target=INTERRUPTS, LR=B + 0x8038B04),
                      dict(pc=B + 0x8038B6C, target=UNLOCK, LR=B + 0x8038B70)],
        declarations=declarations, declared_bytes=len(cold), mutable_storage=MUTABLE_STORAGE,
        mutable_overlap_policy="fill absent bytes only; preserve existing values and typed origins",
        registers=[[pc, word, name] for pc, (word, name) in REGISTERS.items()],
        existing_helpers=["arm_processor_unlock", "startup_lock_add", "load_vector", "timer_store_q0",
                          "typed caller spills", "compare", "cpu_action"],
        atomic_ABI="single boot CPU: LDADDA and CASA are ordered actual read/write bus accesses; inherited atomic profile",
        inherited_inputs=dict(X8_DAIF="actual preceding MRS, CPU6 normal value 0x3c0",
                              X19=CPU_ID, X20=MASTER, X21=PSET, X22=THREAD,
                              signed_processor_init_frame="original SP..SP+3f, including typed X19..X24/FP/LR",
                              stack_backing="normal nested frames require original SP-0x20..SP-1",
                              pset_ticket_lock=[PSET + 0x100, 16], processor_list_lock=[LIST_LOCK, 8],
                              thread_fields=[[THREAD + 0x1A8, 4], [THREAD + 0x4A0, 4], [THREAD + 0x1A0, 8]],
                              current_CPU_AST="actual thread->CpuDatap +0x44 byte",
                              software_system_bank="TPIDR_EL1 and DAIF, action 8; original PAC bank"),
        normal_CPU6=dict(cpu_membership_OR=1 << CPU_ID,
                         pset_map_offsets=[0x58, 0x60, 0x68, 0xA0],
                         pset_count_offset=0x10, pset_count=1,
                         pset_low_hi_offsets=[8, 0xC], pset_low_hi=[CPU_ID, CPU_ID],
                         ticket_before="live u32 PSET+108 = 0x00000144",
                         ticket_after="real LDADDA/release => 0x01010144; owner PSET+10c cleared",
                         list_head=MASTER, list_tail=MASTER, processor_count=1,
                         array_slot=ARRAY + CPU_ID * 8, array_value=MASTER,
                         thread_preemption_depth="two independent increment/decrement pairs restore incoming depth",
                         DAIF="live 0x3c0 read, no mask change", return_PC=RETURN,
                         SP_delta=0x40, restored="original typed X19..X24/FP/LR; real RETAB",
                         return_X0=LIST_LOCK, return_NZCV=6),
        strict_boundaries=dict(initial_DAIF_set=B + 0x8038A58, ticket_wait=B + 0x8038B90,
                               list_lock_wait=B + 0x8038BA4, list_lock_slow=B + 0x8038BA8,
                               enable_interrupts=B + 0x815AB4C, mask_interrupts=B + 0x815AB80,
                               preemption_underflow=B + 0x8736D80, urgent_AST=B + 0x815E44C),
        words=[[pc, word.hex(), *decoded[pc]] for pc, word in sorted(words.items())]))
    return words, decoded, cold
