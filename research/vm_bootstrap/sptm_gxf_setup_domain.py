"""Pinned-source GXF register preparation on the retained physical-main CPU.

Each actor reconstructs its own source handle by its saved architecture
journal. No old guest code is rerun and no completed source fields are set.
The original CPU remains the owner of stage1 roots, keys, SP and execution.
"""
from __future__ import annotations

import copy
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import arm64_const as A

import sptm_post_layout_sprr_domain as prior
from sptm_loader_backing import LoaderBacking

REGISTERS = {
    0x6B888: ("sysreg", "GXF_CONFIG_EL1"),
    0x6B894: ("guest_gxf_stored", "GXF_ABORT_EL1"),
    0x6B8A0: ("guest_gxf_stored", "GXF_ENTER_EL1"),
}
SITES = {0x6B888: (13, 0xD51EF141), 0x6B894: (13, 0xD51EF841),
         0x6B8A0: (13, 0xD51EF821), 0x6B8A4: (11, 0xD5033FDF)}


class Provider:
    def __init__(self, case, saved, actor, domain, output):
        self.case, self.owner, self.output = case, domain, Path(output)
        self.base = (
            case["image_load_base"] - 0x4000 + case["fields"]["virt_base"]
            - case["fields"]["phys_base"]) & prior.MASK
        self.predecessor = prior.Provider(case, saved, actor, domain, self.output / "predecessor")
        self.failure = copy.deepcopy(self.predecessor.failure)
        self.replayed_actions = 0
        self.events = []
        self.fetch_epoch = 0
        self.words = self._bind()
        if self.failure is None:
            try:
                # The provider invokes source functions only. In particular,
                # its replay of TLBI/DSB/ISB does not reexecute CPU instructions.
                for old in saved["architecture_events"]:
                    known, value, _ = self.predecessor.call(old["kind"], old["pc"], old["operand"])
                    self.replayed_actions += 1
                    if not known or value != old["value"]:
                        raise prior.ReplayGap("own SPRR suffix journal differs", pc=old["pc"])
                expected, observed = saved["post_layout_sprr"], self.predecessor.state()
                for key in ("community_SPRR", "host_registers", "host_events"):
                    if observed[key] != expected[key]:
                        raise prior.ReplayGap("own post-SPRR source reconstruction differs", field=key)
                source = self.predecessor.replay.source
                self.extension = source.enable_gxf_stored(self.output / "stored-source")
                if self.extension.get("completed") is False:
                    raise prior.ReplayGap("stored GXF source extension unavailable",
                                          detail=self.extension)
            except prior.ReplayGap as exc:
                self.failure = exc.detail
        self._receipt(actor)

    def _bind(self):
        reader = LoaderBacking(self.case["plan"])
        try:
            words = {}
            for offset in SITES:
                word = reader.read(self.case["image_load_base"] + offset - 0x4000, 4)
                assert int.from_bytes(word, "little") == SITES[offset][1]
                ins = next(Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(word, self.base + offset))
                assert ins.mnemonic == ("msr" if SITES[offset][0] == 13 else "isb")
                words[self.base + offset] = word
            return words
        finally:
            reader.close()

    def _receipt(self, actor):
        from vnode_reference_check import save
        save(self.output / ("gxf-" + actor + "-source-replay.json"), dict(
            source_pin=prior.PIN, ready=self.failure is None, failure=self.failure,
            own_cold_source_calls=self.predecessor.replay_calls,
            own_post_SPRR_actions_replayed=self.replayed_actions,
            completed_source_fields_assigned=0, old_guest_words_reexecuted=0,
            current_main_CPU_replaced=False, source_extension="original VREG_STORED cases",
            GENTER_executed=False))

    def call(self, kind, pc, operand):
        word = int.from_bytes(self.words.get(pc, b""), "little")
        event = dict(kind=kind, pc=pc, word=word, operand=operand, value=0,
                     known=False, source_pin=prior.PIN, native_hardware_completion=False,
                     CPU_instruction_executed=False, source_events=[])
        reason, value = self.failure, 0
        before = self.predecessor._cpu_bank()
        if reason is None and before != self.predecessor.initial_cpu_bank:
            reason = "current main CPU translation bank changed during GXF register setup"
        if reason is None and SITES.get(pc - self.base) != (kind, word):
            reason = "unbound GXF setup operation"
        if reason is None and kind == 13:
            if self.predecessor.replay.host.registers.get("SYS_SCTLR_EL12", 1) & 1:
                reason = "source host MMU-on shadow-table builder unavailable"
            else:
                operation, register = REGISTERS[pc - self.base]
                result = self.predecessor.replay.source.call(
                    operation, self.predecessor.replay.host, register=register, value=operand,
                    is_read=False, spsr=self.owner.cpu.reg_read(A.UC_ARM64_REG_PSTATE))
                event.update(source_register=register, source_operation=operation,
                             source_events=result["events"], source_completed=result["completed"])
                if result["completed"]:
                    value = result["result"]
                else:
                    reason = result["pending"]
        elif reason is None:
            if operand != word:
                reason = "GXF ISB raw word differs"
            else:
                reason = self.predecessor._ordering_reason(kind)
                if reason is None:
                    self.fetch_epoch += 1
        if self.predecessor._cpu_bank() != before:
            reason = "source GXF register operation changed actual stage1 roots"
        event.update(known=reason is None, value=value, fetch_epoch=self.fetch_epoch,
                     current_CPU_bank=before)
        if reason is not None:
            event["reason"] = reason
            self.failure = dict(reason=reason, pc=pc, word=word)
        self.events.append(event)
        return reason is None, value, event

    def state(self):
        data = dict(source_pin=prior.PIN, ready=self.failure is None,
                    failure=copy.deepcopy(self.failure),
                    own_cold_source_calls=self.predecessor.replay_calls,
                    own_post_SPRR_actions_replayed=self.replayed_actions,
                    old_guest_words_reexecuted=0, completed_source_fields_assigned=0,
                    fetch_epoch=self.fetch_epoch, GENTER_executed=False,
                    native_hardware_completion=False, current_main_CPU_replaced=False,
                    standard_stage1_owner="retained actual CPU")
        if self.predecessor.replay is not None:
            data.update(source=self.predecessor.state(),
                        stored_registers=self.predecessor.replay.source.gxf_stored_state())
        return data

    def close(self):
        self.predecessor.close()
