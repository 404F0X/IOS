"""Rebuild each actor's guarded source bank without replaying guest code.

The range bank is rebuilt through the same main's twelve historical masked
writes and readbacks; no completed register field is assigned directly.
"""
from __future__ import annotations

import copy
from pathlib import Path

import sptm_guarded_entry_domain as guarded
from sptm_control_source import ControlSource, TIMERS
from vnode_reference_check import load, save


class Provider:
    def __init__(self, case, sprr, setup, saved, actor, owner, out):
        from sptm_entry_slot_cpu_stacks_check import A, live

        self.owner, self.out = owner, Path(out)
        # The base helper used by all main checkers is authoritative.
        from sptm_entry_slot_cpu_stacks_check import f
        self.base = f.base(case)
        cpu = owner.cpu
        before = live.cpu_frame(cpu)
        bank = live.context.banks(cpu)
        self.prior = guarded.Provider(case, sprr, setup, actor, owner, self.out / "prior")
        self.host, self.source = self.prior.host, self.prior.source
        expected = saved["guarded_entry"]
        event = next(e for e in saved["architecture_events"] if e["kind"] == "GENTER")
        initial = event["frame_in"]
        # Borrow the HOST directly. Runtime would reexecute old maintenance
        # helpers on today's CPU; this replay reconstructs source storage only.
        result = self.prior.backend.call(self.host, spsr=initial["pstate"],
            elr=self.prior.enter_abi["elr"], sp_el1=initial["sp"],
            immediate=self.prior.enter_abi["immediate"])
        assert result["completed"] and result["events"] == event["source_events"], result
        assert result["frame"] == dict(spsr=event["frame_out"]["pstate"],
            elr=event["frame_out"]["pc"], sp_el1=event["frame_out"]["sp"])
        self.replayed = []
        for old in saved["architecture_events"]:
            offset = old["pc"] - self.base
            if offset == 0x6B838:
                value = self.host.event("msr", "SCXTNUM_EL1", old["operand"])
                assert value is not None
            elif offset in (0x6B84C, 0x6B860):
                register = "SPRR_PERM_EL1" if offset == 0x6B84C else "SPRR_CONFIG_EL1"
                answer = self.source.call("sysreg", self.host, register=register,
                    value=old["operand"], spsr=result["frame"]["spsr"])
                assert answer["completed"] and answer["events"] == old["source_events"], answer
                value = answer["result"]
            else:
                continue
            assert value == old["value"]
            self.replayed.append(dict(pc=old["pc"], operand=old["operand"], value=value))
        assert len(self.replayed) == 3
        assert self.prior.setup.state() == expected["source"], "own guarded source/host journal differs"
        assert self.prior.backend.state() == expected["GENTER"], "own guarded backend differs"
        assert live.cpu_frame(cpu) == before and live.context.banks(cpu) == bank
        assert cpu.reg_read(A.UC_ARM64_REG_PSTATE) & 15 == 4
        self.reconstructed = dict(source=True, host=True, backend=True,
            actual_main_CPU_frame_unchanged=True, actual_main_roots_unchanged=True)
        self.control = ControlSource(self.source, self.out / "control-source")
        self.protection = self._ranges(actor)
        self.written, self.events = set(), []
        self.initial_source = copy.deepcopy(self.source.state())
        save(self.out / "guarded-source-reconstruction.json", dict(
            actor=actor, checks=self.reconstructed, guarded_vendor_writes_replayed=self.replayed,
            source_fields_assigned=0, old_guest_words_executed=0,
            current_CPU_frame_replaced=False, cold_CTRR_values_admitted=False,
            source_protection=self.protection))

    def _ranges(self, actor):
        sources = dict(original="sptm-entry-slot-copy/layout/layout-target.json.gz",
                       C="sptm-entry-slot-copy/layout/C-v1/C.json.gz")
        journal = load(guarded.source.Q / sources[actor])
        if actor == "C":
            while journal.get("scope") != "same-main-arm-io-ctrr":
                journal = journal["continuation"]
        events = [e for e in journal["architecture_events"]
                  if e.get("kind") == 13 and e.get("source_register")]
        assert len(events) == 12
        before, host_before = self.source.state(), copy.deepcopy(self.host.registers)
        host_events_before = len(self.host.events)
        writes = []
        for index, event in enumerate(events):
            assert event["pc"] == self.base + 0x766C0 + index * 8
            assert event["known"] and event["source_events"] == []
            name = event["source_register"]
            answer = self.source.call("guest_masked", self.host,
                                      register=name, value=event["operand"])
            readback = self.source.call("guest_masked", self.host, register=name, is_read=True)
            assert answer["completed"] and readback["completed"]
            assert answer["events"] == readback["events"] == []
            assert readback["result"] == event["value"]
            writes.append(dict(pc=event["pc"], word=event["word"], register=name,
                               operand=event["operand"], value=readback["result"]))
        ranges = self.source.range_state(self.host, include_aliases=True, include_el12=True)
        assert ranges["completed"]
        assert ranges["values"] == journal["architecture_bank"]["range_state"]["values"]
        # The masked storage is disjoint from every field consumed by the
        # already reconstructed SPRR/GXF/guarded suffix. Late replay is an
        # explicitly recorded reconstruction order, not guest execution.
        assert self.source.state() == before
        assert self.host.registers == host_before and len(self.host.events) == host_events_before
        ranges = {key: value for key, value in ranges.items() if key != "handle"}
        return dict(source_pin=guarded.source.PIN, range_state=ranges,
            journals=sources, producer_scope="same-main-arm-io-ctrr",
            original_producer_order="before post-layout SPRR/GXF/guarded entry",
            source_reconstruction_order="after guarded source replay; disjoint masked storage",
            source_and_host_nonrange_state_unchanged=True,
            writes_and_readbacks=writes, completed_register_fields_assigned=0,
            old_guest_words_executed=0)

    def call(self, kind, pc, operand, word):
        names = {0x75318: TIMERS[0], 0x7531C: TIMERS[1]}
        offset = pc - self.base
        event = dict(kind=kind, pc=pc, word=word, operand=operand, value=0,
            known=False, source_pin=guarded.source.PIN, native_hardware_completion=False)
        value, reason = 0, None
        if kind != 13 or offset not in names:
            reason = "current physical-main register producer/history not yet admitted"
        else:
            result = self.control.call(self.host, register=names[offset], value=operand)
            event.update(source_register=names[offset], source_events=result["events"])
            if result["completed"]:
                value = result["result"]
                self.written.add(names[offset])
            else:
                reason = result["pending"]
        event.update(known=reason is None, value=value)
        if reason is not None:
            event["reason"] = reason
        self.events.append(event)
        return reason is None, value, event

    def ordering_reason(self, kind):
        return self.prior.setup.predecessor._ordering_reason(kind)

    def state(self):
        values = self.control.state()
        return dict(source_pin=guarded.source.PIN, reconstruction=self.reconstructed,
            source=self.source.state(), host_registers=self.host.registers,
            host_events=self.host.events, backend=self.prior.backend.state(),
            new_timer_writes={name: values[name] for name in sorted(self.written)},
            source_protection=self.protection,
            cold_CTRR_values_admitted=False, old_guest_words_executed=0,
            current_CPU_frame_replaced=False, native_hardware_completion=False)

    def close(self):
        self.prior.close()


class NXSBarrier:
    """Optional completion of one original DSB, in an explicit software domain.

    This is not an m1n1 register mapping and does not execute a replacement
    instruction. The ordinary Provider and original entry remain strict.
    ISA admission and the synchronous-memory witness are separate inputs.
    """

    WORD, OFFSET = 0xD503363F, 0x7534C

    def __init__(self, owner, predecessor, *, enabled=False, admission=None, site=OFFSET):
        if site not in (self.OFFSET, 0x768E4, 0x76934):
            raise ValueError("unbound nXS site")
        self.site = site
        self.owner, self.predecessor = owner, predecessor
        self.enabled, self.admission = bool(enabled), copy.deepcopy(admission)
        self.receipts = []

    def _reason(self, kind, pc, operand):
        from sptm_entry_slot_cpu_stacks_check import f

        d = self.owner
        if (kind, pc, operand) != (11, f.base(d.c) + self.site, self.WORD):
            return "outside the single admitted original DSB NSHnXS site"
        if not self.enabled:
            return "explicit software nXS completion is disabled"
        if not isinstance(self.admission, dict):
            return "Arm ISA completion conditions have not been admitted"
        if (self.admission.get("FEAT_XS") is not True
                or self.admission.get("all_in_scope_obligations_complete") is not True
                or not self.admission.get("sources")):
            return "explicit FEAT_XS and completed-obligations ISA evidence missing"
        pending = d.c.get("post_guard_nxs_domain", {}).get("outstanding")
        if pending != dict(explicit_memory=0, implicit_memory=0, cache_maintenance=0,
                           TLB_maintenance=0, other_maintenance=0, applicable_features=0):
            return "complete software memory/maintenance/feature obligation domain missing"
        policy = d.c.get("software_dsb_domain", {})
        if policy != dict(processing_elements=1, memory="Normal RAM",
                          writes_synchronous=True, DMA_or_async_observers=False,
                          software_outstanding_transactions=0):
            return "single-PE synchronous Normal-RAM zero-outstanding contract missing"
        if self.receipts:
            return "this original DSB NSHnXS has already completed"
        prior = [e for e in self.predecessor["architecture_events"]
                 if e["pc"] == pc - 4]
        if (len(prior) != 1 or prior[0].get("kind") != 14
                or prior[0].get("word") != 0xD508871F or not prior[0].get("known")
                or prior[0].get("execution") != "actual retained-CPU standard instruction"):
            return "own immediately preceding native TLBI completion journal missing"
        return None

    def call(self, kind, pc, operand):
        from sptm_entry_slot_cpu_stacks_check import A, live, f

        d, cpu = self.owner, self.owner.cpu
        event = dict(kind=kind, pc=pc, word=self.WORD, operand=operand,
                     value=0, known=False, native_hardware_completion=False,
                     backend="explicit single-PE synchronous Normal-RAM DSB nXS completion")
        reason = self._reason(kind, pc, operand)
        if reason is not None:
            event["reason"] = reason
            return False, 0, event
        frame_before, roots_before = live.cpu_frame(cpu), live.context.banks(cpu)
        pstate_before = cpu.reg_read(A.UC_ARM64_REG_PSTATE)
        keys_before = {name: cpu.cpr_read(*enc)
                       for name, enc in f.mmu.prior.KEY_ENCODINGS.items()}
        assert frame_before["pc"] == pc
        assert cpu.reg_read(A.UC_ARM64_REG_PSTATE) & 15 == 4
        physical, path = live.translate(d, pc)
        raw = d.main_reader.read(physical, 4)
        assert raw == d.main_words[pc] == self.WORD.to_bytes(4, "little")
        # These are every byte of this actor's retained mutable RAM, not an
        # imported reference image. Each committing transport is synchronous:
        # native writes update Reader in the memory hook; C writes use the
        # Domain.write_physical CPU+Reader transport before returning.
        overlays = d.main_reader.state()["overlays"]
        checked = 0
        for block in overlays:
            address, data = block["address"], bytes.fromhex(block["data"])
            assert d.main_reader.read(address, len(data)) == data
            assert bytes(cpu.mem_read(address, len(data))) == data
            checked += len(data)
        assert checked > 0
        assert live.cpu_frame(cpu) == frame_before
        assert live.context.banks(cpu) == roots_before
        assert {name: cpu.cpr_read(*enc) for name, enc in f.mmu.prior.KEY_ENCODINGS.items()} == keys_before
        # Ordinary VMALLE1 precedes this nXS instruction. Discharge its full
        # completion requirement with a separately fetched/executed original
        # DSB NSH helper; no HCRX.FnXS or empty-XS0 shortcut is assumed.
        helper_pc, helper_word = f.base(d.c) + 0x6B7C4, 0xD503379F
        helper_physical, helper_path = live.translate(d, helper_pc)
        helper_raw = d.main_reader.read(helper_physical, 4)
        assert helper_raw == d.main_words[helper_pc] == helper_word.to_bytes(4, "little")
        cpu.emu_start(helper_pc, 0, count=1)
        assert cpu.reg_read(A.UC_ARM64_REG_PC) == helper_pc + 4
        cpu.reg_write(A.UC_ARM64_REG_PC, pc)
        assert live.cpu_frame(cpu) == frame_before
        assert cpu.reg_read(A.UC_ARM64_REG_PSTATE) == pstate_before
        assert live.context.banks(cpu) == roots_before
        assert {name: cpu.cpr_read(*enc) for name, enc in f.mmu.prior.KEY_ENCODINGS.items()} == keys_before
        helper = dict(operation="DSB NSH", pc=helper_pc, word=helper_word,
            physical=helper_physical, path=helper_path,
            execution="actual retained-CPU original ordinary DSB helper",
            purpose="complete the own preceding ordinary VMALLE1 without assuming HCRX.FnXS",
            guest_main_words_reexecuted=0, CPU_frame_and_roots_and_keys_preserved=True)
        receipt = dict(instruction="DSB NSHnXS", original_word=self.WORD,
            software_feature="FEAT_XS", admission=self.admission,
            processing_elements=1, memory="Normal RAM", writes_synchronous=True,
            DMA_or_async_observers=False, software_outstanding_transactions=0,
            mutable_RAM_bytes_checked=checked, mutable_RAM_blocks_checked=len(overlays),
            all_retained_writes_committed_to_CPU_and_Reader=True,
            preceding_native_TLBI_journal_verified=True,
            ordinary_TLBI_completion_helper=helper,
            completed_software_obligations=d.c["post_guard_nxs_domain"]["outstanding"],
            HCRX_FnXS_assumed=False,
            roots_unchanged=True, keys_unchanged=True, CPU_frame_unchanged_except_fallthrough=True,
            replacement_instruction_executed=False, firmware_word_changed=False,
            native_hardware_completion=False)
        # This sole PC movement is the explicit software barrier completion.
        # No replacement DSB, NOP, register write, or old guest word is run.
        cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
        expected = dict(frame_before, pc=pc + 4)
        assert live.cpu_frame(cpu) == expected
        assert cpu.reg_read(A.UC_ARM64_REG_PSTATE) == pstate_before
        assert live.context.banks(cpu) == roots_before
        assert {name: cpu.cpr_read(*enc) for name, enc in f.mmu.prior.KEY_ENCODINGS.items()} == keys_before
        self.receipts.append(receipt)
        d.pac_fetches.append(dict(pc=pc, physical=physical, word=raw.hex(), path=path))
        event.update(known=True, execution="explicit software completion of the original DSB NSHnXS",
                     physical=physical, path=path, completion_receipt=receipt)
        return True, 0, event

    def state(self):
        return dict(enabled=self.enabled, admission=self.admission,
                    completion_receipts=self.receipts,
                    replacement_instructions_executed=0, native_hardware_completion=False)
