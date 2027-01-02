"""Original m1n1 GENTER plus guarded-register projections on owned CPUs."""
from __future__ import annotations

import ast
import copy
from pathlib import Path

import sptm_entry_sprr_source as source
import sptm_gxf_setup_domain as setup
from sptm_loader_backing import LoaderBacking

HELPERS = {"dsb ishst": (0x87824, 0xD5033A9F), "tlbi vmalle1": (0x6B7C0, 0xD508871F),
           "dsb nsh": (0x6B7C4, 0xD503379F), "isb": (0x6B7C8, 0xD5033FDF)}
GUARD = {0x6B838: (13, 0xD51EFB20), 0x6B84C: (13, 0xD51EF1C0),
         0x6B860: (13, 0xD51EF100), 0x6B864: (11, 0xD5033FDF),
         0x6B868: (14, 0xD508871F), 0x6B86C: (11, 0xD5033B9F),
         0x6B870: (11, 0xD508751F), 0x6B874: (13, 0xD50040BF),
         0x6B87C: (13, 0xD500409F)}


class Runtime:
    """Borrow one existing host bank; execute newly induced sysops on its CPU."""
    def __init__(self, owner):
        self.owner, self.host = owner, owner.host

    @property
    def events(self):
        return self.host.events

    @property
    def pending(self):
        return self.host.pending

    @pending.setter
    def pending(self, value):
        self.host.pending = value

    def event(self, kind, name, operand):
        if kind == "sysop":
            self.owner.maintenance(name)
        return self.host.event(kind, name, operand)


class Provider:
    def __init__(self, case, saved_sprr, saved_setup, actor, domain, out):
        from sptm_genter_source import GenterSource, genter_abi
        self.case, self.owner, self.out = case, domain, Path(out)
        self.setup = setup.Provider(case, saved_sprr, actor, domain, self.out / "prior")
        self.base = self.setup.base
        self.failure = copy.deepcopy(self.setup.failure)
        self.maintenance_events, self.events = [], []
        self.genter_completed = False
        self.replayed_setup_actions = 0
        if self.failure is not None:
            raise RuntimeError(self.failure)
        for event in saved_setup["architecture_events"]:
            known, value, _ = self.setup.call(event["kind"], event["pc"], event["operand"])
            self.replayed_setup_actions += 1
            assert known and value == event["value"]
        assert self.setup.state() == saved_setup["post_layout_gxf"], "own GXF setup journal differs"
        self.source = self.setup.predecessor.replay.source
        self.host = self.setup.predecessor.replay.host
        self.runtime = Runtime(self)
        # These newly needed host operations are admitted by the inherited
        # single-PE synchronous Normal-RAM domain, before running the source.
        assert self.setup.predecessor._ordering_reason(11) is None
        assert self.setup.predecessor._ordering_reason(14) is None
        self.host.sysops.update(HELPERS)
        self.backend = GenterSource(self.source, self.out / "genter-source")
        admitted = self.backend.state()
        assert admitted["active_mmu"] == "mmu_el20"
        assert admitted["context"] == "XNU"
        assert admitted["current_shadows_present"] == [False, False]
        self.enter_abi = genter_abi(self.base + 0x6B8AC, 0x00201420)
        self._bind()

    def _bind(self):
        self.words = {}
        reader = LoaderBacking(self.case["plan"])
        try:
            for offset, (_, word) in GUARD.items():
                raw = reader.read(self.case["image_load_base"] + offset - 0x4000, 4)
                assert int.from_bytes(raw, "little") == word
                self.words[self.base + offset] = raw
            for offset, word in HELPERS.values():
                raw = reader.read(self.case["image_load_base"] + offset - 0x4000, 4)
                assert int.from_bytes(raw, "little") == word
        finally:
            reader.close()
        path = source.SOURCE_DIR / "proxyclient_m1n1_hv_sprr.py"
        tree = ast.parse(path.read_text())
        table = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                     and any(isinstance(t, ast.Name) and t.id == "REMAP" for t in n.targets))
        mappings = {a.attr: b.attr for a, b in zip(table.keys, table.values, strict=True)}
        assert mappings["TPIDR_GL2"] == "SCXTNUM_EL1"
        assert mappings["SCXTNUM_EL1"] == "SCXTNUM_EL12"
        self.remap = dict(source=str(path), line=table.lineno, guest="TPIDR_GL2", host="SCXTNUM_EL1",
                          source_pin=source.PIN)
        self.host.writable.add("SCXTNUM_EL1")

    def maintenance(self, name):
        from sptm_entry_slot_cpu_stacks_check import A, live
        if name not in HELPERS:
            raise RuntimeError("unadmitted source GENTER maintenance: " + name)
        offset, word = HELPERS[name]
        cpu = self.owner.cpu
        before, bank = live.cpu_frame(cpu), self.setup.predecessor._cpu_bank()
        physical, path = live.translate(self.owner, self.base + offset)
        assert int.from_bytes(self.owner.main_reader.read(physical, 4), "little") == word
        cpu.emu_start(self.base + offset, 0, count=1)
        assert cpu.reg_read(A.UC_ARM64_REG_PC) == self.base + offset + 4
        cpu.reg_write(A.UC_ARM64_REG_PC, before["pc"])
        assert live.cpu_frame(cpu) == before
        assert self.setup.predecessor._cpu_bank() == bank
        self.owner.pac_fetches.append(dict(pc=self.base + offset, physical=physical,
                                          word=word.to_bytes(4, "little").hex(), path=path))
        self.maintenance_events.append(dict(operation=name, helper_pc=self.base + offset,
            word=word, physical=physical, path=path, execution="retained actual CPU",
            induced_by="original m1n1 GENTER source; extra helper, not guest-main replay"))

    def enter(self, pc, word, frame):
        from sptm_entry_slot_cpu_stacks_check import A, live
        assert pc == self.base + 0x6B8AC and word == 0x00201420
        physical, path = live.translate(self.owner, pc)
        assert int.from_bytes(self.owner.main_reader.read(physical, 4), "little") == word
        before = self.setup.predecessor._cpu_bank()
        assert before == self.setup.predecessor.initial_cpu_bank
        result = self.backend.call(self.runtime, spsr=frame["pstate"], elr=self.enter_abi["elr"],
                                   sp_el1=frame["sp"], immediate=self.enter_abi["immediate"])
        event = dict(kind="GENTER", pc=pc, word=word, frame_in=frame, physical=physical,
                     path=path, completed=result["completed"], source_events=result["events"],
                     native_hardware_completion=False)
        if not result["completed"]:
            self.failure = result["pending"]
            event["pending"] = self.failure
            self.events.append(event)
            return False, None
        output = result["frame"]
        assert output["elr"] == self.base + 0x6B838
        cpu = self.owner.cpu
        cpu.reg_write(A.UC_ARM64_REG_PSTATE, output["spsr"])
        cpu.reg_write(A.UC_ARM64_REG_SP, output["sp_el1"])
        cpu.reg_write(A.UC_ARM64_REG_PC, output["elr"])
        assert self.setup.predecessor._cpu_bank() == before
        self.genter_completed = True
        projected = dict(pc=output["elr"], sp=output["sp_el1"], pstate=output["spsr"])
        event["frame_out"] = projected
        self.events.append(event)
        self.owner.pac_fetches.append(dict(pc=pc, physical=physical,
                                          word=word.to_bytes(4, "little").hex(), path=path))
        return True, projected

    def call(self, kind, pc, operand):
        from sptm_entry_slot_cpu_stacks_check import A, live
        offset = pc - self.base
        word = int.from_bytes(self.words.get(pc, b""), "little")
        assert GUARD.get(offset) == (kind, word)
        before = self.setup.predecessor._cpu_bank()
        cpu = self.owner.cpu
        event = dict(kind=kind, pc=pc, word=word, operand=operand, known=False,
                     value=0, native_hardware_completion=False)
        reason, value = self.failure, 0
        if reason is None and not self.genter_completed:
            reason = "guarded source transition has not completed"
        if reason is None and offset == 0x6B838:
            value = self.host.event("msr", "SCXTNUM_EL1", operand)
            if value is None:
                reason = self.host.pending
            event["remap"] = self.remap
        elif reason is None and offset in (0x6B84C, 0x6B860):
            register = "SPRR_PERM_EL1" if offset == 0x6B84C else "SPRR_CONFIG_EL1"
            result = self.source.call("sysreg", self.host, register=register, value=operand,
                                      spsr=cpu.reg_read(A.UC_ARM64_REG_PSTATE))
            event.update(source_register=register, source_events=result["events"])
            if result["completed"]:
                value = result["result"]
            else:
                reason = result["pending"]
        elif reason is None:
            reason = self.setup.predecessor._ordering_reason(14 if kind == 14 else 11)
            if offset not in (0x6B874, 0x6B87C) and operand != word:
                reason = "guarded maintenance operand differs from raw instruction"
            if offset in (0x6B874, 0x6B87C) and operand != 0:
                reason = "guarded immediate MSR operand differs"
        if reason is None:
            physical, path = live.translate(self.owner, pc)
            assert int.from_bytes(self.owner.main_reader.read(physical, 4), "little") == word
            if offset in (0x6B838, 0x6B84C, 0x6B860):
                cpu.reg_write(A.UC_ARM64_REG_PC, pc + 4)
                self.owner.pac_fetches.append(dict(pc=pc, physical=physical,
                                                  word=word.to_bytes(4, "little").hex(), path=path))
                event["execution"] = "pinned source vendor-register projection"
            else:
                cpu.emu_start(pc, 0, count=1)
                assert cpu.reg_read(A.UC_ARM64_REG_PC) == pc + 4
                value = cpu.reg_read(A.UC_ARM64_REG_SP) if offset == 0x6B874 else 0
                event["execution"] = "actual retained-CPU standard instruction"
            event.update(physical=physical, path=path)
        assert self.setup.predecessor._cpu_bank() == before
        event.update(known=reason is None, value=value)
        if reason is not None:
            event["reason"] = reason
            self.failure = dict(reason=reason, pc=pc, word=word)
        self.events.append(event)
        return reason is None, value, event

    def state(self):
        return dict(source_pin=source.PIN, source=self.setup.state(), GENTER=self.backend.state(),
                    GENTER_ABI=self.enter_abi,
                    GENTER_completed=self.genter_completed, failure=self.failure,
                    replayed_setup_actions=self.replayed_setup_actions,
                    new_source_maintenance_helpers=self.maintenance_events,
                    current_main_CPU_replaced=False, old_guest_main_words_reexecuted=0,
                    native_hardware_completion=False)

    def close(self):
        self.setup.close()
