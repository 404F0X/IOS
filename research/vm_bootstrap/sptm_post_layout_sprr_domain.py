"""Replay each actor's cold source journal; provide the 6B7AC SPRR actions.

The source/host software bank and the live main CPU are separate owners.
This provider never executes a CPU instruction or writes its PC, GPRs or
translation roots. The caller executes accepted TLBI/DSB/ISB instructions
on its existing CPU and performs the explicit vendor-register projection.
No m1n1 MMU-on shadow-table builder is admitted.
"""
from __future__ import annotations

import copy
import gzip
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import arm64_const as A

import sptm_entry_mmu_check as mmu
from sptm_entry_sprr_source import PIN
from sptm_loader_backing import LoaderBacking

MASK = (1 << 64) - 1
REGISTERS = {
    "s3_6_c15_c1_0": "SPRR_CONFIG_EL1",
    "s3_6_c15_c1_6": "SPRR_PERM_EL1",
    "s3_6_c15_c1_5": "SPRR_PERM_EL0",
    "s3_6_c15_c3_1": "SPRR_PMPRR_EL1",
}
SITES = {
    0x6B7BC: (13, 0xD51EF100), 0x6B7C0: (14, 0xD508871F),
    0x6B7C4: (11, 0xD503379F), 0x6B7C8: (11, 0xD5033FDF),
    0x6B7DC: (12, 0xD53EF1C1), 0x6B7F8: (13, 0xD51EF1A0),
    0x6B80C: (13, 0xD51EF320), 0x6B820: (13, 0xD51EF100),
    0x6B824: (11, 0xD5033FDF), 0x6B828: (14, 0xD508871F),
    0x6B82C: (11, 0xD5033F9F), 0x6B830: (11, 0xD5033FDF),
}
ROOTS = {"sctlr_el1": (3, 0, 1, 0, 0), "tcr_el1": (3, 0, 2, 0, 2),
         "ttbr0_el1": (3, 0, 2, 0, 0), "ttbr1_el1": (3, 0, 2, 0, 1),
         "mair_el1": (3, 0, 10, 2, 0)}


class ReplayGap(RuntimeError):
    def __init__(self, reason, **detail):
        super().__init__(reason)
        self.detail = dict(reason=reason, **detail)


class Provider:
    def __init__(self, case, saved, actor, domain, output):
        if actor in ("original", "guest", "target"):
            self.actor = "original"
        elif actor in ("C", "independent", "reference"):
            self.actor = "C"
        else:
            raise ValueError("explicit original/C actor required: " + str(actor))
        self.case, self.owner = case, domain
        self.output = Path(output)
        self.base = (case["image_load_base"] - 0x4000 + case["fields"]["virt_base"]
                     - case["fields"]["phys_base"]) & MASK
        self.cpu = domain.cpu
        self.initial_cpu_bank = self._cpu_bank()
        self.events, self.journal, self.replay_calls = [], [], 0
        self.order_epoch = self.fetch_epoch = 0
        self.tlbi = []
        self.replay = None
        self.failure = None
        self.closed = False
        self.words, self.decoded = self._bind()
        self.saved_source_state_present = "community_SPRR" in saved.get("architecture", {})
        try:
            if not self.initial_cpu_bank["sctlr_el1"] & 1:
                raise ReplayGap("current main CPU MMU is not enabled")
            for name, value in self.initial_cpu_bank.items():
                if domain.regs.get(name) != value:
                    raise ReplayGap("current CPU/bookkeeping bank differs", register=name,
                                    CPU=value, bookkeeping=domain.regs.get(name))
            self._replay()
            self.initial_source_state = copy.deepcopy(self.replay.source.state())
            self.initial_host_registers = copy.deepcopy(self.replay.host.registers)
        except ReplayGap as exc:
            self.failure = exc.detail
        except (OSError, KeyError, AssertionError) as exc:
            self.failure = dict(reason="source journal reconstruction unavailable",
                                error_type=type(exc).__name__, detail=str(exc))
        self._receipt()

    def _cpu_bank(self):
        return {name: self.cpu.cpr_read(*encoding) for name, encoding in ROOTS.items()}

    def _bind(self):
        reader = LoaderBacking(self.case["plan"])
        words, decoded = {}, {}
        try:
            physical = self.case["image_load_base"] + 0x6B7AC - 0x4000
            raw = reader.read(physical, 0x8C)
            for ins in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(raw, self.base + 0x6B7AC):
                words[ins.address] = bytes(ins.bytes)
                decoded[ins.address] = (ins.mnemonic, ins.op_str)
            for offset, (_, word) in SITES.items():
                assert int.from_bytes(words[self.base + offset], "little") == word
        finally:
            reader.close()
        return words, decoded

    def _load(self, relative):
        path = mmu.Q / relative
        data = json.loads(gzip.decompress(path.read_bytes()))
        self.journal.append(dict(path=str(path), actor=self.actor,
                                 architecture_events=len(data.get("architecture_events", []))))
        return data

    def _replay(self):
        suffix = "-target.json.gz" if self.actor == "original" else "-C.json.gz"
        sub = "" if self.actor == "original" else "C/"
        stages = [self._load(directory + "/" + sub + name + suffix) for directory, name in (
            ("sptm-entry-source-control", "source-SPRR-complete-host"),
            ("sptm-entry-pauth", "cold-source-ready"),
            ("sptm-entry-mmu", "community-shadow"))]
        control = stages[0]
        # A fresh source CPU is rebuilt by source calls, never by setting its
        # completed state fields. The seed VBAR operand is the actual ADRP
        # producer at 6B084 plus its original 6B08C MSR, on this input image.
        self.replay = mmu.Domain(self.case, mmu.bind(self.case), [], continuation=False)
        replay = self.replay
        if self.actor == "original":
            table = self._load("sptm-entry-tables/aligned-target.json.gz")
            flags, stack = table["frame"]["nzcv"], table["frame"]["sp"]
        else:
            flags = control["prefix"]["tables"]["exit_nzcv"]
            stack = control["prefix"]["seed"]["sp"]
        replay.sp[1] = stack
        seed_vbar = self.case["image_load_base"] + 0x69000 - 0x4000
        for offset, operand in ((0x6B000, 0), (0x6B004, 15), (0x6B08C, seed_vbar)):
            known, _ = replay.call(13, mmu.prior.pa(self.case, offset), operand)
            if not known:
                raise ReplayGap("seed source-call replay stopped", offset=offset,
                                boundary=replay.failure)
            self.replay_calls += 1
        replay.flags(flags)
        for index, stage in enumerate(stages):
            for event_index, event in enumerate(stage["architecture_events"]):
                known, value = replay.call(event["kind"], event["pc"], event["operand"])
                self.replay_calls += 1
                if not known or value != event["value"]:
                    raise ReplayGap("own architecture journal replay differs", stage=index,
                                    event_index=event_index, pc=event["pc"],
                                    expected=event["value"], known=known, value=value,
                                    boundary=replay.failure)
            final = stage.get("frame") or stage["result"]
            replay.flags(final["nzcv"])
            actual, expected = replay.state(), stage["architecture"]
            for field in ("community_SPRR", "host_registers", "host_events"):
                # The later source adapter exposes additional read-only key
                # inventory; the old control receipt predates those fields.
                observed = actual[field]
                if field == "community_SPRR":
                    observed = {key: observed[key] for key in expected[field]}
                if observed != expected[field]:
                    raise ReplayGap("own source/host replay state differs", stage=index, field=field)
        replay.events = []

    def _receipt(self):
        self.output.mkdir(parents=True, exist_ok=True)
        data = dict(actor=self.actor, source_pin=PIN, ready=self.failure is None,
                    failure=self.failure, source_calls_replayed=self.replay_calls,
                    archives=self.journal, source_state_fields_assigned=0,
                    guest_words_reexecuted=0, current_main_CPU_replaced=False,
                    current_CPU_bank=self.initial_cpu_bank,
                    saved_source_state_present=self.saved_source_state_present,
                    standard_stage1_owner="caller's existing actual CPU",
                    provider_executes_CPU_instructions=False)
        (self.output / ("sprr-" + self.actor + "-source-replay.json")).write_text(
            json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def _ordering_reason(self, kind):
        name = "tlbi_cpu_domain" if kind == 14 else "software_dsb_domain"
        policy = self.case.get(name, {})
        if (policy.get("processing_elements") != 1 or policy.get("memory") != "Normal RAM"
                or policy.get("writes_synchronous") is not True
                or policy.get("DMA_or_async_observers") is not False):
            return "explicit current single-PE synchronous Normal-RAM domain missing: " + name
        if kind == 11 and policy.get("software_outstanding_transactions") != 0:
            return "current synchronous ordering domain has unknown outstanding transactions"
        return None

    def call(self, kind, pc, operand):
        if self.closed:
            raise RuntimeError("closed SPRR source provider")
        offset = pc - self.base
        word = int.from_bytes(self.words.get(pc, b""), "little")
        event = dict(kind=kind, pc=pc, word=word, operand=operand,
                     known=False, value=0, community_source=PIN,
                     current_CPU_bank=self._cpu_bank(), CPU_instruction_executed=False,
                     source_events=[], native_hardware_completion=False)
        reason, value = None, 0
        if self.failure:
            reason = self.failure
        elif SITES.get(offset) != (kind, word):
            reason = "unbound post-layout SPRR architecture action"
        elif event["current_CPU_bank"] != self.initial_cpu_bank:
            reason = "current CPU translation bank changed during SPRR-only sequence"
        elif kind != 13 and operand != word:
            reason = "architecture instruction operand does not match bound word"
        elif kind in (12, 13):
            source, host = self.replay.source, self.replay.host
            # sprr_mmu_on() reads the HOST callback SCTLR. This is an old
            # software bank, not current main's actual stage1 CPU register.
            # Stop before the original handler can invoke its missing builder.
            if host.registers.get("SYS_SCTLR_EL12", 1) & 1:
                reason = "source host MMU-on state would require unavailable m1n1 shadow-table builder"
            else:
                op, args = self.decoded[pc]
                encoding = args.split(",")[-1 if kind == 12 else 0].strip()
                assert op == ("mrs" if kind == 12 else "msr")
                register = REGISTERS[encoding]
                event["source_register"] = register
                result = source.call("sysreg", host, register=register, value=operand,
                                     is_read=kind == 12,
                                     spsr=self.cpu.reg_read(A.UC_ARM64_REG_PSTATE))
                event["source_events"] = result["events"]
                event["source_completed"] = result["completed"]
                if not result["completed"]:
                    reason = result["pending"]
                else:
                    value = result["result"]
        else:
            reason = self._ordering_reason(kind)
            if reason is None:
                if kind == 14:
                    self.tlbi.append(dict(pc=pc, operation="vmalle1", actual_execution_owner="caller"))
                elif self.decoded[pc][0] == "isb":
                    self.fetch_epoch += 1
                else:
                    self.order_epoch += 1
                event["execution"] = "ordering model accepted; caller executes actual bound CPU instruction"
        if self._cpu_bank() != event["current_CPU_bank"]:
            reason = "source operation unexpectedly changed current main CPU translation bank"
        event.update(known=reason is None, value=value, order_epoch=self.order_epoch,
                     fetch_epoch=self.fetch_epoch)
        if reason is not None:
            event["reason"] = reason
            if self.failure is None:
                self.failure = dict(reason=reason, pc=pc, kind=kind, word=word)
        self.events.append(event)
        return reason is None, value, event

    def state(self):
        data = dict(source_pin=PIN, ready=self.failure is None,
                    failure=copy.deepcopy(self.failure), closed=self.closed,
                    source_calls_replayed=self.replay_calls, source_state_fields_assigned=0,
                    guest_words_reexecuted=0, order_epoch=self.order_epoch,
                    fetch_epoch=self.fetch_epoch, TLBI_requests=copy.deepcopy(self.tlbi),
                    current_CPU_bank=self._cpu_bank(), initial_CPU_bank=self.initial_cpu_bank,
                    standard_stage1_owner="caller's existing actual CPU",
                    provider_executes_CPU_instructions=False,
                    MMU_on_shadow_builder_admitted=False, native_hardware_completion=False)
        if self.replay is not None and not self.closed:
            data.update(community_SPRR=copy.deepcopy(self.replay.source.state()),
                        host_registers=copy.deepcopy(self.replay.host.registers),
                        host_events=copy.deepcopy(self.replay.host.events),
                        source_pending=copy.deepcopy(self.replay.source.terminal))
        return data

    def close(self):
        if not self.closed:
            if self.replay is not None:
                self.replay.source.close()
            self.closed = True


def init(case, saved, actor, domain, output):
    """Return a private source provider borrowing the caller's current CPU."""
    return Provider(case, saved, actor, domain, output)
