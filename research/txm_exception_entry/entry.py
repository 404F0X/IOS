"""Explicit LAB AArch64 EL0 SVC entry into the pinned m1n1 SPTM bank.

The ordinary executor Frame lacks full PSTATE, VBAR and banked SP. A pending
SVC therefore needs the caller's bound architecture context. No context is
inferred from an image address or a previous synthetic fixture.
"""
from dataclasses import dataclass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'txm_sptm_panic'))
from panic_target import B, TB, image_read
from projection import RegisterProjection

SVC = TB + 0x5805c
VECTOR_WRITER = B + 0x6b8c4
SEMANTICS = 'm1n1-1c6e5d8914628250709350418546f6bdc426f8cd+qemu-v9.2.0-a64-entry'
VBAR, SPSR, ESR, ELR, ASPSR = ('s3_6_c15_c10_' + str(k) for k in (2, 3, 5, 6, 4))


class EntryStop(KeyError):
    pass


@dataclass
class LabContext:
    semantics: str
    provenance: str
    world: str
    user: bool
    pstate: int
    sctlr_el1: int
    features: dict
    fetch_view: object
    mmu_identity: object
    key_identity: object
    host_locked: bool


class EntryArch(RegisterProjection):
    def __init__(self, code, registers, banks, *, spsel, context=None):
        super().__init__(code, registers, banks, spsel=spsel)
        self.context = context

    def operation(self, pc, word, a, b):
        result = super().operation(pc, word, a, b)
        if pc == B + 0x61904 and self.context is not None:
            self.context.pstate &= ~(1 << 22)  # Actual target MSR PAN,#0.
        return result


def deliver_svc(bus, arch, frame):
    """Consume the pending real SVC word on the same Frame and Bus.

    Produces return-bank registers and selects the computed lower-A64 vector.
    The supported LAB view retains its explicit monitor/MMU/key identities;
    it does not switch to cL4 or supply PAC keys. Missing inputs stop before
    changing architectural registers, RAM, working SP or PC.
    """
    c = arch.context
    if (not isinstance(c, LabContext) or c.semantics != SEMANTICS
            or c.provenance != 'LAB' or c.world != 'SPTM'
            or c.user is not True or c.host_locked is not True
            or c.fetch_view is not bus or c.mmu_identity is None):
        raise EntryStop('NEED_BOUND_TXM_EXCEPTION_CONTEXT')
    if c.features != dict(pan=True, ssbs=True, mte=False, nmi=False):
        raise EntryStop('NEED_SUPPORTED_EXPLICIT_ENTRY_FEATURES')
    if any(type(x) is not int or not 0 <= x < 1 << 64 for x in (c.pstate, c.sctlr_el1)):
        raise EntryStop('NEED_FULL_AARCH64_PSTATE_AND_SCTLR')
    if (c.pstate & 31) != 0 or (c.pstate >> 28) & 15 != frame.nzcv or arch.spsel != 0:
        raise EntryStop('NEED_LIVE_EL0_AARCH64_SOURCE')
    if frame.pc != SVC:
        raise EntryStop('NEED_PENDING_TARGET_TXM_SVC')
    word = image_read(bus.sources, SVC, 4)
    if word != bytes.fromhex('010000d4') or bus.peek(SVC, 4) != word:
        raise EntryStop('DIFFERENT_TARGET_SVC_WORD')
    if SVC in bus.code and bus.code[SVC] != word:
        raise EntryStop('CONFLICTING_TARGET_SVC_FETCH')
    if any(name not in arch.registers for name in (VBAR, SPSR, ESR, ELR, ASPSR)):
        raise EntryStop('NEED_DECLARED_GUARDED_EXCEPTION_BANK')
    vbar = arch.registers[VBAR]
    if type(vbar) is not int or not 0 <= vbar < (1 << 64) - 0x400 or vbar & 0x7ff:
        raise EntryStop('NEED_ALIGNED_BOUND_VBAR_GL1')
    if not any(e[:3] == ['write', VECTOR_WRITER, VBAR] and e[3] == vbar for e in arch.events):
        raise EntryStop('NEED_TARGET_VBAR_WRITER_BINDING')
    target = vbar + 0x400
    branch = image_read(bus.sources, target, 4)
    if branch != bus.code.get(target) or target != B + 0x64400:
        raise EntryStop('NEED_TARGET_LOWER_A64_SYNC_VECTOR_FETCH')
    if set(arch.banks) != {0, 1} or any(type(x) is not int or not 0 <= x < 1 << 64
                                      for x in (*arch.banks.values(), int(frame.sp))):
        raise EntryStop('NEED_EXPLICIT_SP_BANKS')
    if arch.banks[1] & 15:
        raise EntryStop('NEED_ALIGNED_MONITOR_SP_EL1')
    if type(arch.registers[ASPSR]) is not int or not 0 <= arch.registers[ASPSR] < 1 << 64:
        raise EntryStop('NEED_BOUND_ASPSR_GL1')
    # QEMU v9.2 arm_cpu_do_interrupt_aarch64: EL1h, all DAIF, PAN and
    # DSSBS feature rules; this explicit profile has neither MTE nor NMI.
    entry_pstate = 0x3c5 | (c.pstate & (1 << 22))
    if not c.sctlr_el1 & (1 << 23):
        entry_pstate |= 1 << 22
    if c.sctlr_el1 & (1 << 44):
        entry_pstate |= 1 << 12
    syndrome = (0x15 << 26) | (1 << 25) | ((int.from_bytes(word, 'little') >> 5) & 0xffff)
    event = dict(kind='lab-svc-entry', source=int(frame.pc), target=target,
                 spsr=c.pstate, elr=int(frame.pc) + 4, esr=syndrome,
                 entry_pstate=entry_pstate, source_sp=int(frame.sp), target_sp=arch.banks[1],
                 world=c.world, world_switched=False, mmu_switched=False,
                 scope='bound finite LAB view; no hardware GXF or M4 key binding')
    arch.registers.update({SPSR: c.pstate, ELR: int(frame.pc) + 4, ESR: syndrome,
                           ASPSR: arch.registers[ASPSR] | 1})
    arch.banks[0] = int(frame.sp)
    arch.spsel, c.user, c.pstate = 1, False, entry_pstate
    frame.pc, frame.sp, frame.nzcv = target, arch.banks[1], (entry_pstate >> 28) & 15
    frame.error, frame.detail = 0, 0
    arch.events.append(event)
    return event


def resume_receiver(bus, arch, frame, boundary, *, artifact_root, map_directory):
    """Run the bound target prefix and publish its live flags/working SP."""
    from receiver_adapter import run
    result = run(bus, arch, frame, boundary, artifact_root=artifact_root,
                 map_directory=map_directory)
    c = arch.context
    c.pstate = (c.pstate & ~0xf0000000) | (int(frame.nzcv) << 28)
    arch.banks[arch.spsel] = int(frame.sp)
    return result
