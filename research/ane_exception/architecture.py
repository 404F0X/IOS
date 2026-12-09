"""Explicit, bounded Armv8.0 AArch64 EL1t SVC instruction semantics.

The supported profile has no EL2/EL3 routing and no optional PSTATE extensions.
No firmware service, worker, or ERET is synthesized here.
"""
from dataclasses import dataclass, field


@dataclass
class EL1State:
    sp_el0: int
    sp_el1: int
    daif: int
    tpidrro_el0: int
    cpacr_el1: int
    fpsr: int
    fpcr: int
    vbar_el1: int | None = None
    elr_el1: int = 0
    spsr_el1: int = 0
    esr_el1: int = 0
    far_el1: int = 0
    current_el: int = 1
    spsel: int = 0
    profile: str = 'armv8.0-aarch64-el1t-no-routing'
    operations: list = field(default_factory=list)

    def pstate(self, frame):
        return (int(frame.nzcv) << 28) | self.daif | (self.current_el << 2) | self.spsel

    def capture_active_sp(self, frame):
        if self.spsel:
            self.sp_el1 = int(frame.sp)
        else:
            self.sp_el0 = int(frame.sp)

    def operation(self, pc, word, a, b):
        reads = {
            (0x92808, 0xD5385201): 'esr_el1',
            (0x92810, 0xD53BD060): 'tpidrro_el0',
            (0x92844, 0xD5384103): 'sp_el0',
            (0x92C0C, 0xD5384025): 'elr_el1',
            (0x92C10, 0xD5384003): 'spsr_el1',
            (0x92C18, 0xD5381046): 'cpacr_el1',
            (0x92C20, 0xD53B4423): 'fpsr',
            (0x92C24, 0xD53B4405): 'fpcr',
        }
        if (pc, word) in reads:
            result = getattr(self, reads[(pc, word)])
        elif (pc, word) == (0x9495C, 0xD50041BF):
            self.spsel = 1
            result = self.sp_el1
        elif (pc, word) == (0x94964, 0xD50040BF):
            self.spsel = 0
            result = self.sp_el0
        elif (pc, word) == (0x94A04, 0xD518C008):
            self.vbar_el1 = a
            result = 0
        elif (pc, word) == (0x94A08, 0xD50344FF):
            self.daif &= ~0x100
            result = 0
        else:
            raise KeyError(('missing exact architecture operation', hex(pc), hex(word), a, b))
        self.operations.append(dict(pc=hex(pc), word=hex(word), a=hex(a), b=hex(b), result=hex(result)))
        return result

    def enter_svc(self, frame, word):
        """Execute SVC #0 from EL1t, including banked state and exception entry.

        The profile is deliberately explicit. Missing/unsupported architectural
        state is rejected before any Frame/register mutation.
        """
        if self.profile != 'armv8.0-aarch64-el1t-no-routing':
            raise ValueError('unsupported architectural feature/routing profile')
        if word != 0xD4000001 or self.current_el != 1 or self.spsel != 0:
            raise ValueError('only target AArch64 SVC0 from EL1t is implemented')
        if self.vbar_el1 is None:
            raise ValueError('missing VBAR_EL1')
        if self.vbar_el1 & 0x7FF or not self.sp_el1 or self.sp_el1 & 15:
            raise ValueError('missing/alignment-invalid VBAR_EL1 or SP_EL1')
        before = dict(pc=hex(frame.pc), sp=hex(frame.sp), pstate=hex(self.pstate(frame)))
        # SVC A64: EC=0b010101, IL=1, ISS=SVC immediate (zero).
        saved_pstate = self.pstate(frame)
        self.sp_el0 = int(frame.sp)
        self.elr_el1 = int(frame.pc) + 4
        self.spsr_el1 = saved_pstate
        self.esr_el1 = (0x15 << 26) | (1 << 25)
        # Same-EL exception from SP0 uses the vector at VBAR+0x000 and SP_EL1.
        # NZCV is preserved. D/A/I/F become masked; EL1h, SS=IL=0.
        self.daif, self.spsel = 0x3C0, 1
        frame.sp = self.sp_el1
        frame.pc = self.vbar_el1
        return dict(instruction='SVC #0', word=hex(word), before=before,
                    after=dict(pc=hex(frame.pc), sp=hex(frame.sp), pstate=hex(self.pstate(frame))),
                    elr_el1=hex(self.elr_el1), spsr_el1=hex(self.spsr_el1),
                    esr_el1=hex(self.esr_el1), far_el1=hex(self.far_el1),
                    sp_el0=hex(self.sp_el0), sp_el1=hex(self.sp_el1), vector_offset='0x0')
