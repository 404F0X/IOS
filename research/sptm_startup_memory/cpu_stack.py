"""Resume the existing allocator and real CPU caller on its saved pool state."""
from .cpu_caller import CPUCallerArch,B

ENTRY=B+0x87334
STACK_STORES={B+0x89784:0x420,B+0x8985c:0x428,B+0x896ec:0x430}


class CPUStackArch(CPUCallerArch):
    def admit_compiled_fetch(self,pc,token,state):
        super().admit_compiled_fetch(pc,token,state)
        if pc==ENTRY:
            self.memory.domain._record(self.memory.actor,'cpu-stack-actual-allocation-entry',pc,
                None,0,allocation_kind=state['x'][0]&0xffffffff,pages=state['x'][1]&0xffffffff,
                pool=state['x'][2]&0xffffffff,return_pc=state['x'][30])
