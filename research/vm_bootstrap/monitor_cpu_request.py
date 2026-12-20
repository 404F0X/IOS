"""Architectural operations for the boot CPU registration call site."""
import ctypes as C
import unicorn as uc
from unicorn import arm64_const as ar
from monitor_cpu_first import U,I
from monitor_cpu_pe import BASE

SIGN=(BASE+0xa8c8cc4,BASE+0x7fc5358)
THREAD=BASE+0x7fc5368
STATUS=BASE+0x7fc537c
Action=C.CFUNCTYPE(C.c_int,C.c_void_p,I,U,U,C.POINTER(U))


class Entry(C.Structure):
    _fields_=[(name,U) for name in ('stop','missing','width','reads','writes','actions','request','physical')
              ]+[('status',I),('request_ready',I)]


class Spill(C.Structure):
    _fields_=[('pc',U),('address',U),('value',U)]


class Result(C.Structure):
    _fields_=[('entry',Entry),('spills',Spill*6)]+[
        (name,U) for name in ('sp','fp','row','logical')]+[('count',I),('status',C.c_int)]

    def summary(self):
        e=self.entry
        dep={THREAD:'TPIDR_EL1',STATUS:'GXF_STATUS_EL1'}.get(e.stop)
        if e.status==1: dep='current thread memory'
        return dict(status=self.status,stop=hex(e.stop),pending=dep,logical=self.logical,
                    physical=e.physical,frame_stores=self.count,frame_bytes=8*self.count,
                    completed_arch_operations=e.actions,request_ready=bool(e.request_ready),
                    monitor_entered=False,registration_completed=False)


class Processor:
    """Independent modeled CPU for C. Do not consume the target's events."""
    def __init__(self,mode,kernel=None):
        if mode not in ('strict','software'): raise ValueError('unknown CPU register profile')
        if kernel is None:
            from monitor_ap_input_check import KERNEL,ap
            kernel=ap.KC(KERNEL)
        self.mode=mode
        self.events=[]
        self.errors=[]
        self.action=Action(self._step)
        machine=self.machine=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
        machine.ctl_set_cpu_model(ar.UC_CPU_ARM64_MAX)
        for p in {pc&~0xfff for pc in (*SIGN,THREAD)}: machine.mem_map(p,4096)
        for pc in (*SIGN,THREAD):
            raw=kernel.word(pc)[0]
            assert int.from_bytes(raw,'little')==(0xd503237f if pc in SIGN else 0xd538d089)
            machine.mem_write(pc,raw)

    def _step(self,_,kind,pc,operand,result):
        try:
            m=self.machine
            if kind==17 and pc in SIGN:
                m.reg_write(ar.UC_ARM64_REG_SP,result[0])
                m.reg_write(ar.UC_ARM64_REG_LR,operand)
                dest=ar.UC_ARM64_REG_LR
            elif kind==8 and pc==THREAD and self.mode=='software':
                dest=ar.UC_ARM64_REG_X9
            elif (kind,pc) in ((8,THREAD),(29,STATUS)):
                self.events.append((pc,False))
                return 0
            else: raise ValueError('unexpected CPU operation')
            m.emu_start(pc,0,count=1)
            assert m.reg_read(ar.UC_ARM64_REG_PC)==pc+4
            result[0]=m.reg_read(dest)
            self.events.append((pc,True))
            return 1
        except Exception as error:
            self.errors.append(error)
            return 0
