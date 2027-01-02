"""Actual 60be0..60bf0 register restoration on an explicit guarded bank.

SPSR/ELR writes store exception-return state. They do not themselves execute
ERET or switch worlds, translation regimes, permissions, or effective keys.
"""
from .lifecycle import RequestArch,B

ERET=B+0x60bf0


class ReturnRegisterArch(RequestArch):
    def __init__(self,*args,guarded_registers=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.guarded_registers=guarded_registers

    def target_msr(self,pc,word,name,value):
        sites={B+0x60be0:(0xd51efa6a,'s3_6_c15_c10_3','spsr_gl1'),
               B+0x60be8:(0xd518410a,'sp_el0','sp_el0'),
               B+0x60bec:(0xd51efacb,'s3_6_c15_c10_6','elr_gl1')}
        if pc not in sites:return super().target_msr(pc,word,name,value)
        expected=sites[pc]
        if (word,name)!=expected[:2] or not 0<=value<(1<<64):
            self._stop(pc,'NEED_BOUND_RETURN_REGISTER_WORD')
        if self.memory.domain is None:self._stop(pc,'NEED_SHARED_RETURN_REGISTER_DOMAIN')
        with self.memory.domain.serial_section():
            c=self._bound(pc);g=self.guarded_registers
            if (not isinstance(g,dict) or set(g)!={'complete','world_bank','registers'} or
                g['complete'] is not True or g['world_bank']!=c['bank'] or not c['guarded'] or
                not isinstance(g['registers'],dict) or set(g['registers'])!={'spsr_gl1','elr_gl1'} or
                any(type(v) is not int or not 0<=v<(1<<64) for v in g['registers'].values())):
                self._stop(pc,'NEED_EXPLICIT_GUARDED_RETURN_REGISTER_BANK')
            field=expected[2]
            if field=='sp_el0':
                k,active,_=self.caller._stack(pc)
                if k['pstate_sp']!=1:
                    self._stop(pc,'NEED_RETURN_SP_EL0_ACCESS_FROM_SPX')
                # SP_EL0 is a 64-bit register; an unaligned value is stored as
                # supplied. Alignment is checked when the architecture uses SP.
                before=k['sp_banks']['SP_EL0'];k['sp_banks']['SP_EL0']=value
            else:
                before=g['registers'][field];g['registers'][field]=value
            self.events.append(self.memory.domain._record(self.memory.actor,'return-register-write',
                pc,None,8,field=field,before=before,after=value,world_bank=c['bank']))

    def exception_return(self,pc,word,state):
        if pc==ERET and word==0xd69f03e0 and state is self.state:
            self._stop(pc,'NEED_EXPLICIT_GXF_ERET_WORLD_AND_MMU_CONTEXT')
        return super().exception_return(pc,word,state)
