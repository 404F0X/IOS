"""Request entry, state-machine admission and same-request return, 21G101.

The architectural register snapshot is an explicit laboratory input. GXF return
register writes stop before mutation; no exception delivery is synthesized.
"""
from research.sptm import startup, dispatch
from .words import WORDS

B=startup.B
ENTRY=B+0x6088c
RETURN_BOUNDARY=B+0x60be0


class RequestArch(dispatch.DispatchArch):
    function_entries=tuple(sorted(set(dispatch.DispatchArch.function_entries+(0x8e918,))))

    def __init__(self,*args,entry_registers,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words.update(WORDS)
        self.entry_registers=dict(entry_registers)

    def target_mrs(self,pc,word,name):
        if self.code_words.get(pc-B,(None,))[0]!=word:
            self._stop(pc,'NEED_REQUEST_REGISTER_WORD')
        self._bound(pc)
        if name=='s3_6_c15_c11_1':return self.caller.context['cpu_data_pointer']
        if name=='s3_6_c15_c8_0':return self.cpu_context['mode']
        if name=='sp_el0':
            k,_,_=self.caller._stack(pc)
            return k['sp_banks']['SP_EL0']
        if name in self.entry_registers:return self.entry_registers[name]
        self._stop(pc,'NEED_REQUEST_ENTRY_REGISTER_'+name)

    def target_msr(self,pc,word,name,value):
        if pc==B+0x60be0:
            self._stop(pc,'NEED_GXF_RETURN_REGISTER_WRITE_'+name)
        if pc==B+0x60274:return self.caller.write(pc,name,value)
        if pc==B+0x6022c:
            if (word,name,value)!=(0xd50040bf,'spsel',0):
                self._stop(pc,'NEED_REQUEST_SPSEL_ZERO_WORD')
            with self.memory.domain.serial_section():
                k,outgoing,names=self.caller._stack(pc)
                incoming=names[value];previous=self.state['sp']
                k['sp_banks'][outgoing]=previous
                k['pstate_sp']=self.state['pstate_sp']=value
                self.state['active_sp_bank']=incoming
                self.state['sp']=k['sp_banks'][incoming]
                self.events.append(self.memory.domain._record(self.memory.actor,'request-spsel',
                    pc,None,8,outgoing_bank=outgoing,incoming_bank=incoming,
                    saved_live_sp=previous,loaded_sp=self.state['sp']))
            return
        return super().target_msr(pc,word,name,value)


def resume(route,token,*,return_pc=None):
    return startup.execute(route,token,route.s['pc']-B,return_pc=return_pc,limit=150000)
