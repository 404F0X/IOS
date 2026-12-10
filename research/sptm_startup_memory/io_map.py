"""Actual 8829c reserve/commit wrapper and its full local mapping closure.

No mapping cursor, free pool, new region or translation context is installed.
87de4 walks actual root table levels and calls87334 for absent table pages.
8810c commits actual leaf PTEs. Both retain missing memory/architecture sites.
8d558 is the real PA-to-VA fallback; its missing-record diagnostic is executed
through the existing94a84 wrapper to947d4 rather than returned as VA zero.
"""
from research.sptm import startup
from .io_map_words import WORDS,FUNCTION_ENTRIES
B=startup.B


class IOMapMixin:
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words)
        self.code_words.update(WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|set(FUNCTION_ENTRIES)))

    def pac(self,pc,state,operation):
        if pc-B in (0x8829c,0x87de4,0x8810c,0x87334,0x8d558) and state is self.state:
            self.memory.domain._record(self.memory.actor,'io-map-target-call',pc,None,0,
                arguments=list(state['x'][:6]),sp=state['sp'])
        return super().pac(pc,state,operation)

    def atomic_add_half(self,pc,word,address,operand):
        if pc-B not in (0x87f90,0x87fa4,0x881ec):
            return super().atomic_add_half(pc,word,address,operand)
        self._bound(pc)
        row=WORDS[pc-B]
        if (word!=row[0] or self.code_words.get(pc-B)!=row or
            type(address) is not int or not 0<=address<startup.M or address%2 or
            type(operand) is not int or not 0<=operand<=0xffffffff):
            self._stop(pc,'NEED_BOUND_IO_MAP_LDADDH')
        source=28 if pc==B+0x881ec else 11
        if self.state['x'][8]!=address or self.state['x'][source]&0xffffffff!=operand:
            self._stop(pc,'NEED_ACTUAL_IO_MAP_LDADDH_OPERANDS')
        memory=self.memory
        with memory.domain.serial_section():
            if (memory.completion_contract!='synchronous-return' or memory.pending or
                memory.unresolved or self.pending_rmw):
                self._stop(pc,'NEED_COMPLETED_IO_MAP_ATOMIC_MEMORY')
            self.pending_rmw.append(dict(pc=pc,address=address,operand=operand&0xffff,width=2))
            try:
                old=int.from_bytes(memory.read(pc,address,2),'little')
                result=(old+operand)&0xffff
                memory.write(pc,address,result.to_bytes(2,'little'))
            finally:self.pending_rmw.pop()
            memory.domain._record(memory.actor,'io-map-ldaddh-relaxed',pc,address,2,
                observed=old,operand=operand&0xffff,result=result,order='relaxed',
                model='same-domain locked synchronous RMW')
            return old


def resume(route,token,*,limit=300000):
    return startup.execute(route,token,route.s['pc']-B,limit=limit)
