"""88770's actual record-table producer fragment, sharing the allocator state.

88d10 executes87334(kind2,pages1,pool0), retains its physical result inX22,
translates via the actual region inventory, publishes594d0, then releases bit6.
89488 later republishes the sameX22 after the enclosing function switches TTBRs.
The fragment's88d94 boundary precedes allocation of a separate root page table.
Earlier88770 pool construction/world changes remain explicit staged inputs.
"""
from research.sptm import startup
from .record_words import WORDS
B=startup.B
ENTRY=B+0x88d10
BOUNDARY=B+0x88d94


class RecordTableMixin:
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words)
        self.code_words.update(WORDS)

    def rmw_release(self,pc,address,value):
        if pc!=B+0x88d8c:
            return super().rmw_release(pc,address,value)
        self._bound(pc)
        if (address!=B+0xa53f8 or value!=0x40 or self.code_words.get(pc-B)!=WORDS[pc-B] or
            self.memory.completion_contract!='synchronous-return'):
            self._stop(pc,'NEED_TARGET_RECORD_TABLE_RELEASE')
        with self.memory.domain.serial_section():
            if self.memory.pending or self.memory.unresolved or self.pending_rmw:
                self._stop(pc,'NEED_COMPLETED_RECORD_TABLE_PUBLICATION')
            self.pending_rmw.append(dict(pc=pc,address=address,operand=value))
            try:
                old=int.from_bytes(self.memory.read(pc,address,8),'little')
                self.memory.write(pc,address,(old|value).to_bytes(8,'little'))
            finally:self.pending_rmw.pop()
            self.memory.domain._record(self.memory.actor,'record-table-ldsetl-release',pc,
                address,8,observed=old,operand=value,result=old|value,
                order='release',model='same-domain locked synchronous RMW')
            return old


def resume(route,token,*,return_pc=BOUNDARY):
    return startup.execute(route,token,route.s['pc']-B,return_pc=return_pc,limit=300000)
