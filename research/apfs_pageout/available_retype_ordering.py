"""Continue the same finite Normal-memory contract at grabber's second DMB."""
from research.apfs_pageout import same_domain_page_ordering as prior
B=prior.B
PC=B+0x810c83c
WORD=0xd50339bf


def architecture(base,bus,base_type):
    arch=prior.architecture(base,bus,base_type)
    inherited=arch.operation
    def operation(pc,word,a,b):
        if (pc,word)!=(PC,WORD):return inherited(pc,word,a,b)
        if a or b or arch.profile!=dict(complete=True,pe_count=1,memory='Normal',
            read_contract='synchronous-return',asynchronous_requests=[]) or bus.physical is not None:
            raise KeyError('unprovided component DMB scope')
        state=arch.read_completion
        if state['pending'] or state['faults'] or bus.atomic_locked:
            raise KeyError('incomplete reads at component DMB ISHLD')
        if bus.code[pc]!=WORD.to_bytes(4,'little'):raise KeyError('changed component DMB word')
        state['barriers'].append(dict(pc=hex(pc),completed_read_beats=state['completed_beats']))
        return 0
    arch.operation=operation
    return arch


def original_type(base_type):
    class Original(base_type):
        def hook(self,u,pc,size,ctx):
            if pc==PC and pc not in self.boundaries:self.arch.operation(pc,WORD,0,0)
            return super().hook(u,pc,size,ctx)
    return Original
