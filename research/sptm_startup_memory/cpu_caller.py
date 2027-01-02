"""Original CPU caller's TPIDR_EL2 publication and first allocator call."""
from .boot_layout import BootLayoutArch,B
from .boot_layout_words import WORDS

ENTRY=B+0x896c0
WRITE=B+0x896c4
BASE_PRODUCER=B+0x89648
BOUNDARY=B+0x87334
CPU_BASE=B+0x9c030
SPANS=((0x89648,0x89650),(0x896c0,0x89714))
CALLER_WORDS={pc:WORDS[pc]for lo,hi in SPANS for pc in range(lo,hi,4)}


class CPUCallerArch(BootLayoutArch):
    def __init__(self,*args,architectural_writes=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.architectural_writes=architectural_writes
        self.architectural_write_index=0
        self.register_values={}

    def target_msr(self,pc,word,register,value):
        c=self._bound(pc)
        if(pc,word,register)!=(WRITE,WORDS[0x896c4][0],'tpidr_el2'):
            self._stop(pc,'NEED_BOUND_CPU_CALLER_ARCH_WRITE')
        k=self.architectural_writes
        if k is None:self._stop(pc,'NEED_EXPLICIT_CPU_CALLER_ARCH_WRITE_CONTEXT')
        if (not isinstance(k,dict) or
            set(k)!={'complete','world_bank','current_el','guarded','semantics','provenance','operations'} or
            k['complete']is not True or k['world_bank']!=c['bank'] or
            type(k['current_el'])is not int or k['current_el']!=c['current_el'] or
            type(k['guarded'])is not bool or k['guarded']!=c['guarded'] or
            k['semantics']!='register-storage-projection' or
            not isinstance(k['provenance'],dict) or set(k['provenance'])!={'kind','description'} or
            k['provenance']['kind']!='LAB' or not isinstance(k['provenance']['description'],str) or
            not k['provenance']['description'] or not isinstance(k['operations'],list)):
            self._stop(pc,'NEED_BOUND_CPU_CALLER_REGISTER_STORAGE_CONTEXT')
        i=self.architectural_write_index
        if i>=len(k['operations']):self._stop(pc,'NEED_NEXT_CPU_CALLER_ARCH_WRITE')
        row=k['operations'][i]
        if (row!={'pc':pc,'word':word,'register':register,'operation':'write'} or
            type(value)is not int or value!=self.state['x'][24] or value!=CPU_BASE):
            self._stop(pc,'NEED_ACTUAL_CPU_CALLER_BASE_AND_WRITE_BINDING')
        # This is an explicit LAB register-storage interface. The target MSR,
        # not a host initial register value, produces the observable slot.
        self.register_values[register]=value
        self.cpu_context=dict(self.cpu_context,tpidr_el2=value)
        self.architectural_write_index+=1
        self.memory.domain._record(self.memory.actor,'cpu-caller-architectural-register-published',pc,
            None,8,word=word,register=register,value=value,operation_index=i,
            world_bank=c['bank'],semantics=k['semantics'],provenance=k['provenance'])
