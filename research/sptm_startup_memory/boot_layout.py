"""88770 bootstrap layout on one live Frame, RAM and completion domain.

No pool start, cursor, region, root or metadata result is installed here.
The original883d4 consumes explicit loader descriptors;88770 derives them.
TTBR/MPIDR/TPIDR operations retain the original engine's architecture stops.
"""
from research.sptm import startup
from research.sptm.owner_pac import authenticate48, qarma
from .io_map import IOMapMixin
from .io_map_words import WORDS as MAP_WORDS
from .record_table import RecordTableMixin
from .device_tree import DeviceTreeArch
from .boot_layout_words import WORDS, FUNCTION_ENTRIES

B=startup.B


class BootLayoutArch(IOMapMixin, RecordTableMixin, DeviceTreeArch):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|set(FUNCTION_ENTRIES)))
        self.layout_dmb=None

    def rmw_release(self,pc,address,value):
        expected={0x7367c:1,0x74f78:8,0x88814:16,0x889ec:32,0x8909c:256,0x89a68:512}
        if pc-B not in expected:return super().rmw_release(pc,address,value)
        self._bound(pc)
        if (address!=B+0xa53f8 or value!=expected[pc-B] or
            self.code_words.get(pc-B)!=WORDS[pc-B] or
            self.memory.completion_contract!='synchronous-return'):
            self._stop(pc,'NEED_BOUND_LAYOUT_RELEASE')
        with self.memory.domain.serial_section():
            if self.memory.pending or self.memory.unresolved or self.pending_rmw:
                self._stop(pc,'NEED_COMPLETED_LAYOUT_RELEASE_MEMORY')
            self.pending_rmw.append(dict(pc=pc,address=address,operand=value))
            try:
                old=int.from_bytes(self.memory.read(pc,address,8),'little')
                self.memory.write(pc,address,(old|value).to_bytes(8,'little'))
            finally:self.pending_rmw.pop()
            self.memory.domain._record(self.memory.actor,'layout-ldsetl-release',pc,address,8,
                observed=old,operand=value,result=old|value,order='release')
            return old

    def release_store_byte(self,pc,word,address,value):
        self._bound(pc)
        if ((pc,word)!=(B+0x88dc0,WORDS[0x88dc0][0]) or
            self.code_words.get(pc-B)!=WORDS[pc-B] or
            address!=self.state['x'][0]+9 or value!=self.state['x'][8]&255 or
            self.memory.completion_contract!='synchronous-return'):
            self._stop(pc,'NEED_BOUND_ROOT_METADATA_STLURB')
        with self.memory.domain.serial_section():
            if self.memory.pending or self.memory.unresolved or self.pending_rmw:
                self._stop(pc,'NEED_COMPLETED_ROOT_METADATA_RELEASE')
            self.memory.write(pc,address,bytes([value]))
            self.memory.domain._record(self.memory.actor,'root-metadata-store-release',pc,address,1,
                value=value,order='release')

    def sign_code_pointer(self,pc,word,target,modifier,state):
        if pc==B+0x73850:
            self._bound(pc)
            if (word!=WORDS[0x73850][0] or state is not self.state or
                target!=state['x'][17] or modifier!=state['x'][16] or
                (state['x'][15]>>49)&3 or (state['x'][15]>>48)&1 or
                target!=B+0x4000+(state['x'][15]&0xffffffff)):
                self._stop(pc,'NEED_BOUND_LOADER_APIA_CHAIN')
            a=self._apia_context(pc)
            result=qarma.sign_canonical48(target,modifier,a['key_lo'],a['key_hi'],
                algorithm=a['algorithm'],version=a['version'])
            self.memory.domain._record(self.memory.actor,'loader-chain-pointer-signed',pc,None,8,
                target=target,modifier=modifier,signed_pointer=result,key_name='APIA')
            return result
        if pc!=B+0x88690:return super().sign_code_pointer(pc,word,target,modifier,state)
        if (word!=WORDS[0x88690][0] or target!=B+0x88750 or modifier!=0xe4fe or
            state is not self.state or state['x'][16]!=target or state['x'][17]!=modifier):
            self._stop(pc,'NEED_BOUND_REGION_COMPARATOR_PACIA')
        self._bound(pc);a=self._apia_context(pc)
        result=qarma.sign_canonical48(target,modifier,a['key_lo'],a['key_hi'],
            algorithm=a['algorithm'],version=a['version'])
        self.memory.domain._record(self.memory.actor,'region-comparator-signed',pc,None,8,
            target=target,modifier=modifier,signed_pointer=result,key_name='APIA')
        return result

    def authenticated_call(self,pc,word,pointer,modifier,state):
        # The same real qsort call sites accept either of two separately signed
        # comparators. Authentication precedes the finite target admission.
        row=self.code_words.get(pc-B)
        if (state is not self.state or row is None or row[0]!=word or
            row[1] not in ('blraa x8, x17','blraa x22, x17') or modifier!=0xe4fe):
            self._stop(pc,'NEED_BOUND_LAYOUT_SORT_BLRAA')
        self._bound(pc);a=self._apia_context(pc)
        target,ok=authenticate48(pointer,modifier,a['key_lo'],a['key_hi'],
            algorithm=a['algorithm'],version=a['version'])
        if not ok:self._stop(pc,'NEED_LAYOUT_COMPARATOR_AUTHENTICATION')
        if target not in (B+0x88750,B+0x86660):self._stop(pc,'NEED_IMPLEMENTED_LAYOUT_COMPARATOR')
        self.memory.domain._record(self.memory.actor,'layout-comparator-authenticated',pc,None,8,
            target=target,modifier=modifier,signed_pointer=pointer,key_name='APIA')
        return target

    def barrier_at(self,pc,name):
        if pc not in (B+0x88208,B+0x8820c):return super().barrier_at(pc,name)
        self._bound(pc)
        if (name!=('dmb ish' if pc==B+0x88208 else 'isb') or
            self.code_words.get(pc-B)!=MAP_WORDS[pc-B] or
            self.scope_inventory!=dict(complete=True,
                ordinary_accesses='same-CompletionMemory-synchronous-return',
                tlbi_requests='same-finite-provider-complete',other_async_operations=[])):
            self._stop(pc,'NEED_COMPLETE_LAYOUT_MAPPING_SCOPE')
        with self.memory.domain.serial_section():
            self.finite._validate()
            if (self.memory.completion_contract!='synchronous-return' or self.memory.pending or
                self.memory.unresolved or self.pending_rmw or
                any(r['status']!='completed' for r in self.finite.requests)):
                self._stop(pc,'NEED_COMPLETED_LAYOUT_MAPPING_MEMORY')
            if pc==B+0x88208:
                self.layout_dmb=self.memory.domain._record(self.memory.actor,
                    'layout-completed-barrier',pc,None,0,operation=name)['sequence']
            else:
                if self.layout_dmb is None:self._stop(pc,'NEED_LAYOUT_DMB_BEFORE_ISB')
                self.local_epoch+=1;self.token['epoch']=self.local_epoch
                self.pipeline_arch.pipeline['epoch']=self.local_epoch
                self.pipeline_arch.pipeline['prefetched'].clear()
                self.memory.domain._record(self.memory.actor,'layout-context-synchronized',pc,None,0,
                    epoch=self.local_epoch,dmb_sequence=self.layout_dmb,
                    immutable_code=self.token['code_image'])
                self.layout_dmb=None


def resume(route,token,*,boundary=None,limit=2000000):
    return startup.execute(route,token,route.s['pc']-B,return_pc=boundary,limit=limit)
