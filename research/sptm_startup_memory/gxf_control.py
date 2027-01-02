"""SPRR/GXF register storage plus finite local maintenance, before GENTER.

S3_6_C15_C1_0 is SPRR_CONFIG_EL1, not GXF_CONFIG_EL1. Identities and named
bits follow the pinned m1n1 CPU-register definitions. M4 permission/lock/world
effects remain outside this explicit LAB component ABI.
"""
import copy
from .mapped_return import MappedReturnArch,B
from .gxf_control_words import WORDS

ENTRY=B+0x6b7bc
GENTER=B+0x6b8ac
REGISTERS=('sprr_config_el1','sprr_uperm_el0','sprr_pperm_el1','sprr_pmprr_el1',
    'gxf_config_el1','gxf_abort_el1','gxf_enter_el1')
SITES={
    B+0x6b7bc:('write','s3_6_c15_c1_0','sprr_config_el1',64,0),
    B+0x6b7dc:('read','s3_6_c15_c1_6','sprr_pperm_el1',64,1),
    B+0x6b7f8:('write','s3_6_c15_c1_5','sprr_uperm_el0',64,0),
    B+0x6b80c:('write','s3_6_c15_c3_1','sprr_pmprr_el1',32,0),
    B+0x6b820:('write','s3_6_c15_c1_0','sprr_config_el1',64,0),
    B+0x6b888:('write','s3_6_c15_c1_2','gxf_config_el1',64,1),
    B+0x6b894:('write','s3_6_c15_c8_2','gxf_abort_el1',64,1),
    B+0x6b8a0:('write','s3_6_c15_c8_1','gxf_enter_el1',64,1),
}
BARRIERS={B+0x6b7c4:'dsb nsh',B+0x6b7c8:'isb',B+0x6b824:'isb',
    B+0x6b82c:'dsb sy',B+0x6b830:'isb',B+0x6b8a4:'isb'}


class GXFControlArch(MappedReturnArch):
    def __init__(self,*args,control_context=None,**kwargs):
        super().__init__(*args,**kwargs)
        self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.control_context=control_context;self.control_bank=None;self.control_operation=0
        self.control_window=None;self.control_request_ids=[]

    def _control(self,pc):
        c=self._bound(pc);k=self.control_context
        if k is None:self._stop(pc,'NEED_EXPLICIT_SPRR_GXF_COMPONENT_BANK')
        required={'complete','world_bank','current_el','guarded','cpu_pointer','storage_bank','semantics',
            'access_policy','provenance','registers','operation_pcs','tlbi_force_broadcast'}
        if (not isinstance(k,dict)or set(k)!=required or k['complete']is not True or
            k['world_bank']!=c['bank']or k['current_el']!=c['current_el']or k['guarded']is not c['guarded']or
            k['cpu_pointer']!=c['cpu_data_pointer']or k['current_el']!=1 or
            k['storage_bank']!='LAB-selected-active-EL1-control-bank'or
            k['semantics']!='register-storage-and-cold-local-maintenance'or
            k['access_policy']!='LAB-listed-operations-accessible'or
            k['tlbi_force_broadcast']is not False or not isinstance(k['provenance'],dict)or
            k['provenance'].get('kind')!='LAB'or not k['provenance'].get('description')or
            not isinstance(k['registers'],dict)or set(k['registers'])!=set(REGISTERS)or
            any(type(v)is not int or not 0<=v<(1<<64)for v in k['registers'].values())or
            k['registers']['sprr_pmprr_el1']>0xffffffff or k['operation_pcs']!=list(SITES)):
            self._stop(pc,'NEED_BOUND_SPRR_GXF_COMPONENT_CONTEXT')
        if self.control_bank is None:self.control_bank=copy.deepcopy(k['registers'])
        return c,k

    def _register(self,pc,word,name,direction,value=None):
        c,k=self._control(pc);row=SITES[pc]
        if (self.code_words[pc-B][0]!=word or row[0]!=direction or row[1]!=name or
            self.control_operation>=len(SITES)or list(SITES)[self.control_operation]!=pc):
            self._stop(pc,'NEED_ORDERED_ORIGINAL_SPRR_GXF_REGISTER_OPERATION')
        field,width= row[2],row[3];before=self.control_bank[field]
        if direction=='read':value=before
        else:
            if type(value)is not int or not 0<=value<(1<<width)or value!=self.state['x'][row[4]]:
                self._stop(pc,'NEED_ACTUAL_SPRR_GXF_REGISTER_OPERAND')
            config=self.control_bank['sprr_config_el1']
            if ((field=='sprr_config_el1'and config&2 and value!=config)or
                (field=='sprr_uperm_el0'and config&0x10)or
                (field in('sprr_pperm_el1','sprr_pmprr_el1')and config&0x20)):
                self._stop(pc,'NEED_LOCKED_SPRR_HARDWARE_WRITE_SEMANTICS')
            self.control_bank[field]=value
        self.memory.domain._record(self.memory.actor,'sprr-gxf-component-register',pc,None,width//8,
            word=word,direction=direction,register=field,encoded_register=name,value=value,
            before=before,operation_index=self.control_operation,storage_bank=k['storage_bank'],
            world_bank=c['bank'],hardware_permission_or_world_effects=False)
        self.control_operation+=1
        return value

    def target_msr(self,pc,word,register,value):
        if pc not in SITES:return super().target_msr(pc,word,register,value)
        with self.memory.domain.serial_section():return self._register(pc,word,register,'write',value)

    def target_mrs(self,pc,word,register):
        if pc!=B+0x6b7dc:self._stop(pc,'NEED_EXPLICIT_SPRR_GXF_ARCHITECTURE_READ')
        with self.memory.domain.serial_section():return self._register(pc,word,register,'read')

    def standard_tlbi(self,pc,word):
        if pc not in(B+0x6b7c0,B+0x6b828):return super().standard_tlbi(pc,word)
        self._control(pc)
        if word!=0xd508871f or self.code_words[pc-B]!=(word,'tlbi vmalle1'):
            self._stop(pc,'NEED_ORIGINAL_LOCAL_VMALLE1')
        memory,finite=self.memory,self.finite
        if (finite.memory is not memory or finite.state is not self.state or
            self.pipeline_arch.nxs.tlbi is not finite):self._stop(pc,'NEED_SAME_GXF_LOCAL_TLBI_DOMAIN')
        with memory.domain.serial_section():
            ids=finite._validate();context=finite.context
            if (self.cold_inventory!=dict(complete=True,provenance='LAB',
                    semantics='stateless-regional-projection-no-TLB-fills',initial_valid_entries=[],outstanding_accesses=[])or
                any(e['valid']for e in finite.entries)or any(not a['complete']for a in finite.accesses)or
                self.control_window is not None):self._stop(pc,'NEED_COMPLETE_COLD_LOCAL_VMALLE1_INVENTORY')
            match=lambda e:(e['pe']==context['issuer_pe']and e['stage']==1 and
                e['vmid']==context['vmid']and e['regime']==context['regime']and e['security']==context['security'])
            old=[a for a in finite.accesses if match(ids[a['entry']])];xs0=[a for a in old if a['xs']==0]
            request=dict(id=len(finite.requests)+1,pc=pc,word=word,operation='VMALLE1',
                invalidated=[],asid=None,asid_scope='all',va=None,ttl=None,granule=context['granule'],
                old_xs0_accesses=[a['id']for a in xs0],old_access_bindings={a['id']:a['entry']for a in xs0},
                old_all_accesses=[a['id']for a in old],old_accesses_complete=True,status='completed',
                xs1_policy='standard-all-XS',scope='issuer-PE-only',issuer_pe=context['issuer_pe'],
                following_dsb='separate explicit local barrier',component_abi='complete cold stateless storage')
            finite.requests.append(request);self.control_request_ids.append(request['id'])
            self.control_window=dict(epoch=self.local_epoch,request_id=request['id'],dsb_sequence=None)
            self.window=True
            memory.domain._record(memory.actor,'sprr-gxf-local-tlbi',pc,None,0,word=word,
                request_id=request['id'],operation='VMALLE1',invalidated=[],scope='issuer-PE-only',
                xs_scope='all',asid_scope='all',status='completed')
            return request

    def barrier_at(self,pc,name):
        if pc not in BARRIERS:return super().barrier_at(pc,name)
        self._control(pc)
        if name!=BARRIERS[pc]:self._stop(pc,'NEED_ORIGINAL_SPRR_GXF_BARRIER')
        if self.scope_inventory!=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
                tlbi_requests='same-finite-provider-complete',other_async_operations=[]):
            self._stop(pc,'NEED_COMPLETE_GXF_CONTROL_SCOPE_INVENTORY')
        memory,finite=self.memory,self.finite
        with memory.domain.serial_section():
            finite._validate()
            if (memory.completion_contract!='synchronous-return'or memory.pending or memory.unresolved or
                self.pending_rmw or any(r['status']!='completed'for r in finite.requests)):
                self._stop(pc,'NEED_COMPLETED_SPRR_GXF_COMPONENT_OPERATIONS')
            if name.startswith('dsb '):
                if self.control_window is None:self._stop(pc,'NEED_LOCAL_VMALLE1_BEFORE_GXF_DSB')
                event=memory.domain._record(memory.actor,'sprr-gxf-component-barrier',pc,None,0,
                    operation=name,request_id=self.control_window['request_id'],completed=True)
                self.control_window['dsb_sequence']=event['sequence']
            else:
                if self.control_window is not None and self.control_window['dsb_sequence']is None:
                    self._stop(pc,'NEED_GXF_LOCAL_DSB_BEFORE_ISB')
                if (self.token['epoch']!=self.local_epoch or
                    self.pipeline_arch.pipeline['epoch']!=self.local_epoch):
                    self._stop(pc,'NEED_CURRENT_GXF_CONTROL_FETCH_CONTEXT')
                self.local_epoch+=1;self.token['epoch']=self.local_epoch
                self.pipeline_arch.pipeline['epoch']=self.local_epoch;self.pipeline_arch.pipeline['prefetched'].clear()
                self.window=False;self.control_window=None
                memory.domain._record(memory.actor,'sprr-gxf-component-barrier',pc,None,0,
                    operation=name,epoch=self.local_epoch,completed=True,world_unchanged=True,
                    code_image=self.token['code_image'],ttbr_transition_executed=False)

    def admit_compiled_fetch(self,pc,token,state):
        super().admit_compiled_fetch(pc,token,state)
        if pc==GENTER:
            if self.code_words[pc-B]!=(0x00201420,'genter #0'):
                self._stop(pc,'NEED_BOUND_GENTER_WORD')
            self._stop(pc,'NEED_EXPLICIT_GENTER_WORLD_MMU_PAC_CONTEXT')
