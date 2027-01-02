"""Finite m1n1 permission-view service, distinct from M4 access enforcement."""
import copy
from research.sptm import startup
from .genter import GenterArch,B
from .gxf_control import GXFControlArch
from .guarded_permissions_words import WORDS
ENTRY=B+0x6b84c
IC=B+0x6b870
BOUNDARY=B+0x75318
EL=(0,5,4,6,0,5,4,0,0,1,4,6,0,5,4,6)
GL=(0,0,0,0,5,5,5,5,4,4,4,4,6,6,6,6)

def permission_view(kernel,user):
    return [dict(index=i,el_kernel=EL[(kernel>>(4*i))&15],el_user=EL[(user>>(4*i))&15],
        gl_kernel=GL[(kernel>>(4*i))&15],gl_user=GL[(user>>(4*i))&15])for i in range(16)]

class GuardedPermissionsArch(GenterArch):
    def __init__(self,*args,permission_context=None,**kwargs):
        super().__init__(*args,**kwargs);self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.function_entries=tuple(sorted(set(self.function_entries)|{0x75300}))
        self.permission_context=permission_context;self.permission_state=None

    def _permission(self,pc):
        self._bound(pc);k=self.permission_context
        if k is None:self._stop(pc,'NEED_EXPLICIT_M1N1_GUARDED_PERMISSION_COMPONENT')
        expected=dict(complete=True,provenance='LAB',semantics='m1n1-locked-handler-finite-permission-view',
            host_hypervisor_lock_held=True,hardware_access_enforcement=False,
            permission_backend='all-16-indices-EL-GL-RWX-view-no-shadow-TTBR-publication',
            instruction_cache=dict(complete=True,scope='issuer-PE-only',valid_lines=[],pending_fills=[],
                completion='empty-inventory-synchronous'),mmu_on='component-PA-backed-view-only')
        if(k!=expected or not self.genter_done or not self.state['guarded']or
            self.genter_state['current']!='SPTM' or self.memory.backing.abi['ttbr_transition_executed']is not False):
            self._stop(pc,'NEED_BOUND_M1N1_GUARDED_PERMISSION_ABI')
        if self.permission_state is None:
            self.permission_state=dict(view=permission_view(self.control_bank['sprr_pperm_el1'],self.control_bank['sprr_uperm_el0']),
                rebuilds=0,ic_requests=[],pan=(self.genter_state['physical_pstate']>>22)&1,
                completed_tlbi=[],pending_tlbi=None)
        return self.permission_state

    def admit_compiled_fetch(self,pc,token,state):
        # Only the frozen genter6b84c boundary is superseded. All ordinary
        # fetch/token/current-world checks still run at the original PC.
        GXFControlArch.admit_compiled_fetch(self,pc,token,state)
        if pc==ENTRY:self._permission(pc)
        if pc==BOUNDARY:self._stop(pc,'NEED_EXPLICIT_APPLE_REGISTER_S3_1_C15_C1_5_SEMANTICS')

    def target_msr(self,pc,word,register,value):
        sites={ENTRY:'s3_6_c15_c1_6',B+0x6b860:'s3_6_c15_c1_0',B+0x6b874:'spsel',B+0x6b87c:'pan'}
        if pc not in sites:return super().target_msr(pc,word,register,value)
        q=self._permission(pc)
        if self.code_words[pc-B][0]!=word or register!=sites[pc]:self._stop(pc,'NEED_ORIGINAL_GUARDED_MSR')
        with self.memory.domain.serial_section():
            if pc==ENTRY:
                if value!=self.state['x'][0]:self._stop(pc,'NEED_ACTUAL_GUARDED_PPERM_OPERAND')
                old=self.control_bank['sprr_pperm_el1'];self.control_bank['sprr_pperm_el1']=value
                if old!=value:
                    q['view']=permission_view(value,self.control_bank['sprr_uperm_el0']);q['rebuilds']+=1
            elif pc==B+0x6b860:
                if value!=self.state['x'][0]or(value^self.control_bank['sprr_config_el1'])&1:
                    self._stop(pc,'NEED_UNCHANGED_SPRR_ENABLE_FOR_FINITE_VIEW')
                self.control_bank['sprr_config_el1']=value
            elif pc==B+0x6b874:
                if value!=0:self._stop(pc,'NEED_ACTUAL_GUARDED_SPSEL_ZERO')
                k,outgoing,names=self.caller._stack(pc);k['sp_banks'][outgoing]=self.state['sp']
                k['pstate_sp']=self.state['pstate_sp']=0;self.state['active_sp_bank']='SP_EL0'
                self.state['sp']=k['sp_banks']['SP_EL0']
                self.genter_state['physical_pstate']&=~1
            else:
                if value!=0:self._stop(pc,'NEED_ACTUAL_GUARDED_PAN_ZERO')
                q['pan']=0;self.state['pan']=0;self.genter_state['physical_pstate']&=~(1<<22)
            self.memory.domain._record(self.memory.actor,'guarded-component-msr',pc,None,8,
                word=word,register=register,value=value,hardware_access_enforcement=False)

    def standard_tlbi(self,pc,word):
        if pc!=B+0x6b868:return super().standard_tlbi(pc,word)
        q=self._permission(pc);f=self.finite;m=self.memory
        if word!=0xd508871f or self.window or q['pending_tlbi']is not None:
            self._stop(pc,'NEED_ORIGINAL_GUARDED_VMALLE1')
        with m.domain.serial_section():
            f._validate()
            if(any(e['valid']for e in f.entries)or any(not a['complete']for a in f.accesses)or
                any(r['status']!='completed'for r in f.requests)or self.control_context['tlbi_force_broadcast']is not False):
                self._stop(pc,'NEED_COLD_COMPLETE_GUARDED_LOCAL_TLBI')
            # Match every same-domain old access, all ASIDs, all XS, local PE.
            ids={e['id']:e for e in f.entries};c=f.context
            match=lambda e:e['pe']==c['issuer_pe']and e['stage']==1 and all(e[k]==c[k]for k in('regime','vmid','security'))
            old=[a for a in f.accesses if match(ids[a['entry']])];xs0=[a for a in old if a['xs']==0]
            r=dict(id=len(f.requests)+1,pc=pc,word=word,operation='VMALLE1',invalidated=[],asid=None,
                asid_scope='all',va=None,ttl=None,granule=c['granule'],old_xs0_accesses=[a['id']for a in xs0],
                old_access_bindings={a['id']:a['entry']for a in xs0},old_all_accesses=[a['id']for a in old],
                old_accesses_complete=True,status='completed',xs1_policy='standard-all-XS',scope='issuer-PE-only',
                issuer_pe=c['issuer_pe'],following_dsb='actual6b86c DSB ISH',component_abi='complete cold stateless storage')
            f.requests.append(r);q['pending_tlbi']=r['id'];self.window=True
            m.domain._record(m.actor,'guarded-local-tlbi',pc,None,0,word=word,request_id=r['id'],invalidated=[])
            return r

    def barrier_at(self,pc,name):
        if pc not in(B+0x6b864,B+0x6b86c):return super().barrier_at(pc,name)
        q=self._permission(pc)
        if name!=('isb'if pc==B+0x6b864 else'dsb ish'):self._stop(pc,'NEED_ORIGINAL_GUARDED_BARRIER')
        if(self.memory.pending or self.memory.unresolved or self.pending_rmw or
            any(r['status']!='completed'for r in self.finite.requests)):
            self._stop(pc,'NEED_COMPLETE_GUARDED_BARRIER_SCOPE')
        with self.memory.domain.serial_section():
            if name=='isb':
                self.local_epoch+=1;self.token['epoch']=self.local_epoch
                self.pipeline_arch.pipeline['epoch']=self.local_epoch;self.pipeline_arch.pipeline['prefetched'].clear()
            else:
                if q['pending_tlbi']is None:self._stop(pc,'NEED_GUARDED_TLBI_BEFORE_DSB')
                q['completed_tlbi'].append(q['pending_tlbi']);q['pending_tlbi']=None;self.window=False
            self.memory.domain._record(self.memory.actor,'guarded-component-barrier',pc,None,0,operation=name,epoch=self.local_epoch)

    def instruction_cache_all(self,pc,word):
        q=self._permission(pc);self.admit_compiled_fetch(pc,self.token,self.state)
        if(pc,word)!=(IC,0xd508751f)or self.memory.read(pc,pc,4)!=word.to_bytes(4,'little'):
            self._stop(pc,'NEED_ORIGINAL_IC_IALLU')
        if q['pending_tlbi']is not None or self.window:self._stop(pc,'NEED_COMPLETED_GUARDED_TLBI_DSB')
        with self.memory.domain.serial_section():
            r=dict(id=len(q['ic_requests'])+1,pc=pc,word=word,operation='IALLU',scope='issuer-PE-only',
                invalidated=[],status='completed',reason='explicit complete empty cache and no pending fills')
            q['ic_requests'].append(r)
            self.memory.domain._record(self.memory.actor,'guarded-ic-iallu',pc,None,0,**{k:v for k,v in r.items()if k!='pc'})
            self.state['pc']=pc+4

    def set_sp(self,pc,value):
        super().set_sp(pc,value)
        if self.permission_state is not None:
            w=self.genter_state['worlds']['SPTM']
            if self.state['active_sp_bank']=='SP_EL0':w['sp_el0']=value
            else:w['exception']['sp']=value


def resume_component(route,token):
    # Shared ISA has no IC handler. Split at its real PC and consume its actual
    # word through the explicit service; no fake instruction or PC remapping.
    startup.execute(route,token,route.s['pc']-B,return_pc=IC,limit=100)
    route.a.instruction_cache_all(IC,0xd508751f)
    return startup.execute(route,token,route.s['pc']-B,limit=100)
