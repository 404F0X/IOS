"""Actual75300 register setup and protected-range validation continuation.

Pinned m1n1 AGTCNTRDIR_EL1/EL12 use separate fallback shadow slots. These
storage semantics do not implement hardware counter redirection/time passage.
"""
import copy
from research.sptm import startup
from .guarded_permissions import GuardedPermissionsArch,B
from .gxf_control import GXFControlArch
from .counter_setup_words import WORDS
ENTRY=B+0x75318
BOUNDARY=B+0x947d4
SAMPLES=[B+0x753a0]

class CounterSetupArch(GuardedPermissionsArch):
    def __init__(self,*args,counter_context=None,**kwargs):
        super().__init__(*args,**kwargs);self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.counter_context=counter_context;self.counter_state=None

    def _counter(self,pc):
        self._bound(pc);k=self.counter_context
        if k is None:self._stop(pc,'NEED_EXPLICIT_COUNTER_ROUTING_COMPONENT_CONTEXT')
        if(not isinstance(k,dict)or set(k)!={'complete','provenance','semantics','ttbr0_sample','read_samples','cold_maintenance'}or
            k['complete']is not True or k['provenance']!='LAB'or k['semantics']!='pinned-m1n1-independent-shadow-slots-no-hardware-counter-effects'or
            type(k['ttbr0_sample'])is not int or not 0<=k['ttbr0_sample']<1<<64 or
            not isinstance(k['read_samples'],list)or k['cold_maintenance']!=dict(complete=True,valid_entries=[],outstanding_accesses=[])
            or not self.genter_done or self.genter_state['current']!='SPTM' or not self.state['guarded']):
            self._stop(pc,'NEED_BOUND_COUNTER_ROUTING_LAB_ABI')
        if self.counter_state is None:self.counter_state=dict(registers=dict(agt_el1=None,agt_el12=None,
            ttbr0_el1=k['ttbr0_sample'],tpidr_el2=self.cpu_context['tpidr_el2']),sample_index=0,tlbi=None,dsb=None,requests=[],writes=[])
        return self.counter_state

    def admit_compiled_fetch(self,pc,token,state):
        # Supersede only the frozen predecessor's75318 boundary.
        GXFControlArch.admit_compiled_fetch(self,pc,token,state)
        if pc==ENTRY:self._counter(pc)

    def target_msr(self,pc,word,register,value):
        if not B+0x75318<=pc<B+0x75a84:return super().target_msr(pc,word,register,value)
        q=self._counter(pc);expected={B+0x75318:('s3_1_c15_c1_5','agt_el1'),B+0x7531c:('s3_4_c15_c14_6','agt_el12'),
            B+0x75340:('ttbr0_el1','ttbr0_el1'),B+0x75354:('tpidr_el2','tpidr_el2'),B+0x75374:('vbar_el1','vbar_el1')}
        if pc not in expected:self._stop(pc,'NEED_COUNTER_SETUP_ARCHITECTURE_WRITE_'+register)
        name,slot=expected[pc]
        if(register!=name or self.code_words[pc-B][0]!=word or value!=self.state['x'][word&31]):
            self._stop(pc,'NEED_ORIGINAL_COUNTER_SETUP_MSR_OPERAND')
        with self.memory.domain.serial_section():
            q['registers'][slot]=value;q['writes'].append(pc)
            if slot=='tpidr_el2':self.cpu_context=dict(self.cpu_context,tpidr_el2=value)
            if slot=='vbar_el1':self.genter_state['worlds']['XNU']['exception']['vbar']=value
            self.memory.domain._record(self.memory.actor,'counter-setup-register-write',pc,None,8,word=word,
                register=name,slot=slot,value=value,hardware_counter_or_TTBR_effects=False)

    def target_mrs(self,pc,word,register):
        if not B+0x75318<=pc<B+0x75a84:return super().target_mrs(pc,word,register)
        q=self._counter(pc)
        if self.code_words[pc-B][0]!=word:self._stop(pc,'NEED_ORIGINAL_COUNTER_SETUP_MRS')
        if register=='ttbr0_el1':value=q['registers']['ttbr0_el1']
        elif register=='tpidr_el2':value=q['registers']['tpidr_el2']
        elif register=='s3_6_c15_c8_0':value=int(self.state['guarded'])
        elif register=='s3_6_c15_c11_1':value=self.genter_state['tpidr_gl2']
        else:
            i=q['sample_index'];rows=self.counter_context['read_samples']
            if i>=len(rows):self._stop(pc,'NEED_NEXT_COUNTER_SETUP_ARCHITECTURE_SAMPLE_'+register)
            row=rows[i]
            if(set(row)!={'pc','word','register','value'}or(row['pc'],row['word'],row['register'])!=(pc,word,register)or
                type(row['value'])is not int or not 0<=row['value']<1<<64):self._stop(pc,'NEED_ORDERED_COUNTER_SETUP_READ_SAMPLE')
            value=row['value'];q['sample_index']+=1
        self.memory.domain._record(self.memory.actor,'counter-setup-register-read',pc,None,8,word=word,register=register,value=value)
        return value

    def standard_tlbi(self,pc,word):
        if pc!=B+0x75348:return super().standard_tlbi(pc,word)
        q=self._counter(pc);f=self.finite;c=f.context
        if word!=0xd508871f or q['tlbi']is not None:self._stop(pc,'NEED_ORIGINAL_COUNTER_SETUP_VMALLE1')
        with self.memory.domain.serial_section():
            ids=f._validate()
            if(any(e['valid']for e in f.entries)or any(not a['complete']for a in f.accesses)or
                any(r['status']!='completed'for r in f.requests)or self.control_context['tlbi_force_broadcast']is not False):
                self._stop(pc,'NEED_COLD_COMPLETED_COUNTER_SETUP_TLBI_INVENTORY')
            match=lambda e:e['pe']==c['issuer_pe']and e['stage']==1 and all(e[k]==c[k]for k in('vmid','regime','security'))
            old=[a for a in f.accesses if match(ids[a['entry']])];xs0=[a for a in old if a['xs']==0]
            r=dict(id=len(f.requests)+1,pc=pc,word=word,operation='VMALLE1',invalidated=[],asid=None,asid_scope='all',va=None,
                ttl=None,granule=c['granule'],old_xs0_accesses=[a['id']for a in xs0],old_access_bindings={a['id']:a['entry']for a in xs0},
                old_all_accesses=[a['id']for a in old],old_accesses_complete=True,status='completed',xs1_policy='standard-all-XS',
                scope='issuer-PE-only',issuer_pe=c['issuer_pe'],following_dsb='actual7534c DSB NSHnXS; all old accesses already complete',
                component_abi='complete cold stateless storage')
            f.requests.append(r);q['tlbi']=r['id'];q['requests'].append(r['id']);self.window=True
            self.memory.domain._record(self.memory.actor,'counter-setup-tlbi',pc,None,0,word=word,request_id=r['id'],invalidated=[])
            return r

    def barrier_at(self,pc,name):
        sites={B+0x75320:'isb',B+0x75324:'dsb ish',B+0x75344:'isb',B+0x7534c:'dsb nshnxs',B+0x75350:'isb'}
        if pc not in sites:return super().barrier_at(pc,name)
        q=self._counter(pc)
        if(name!=sites[pc]or self.memory.pending or self.memory.unresolved or self.pending_rmw or
            any(r['status']!='completed'for r in self.finite.requests)):
            self._stop(pc,'NEED_COMPLETE_COUNTER_SETUP_BARRIER_SCOPE')
        with self.memory.domain.serial_section():
            if pc==B+0x7534c:
                if q['tlbi']is None:self._stop(pc,'NEED_COUNTER_SETUP_TLBI_BEFORE_DSB')
                q['dsb']=q['tlbi'];self.window=False
            elif pc==B+0x75350:
                if q['dsb']!=q['tlbi']or q['tlbi']is None:self._stop(pc,'NEED_COUNTER_SETUP_DSB_BEFORE_ISB')
                q['tlbi']=q['dsb']=None
            if name=='isb':
                self.local_epoch+=1;self.token['epoch']=self.local_epoch
                self.pipeline_arch.pipeline['epoch']=self.local_epoch;self.pipeline_arch.pipeline['prefetched'].clear()
            self.memory.domain._record(self.memory.actor,'counter-setup-barrier',pc,None,0,operation=name,epoch=self.local_epoch,
                nxs_completion_scope='XS0'if name=='dsb nshnxs'else None)

def synchronize_component_pstate(arch):
    # Arithmetic instructions update the shared Frame's NZCV. Preserve the
    # rest of the architecture snapshot while publishing that current value.
    pstate=arch.genter_state['physical_pstate']
    arch.genter_state['physical_pstate']=(pstate&~(15<<28))|(arch.state['nzcv']<<28)

def resume_component(route,token):
    try:return startup.execute(route,token,route.s['pc']-B,limit=10000)
    finally:synchronize_component_pstate(route.a)
