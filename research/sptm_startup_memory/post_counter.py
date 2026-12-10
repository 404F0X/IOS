"""Actual74fac caller and full768b4 CTXR finalizer on the live LAB Bus.

Four explicitly enumerated CTXR_EL1 control slots follow pinned m1n1's
shadow storage path.  Native control/permission effects remain unknown.
"""
import copy
from .ctrr_control_tail import CTRRControlTailArch,B,PIN
from .post_counter_words import WORDS

ENTRY=B+0x74fac
MSRS={B+pc:(i,'s3_0_c11_c5_'+str(i+2))for pc,i in(
    (0x768cc,0),(0x768d0,1),(0x768d4,2),(0x768d8,3),
    (0x768f8,0),(0x76908,1),(0x76918,2),(0x76928,3),
    (0x76948,0),(0x76958,1),(0x76968,2),(0x76978,3))}
BARRIERS={B+p:n for p,n in((0x768dc,'isb'),(0x768e4,'dsb nshnxs'),(0x768e8,'isb'),
    (0x7692c,'isb'),(0x76934,'dsb nshnxs'),(0x76938,'isb'),(0x7697c,'isb'))}
TLBIS={B+0x768e0,B+0x76930}
ORDER=tuple(sorted(set(MSRS)|set(BARRIERS)|TLBIS))


def lab_context(p):
    return dict(complete=True,provenance='LAB',source_pin=PIN,
        semantics='four-enumerated-CTXR-EL1-shadow-slots-and-complete-cold-maintenance',
        world='SPTM',cpu_pointer=p.context['cpu_data_pointer'],hardware_permission_effects=False,
        source='hv_sprr.c enumerated VREG shadow fallback; independent ACC controls',
        old_slot_values='overwritten-without-read')


class PostCounterArch(CTRRControlTailArch):
    def __init__(self,*args,post_counter_context=None,**kwargs):
        super().__init__(*args,**kwargs);self.code_words=dict(self.code_words);self.code_words.update(WORDS)
        self.post_counter_context=post_counter_context;self.post_counter_state=None

    def _post(self,pc):
        c=self._bound(pc);k=self.post_counter_context
        if k is None:self._stop(pc,'NEED_EXPLICIT_PINNED_CTXR_EL1_WRITE_AND_MAINTENANCE_CONTEXT')
        expected=dict(complete=True,provenance='LAB',source_pin=PIN,
            semantics='four-enumerated-CTXR-EL1-shadow-slots-and-complete-cold-maintenance',
            world='SPTM',cpu_pointer=c['cpu_data_pointer'],hardware_permission_effects=False,
            source='hv_sprr.c enumerated VREG shadow fallback; independent ACC controls',
            old_slot_values='overwritten-without-read')
        if(k!=expected or not self.genter_done or self.genter_state['current']!='SPTM' or
            not self.state['guarded']or self.memory.backing.abi['ttbr_transition_executed']is not False):
            self._stop(pc,'NEED_BOUND_POST_COUNTER_CTXR_COMPONENT_ABI')
        if self.post_counter_state is None:
            self.post_counter_state=dict(ctxr_el1=[None]*4,operation_index=0,writes=[],barriers=[],requests=[],tlbi=None,dsb=None)
        q=self.post_counter_state;i=q['operation_index']
        if i>=len(ORDER)or ORDER[i]!=pc:self._stop(pc,'NEED_ORDERED_ORIGINAL_CTXR_FINALIZATION')
        return q

    def target_msr(self,pc,word,register,value):
        if pc not in MSRS:return super().target_msr(pc,word,register,value)
        q=self._post(pc);i,name=MSRS[pc]
        if(register!=name or self.code_words[pc-B]!=(word,'msr '+name+', x8')or
            word!=WORDS[pc-B][0]or value!=self.state['x'][8]or type(value)is not int or not 0<=value<1<<64):
            self._stop(pc,'NEED_ACTUAL_ORIGINAL_CTXR_EL1_MSR')
        with self.memory.domain.serial_section():
            before=q['ctxr_el1'][i];q['ctxr_el1'][i]=value;q['operation_index']+=1
            row=dict(pc=pc,word=word,register=register,slot=i,before=before,value=value);q['writes'].append(row)
            self.memory.domain._record(self.memory.actor,'post-counter-ctxr-el1-shadow-write',pc,None,8,
                **{k:v for k,v in row.items()if k!='pc'},source_pin=PIN,hardware_permission_effects=False)

    def _complete(self,pc):
        f=self.finite;m=self.memory
        if(m.completion_contract!='synchronous-return'or m.pending or m.unresolved or self.pending_rmw or
            any(e['valid']for e in f.entries)or any(not a['complete']for a in f.accesses)or
            any(r['status']!='completed'for r in f.requests)or
            self.cold_inventory!=dict(complete=True,provenance='LAB',semantics='stateless-regional-projection-no-TLB-fills',
                initial_valid_entries=[],outstanding_accesses=[])or
            self.scope_inventory!=dict(complete=True,ordinary_accesses='same-CompletionMemory-synchronous-return',
                tlbi_requests='same-finite-provider-complete',other_async_operations=[])):
            self._stop(pc,'NEED_COMPLETE_COLD_CTXR_FINALIZATION_SCOPE')
        return f._validate()

    def standard_tlbi(self,pc,word):
        if pc not in TLBIS:return super().standard_tlbi(pc,word)
        q=self._post(pc);f=self.finite;c=f.context
        if(word!=0xd508871f or self.code_words[pc-B]!=(word,'tlbi vmalle1')or self.window or
            q['tlbi']is not None or self.control_context['tlbi_force_broadcast']is not False or
            f.memory is not self.memory or f.state is not self.state or self.pipeline_arch.nxs.tlbi is not f):
            self._stop(pc,'NEED_ORIGINAL_LOCAL_CTXR_VMALLE1')
        with self.memory.domain.serial_section():
            ids=self._complete(pc)
            match=lambda e:e['pe']==c['issuer_pe']and e['stage']==1 and all(e[k]==c[k]for k in('vmid','regime','security'))
            old=[a for a in f.accesses if match(ids[a['entry']])];xs0=[a for a in old if a['xs']==0]
            r=dict(id=len(f.requests)+1,pc=pc,word=word,operation='VMALLE1',invalidated=[],asid=None,asid_scope='all',va=None,
                ttl=None,granule=c['granule'],old_xs0_accesses=[a['id']for a in xs0],old_access_bindings={a['id']:a['entry']for a in xs0},
                old_all_accesses=[a['id']for a in old],old_accesses_complete=True,status='completed',xs1_policy='standard-all-XS',
                scope='issuer-PE-only',issuer_pe=c['issuer_pe'],following_dsb='actual next DSB NSHnXS; all old accesses complete',
                component_abi='complete cold stateless PA-backed view')
            f.requests.append(r);q['requests'].append(r['id']);q['tlbi']=r['id'];q['operation_index']+=1;self.window=True
            self.memory.domain._record(self.memory.actor,'post-counter-local-vmalle1',pc,None,0,
                word=word,request_id=r['id'],scope='issuer-PE-only',xs_scope='all',invalidated=[])
            return r

    def barrier_at(self,pc,name):
        if pc not in BARRIERS:return super().barrier_at(pc,name)
        q=self._post(pc)
        if name!=BARRIERS[pc]:self._stop(pc,'NEED_ORIGINAL_CTXR_FINALIZATION_BARRIER')
        with self.memory.domain.serial_section():
            self._complete(pc)
            if name.startswith('dsb '):
                if q['tlbi']is None or q['dsb']is not None:self._stop(pc,'NEED_CTXR_TLBI_BEFORE_DSB')
                q['dsb']=q['tlbi'];self.window=False
            else:
                if q['tlbi']is not None:
                    if q['dsb']!=q['tlbi']:self._stop(pc,'NEED_CTXR_DSB_BEFORE_ISB')
                    q['tlbi']=q['dsb']=None
                if(self.token['epoch']!=self.local_epoch or self.pipeline_arch.pipeline['epoch']!=self.local_epoch):
                    self._stop(pc,'NEED_CURRENT_CTXR_FETCH_CONTEXT')
                self.local_epoch+=1;self.token['epoch']=self.local_epoch
                self.pipeline_arch.pipeline['epoch']=self.local_epoch;self.pipeline_arch.pipeline['prefetched'].clear()
            q['operation_index']+=1;q['barriers'].append(dict(pc=pc,name=name,epoch=self.local_epoch))
            self.memory.domain._record(self.memory.actor,'post-counter-ctxr-barrier',pc,None,0,operation=name,
                epoch=self.local_epoch,nxs_completion_scope='XS0'if name=='dsb nshnxs'else None)


def install(p,old,context=None):
    arch=PostCounterArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=old.cpu_context,finite=p.finite,pipeline_arch=old.pipeline_arch,scope_inventory=old.scope_inventory,
        cold_inventory=old.cold_inventory,control_context=old.control_context,genter_context=old.genter_context,
        permission_context=old.permission_context,counter_context=old.counter_context,ctrr_context=old.ctrr_context,
        ctrr_control_context=old.ctrr_control_context,ctrr_control_tail_context=old.ctrr_control_tail_context,
        post_counter_context=copy.deepcopy(context))
    for name in ('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window','control_bank',
        'control_operation','control_window','control_request_ids','genter_state','genter_done','permission_state',
        'counter_state','local_signers','ctrr_registers','loader_maintenance','ctrr_control_state','ctrr_control_tail_state'):
        setattr(arch,name,getattr(old,name))
    p.route.a=arch;arch.token=p.token
    return arch
