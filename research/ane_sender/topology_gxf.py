"""Explicit own-AP GXF status and a pending, uncommitted CPU-register call.

No source world is selected by default. The opt-in LAB contract binds the
retained AP PAuth/EL1/thread/CPU and stack, never an unrelated monitor Bus.
"""
import argparse
import copy
import gzip
import json
import os
from pathlib import Path

from initializer_registry_topology import prepare_topology,B,STACK,STACK_SIZE
from initializer_got_runtime import run_maps,load_frame,worker
from initializer_registry_thread import frame_json
from initializer_registry_thread_discover import THREAD,CPU
from ap_pauth import authenticate48,lab_profile

STATUS_PC,STATUS_WORD=B+0x7fc537c,0xd53ef80e
GENTER_PC,GENTER_WORD=B+0xa8c8cdc,0x00201420
CALLER_RETURN,HELPER_RETURN=B+0x815b894,B+0xa8c8cd4
MISSING_TARGET=(
    'same-CPU GXF_ENTER_EL1 target and GXF_CONFIG enable',
    'SPTM destination exception bank: SP, ASPSR and VBAR',
    'shared XNU/SPTM mmu_el20 controls, TTBR and SPRR permission/table views',
    'same-domain SPTM executable storage and native world-transition binding',
)


class GXFBoundary(KeyError):
    pass


def observed_cpu(bus,arch):
    thread=arch.provider.registers.get('tpidr_el1')
    if thread!=THREAD:raise GXFBoundary('NEED_RETAINED_ANE_TARGET_TPIDR_EL1')
    cpu=int.from_bytes(bus.read(thread+0x1a0,8),'little')
    logical=int.from_bytes(bus.read(cpu,2),'little',signed=True)
    if cpu!=CPU or logical!=0:raise GXFBoundary('NEED_RETAINED_ANE_CPU0_OBJECT_BINDING')
    return dict(thread=hex(thread),cpu_data=hex(cpu),logical_cpu=logical,
                source='retained target TPIDR_EL1 and thread+1a0 -> CpuDatap->cpu_number',
                hardware_mpidr=None)


def lab_context(bus,arch,*,daif):
    """Only the explicit caller option constructs this additional LAB ABI."""
    if type(daif)is not int or daif&~0x3c0:raise ValueError('explicit DAIF bits9:6 required')
    if arch.config!=lab_profile():raise GXFBoundary('NEED_RETAINED_AP_LAB_PAUTH_PROFILE')
    for name in ('APIA','APIB'):arch._context(STATUS_PC,name)
    return dict(kind='LAB',semantics='pinned-m1n1-nonguarded-own-AP-EL1-request-only',
        current_world='XNU',guarded=False,current_el=1,spsel=1,daif=daif,
        CPU=observed_cpu(bus,arch),PAuth_profile=arch.config['label'],
        mapping='own ANE StrictImage and explicit RAM storage; hardware MMU inputs absent',
        destination=None)


class TopologyGXF:
    def __init__(self,previous,frame,context=None,state=None):
        self.previous,self.frame=previous,frame
        self.context=copy.deepcopy(context)
        self.state=copy.deepcopy(state) if state is not None else dict(
            current_world=None if context is None else context['current_world'],
            status_reads=[],pending_request=None,transition_committed=False,
            stop=None,worlds=dict(XNU=None,SPTM=None,CL4=None))

    def __getattr__(self,name):return getattr(self.previous,name)

    def stop(self,pc,reason):
        self.state['stop']=dict(pc=hex(pc),reason=reason)
        raise GXFBoundary(reason)

    def validate(self,pc):
        c=self.context
        if c is None:self.stop(pc,'NEED_EXPLICIT_OWN_AP_GXF_WORLD_CONTEXT')
        if (c.get('kind')!='LAB'or c.get('semantics')!='pinned-m1n1-nonguarded-own-AP-EL1-request-only'
            or c.get('current_world')!='XNU'or c.get('guarded')is not False
            or c.get('current_el')!=1 or c.get('spsel')!=1
            or type(c.get('daif'))is not int or c['daif']&~0x3c0
            or c.get('destination')is not None):self.stop(pc,'NEED_BOUND_LAB_NONGUARDED_AP_CONTRACT')
        if self.previous.config!=lab_profile()or c['PAuth_profile']!=self.previous.config['label']:
            self.stop(pc,'NEED_SAME_RETAINED_AP_PAUTH_CONTEXT')
        for name in ('APIA','APIB'):self.previous._context(pc,name)
        if c['CPU']!=observed_cpu(self.bus,self.previous):self.stop(pc,'AP_GXF_CPU_IDENTITY_CHANGED')
        if not STACK<=self.frame.sp<=STACK+STACK_SIZE or self.frame.sp%16:
            self.stop(pc,'NEED_RETAINED_ALIGNED_OWN_AP_SP_EL1_STORAGE')
        return c

    def request(self,pc,word):
        c=self.validate(pc);f=self.frame
        if self.state['pending_request']is not None:
            if self.state['pending_request']['full_source_frame']!=frame_json(f):
                self.stop(pc,'PENDING_GENTER_SOURCE_FRAME_CHANGED')
            self.stop(pc,'NEED_SAME_DOMAIN_SPTM_GXF_VECTOR_EXCEPTION_BANK_AND_MMU_CONTEXT')
        if f.pc!=GENTER_PC or f.x[16]!=14 or f.x[0]>0xffffffff:
            self.stop(pc,'NEED_ACTUAL_SINGLE_CPU_REGISTER_GENTER_FRAME')
        base,key=self.previous._context(pc,'APIB')
        caller,matched=authenticate48(f.x[30],f.sp,key['lo'],key['hi'],
            algorithm=base['algorithm'],version=base['version'])
        if not matched or caller!=CALLER_RETURN:self.stop(pc,'CPU_REGISTER_CALLER_PAC_BINDING_FAILED')
        physical=(int(f.nzcv)<<28)|c['daif']|5
        virtual=(physical&~15)|9
        # Pinned hv_gxf_genter prepares these values, then requires the real
        # destination SP/world/MMU/GXF vector. None is committed in this model.
        request=dict(kind='pending-sptm-register-cpu',instruction_pc=hex(pc),word=hex(word),
            dispatch_selector=14,requested_cpu_phys_id=int(f.x[0]),
            argument_registers=[hex(v)for v in f.x[:8]],full_source_frame=frame_json(f),
            source_world='XNU',from_guarded=False,source_cpu=c['CPU'],
            source_SP_EL1=hex(f.sp),source_SP_EL0=None,
            physical_pstate=hex(physical),link_virtual_pstate=hex(virtual),
            saved_exception_return_pc=hex(pc+4),genter_immediate=0,
            proposed_ESR_GL1='0xfe010000',proposed_ASPSR_operation='clear guarded bit0; other bits require destination bank',
            actual_wrapper_return=dict(signed_lr=hex(f.x[30]),modifier=hex(f.sp),
                authenticated_caller=hex(caller),key_scope=key['scope']),
            return_protocol=dict(monitor_return_pc=hex(pc+4),
                following_preemption_enable=hex(B+0x7fc5398),final_RETAB=hex(B+0xa8c8cf4),
                topology_continuation=hex(CALLER_RETURN),monitor_result=None),
            shared_mmu_role='pinned m1n1 XNU/SPTM both mmu_el20; distinct exception/SP banks',
            missing_target_context=list(MISSING_TARGET),architecture_transition_committed=False)
        self.state['pending_request']=request
        self.state['worlds']['XNU']=dict(SP_EL1=hex(f.sp),SP_EL0=None,
            physical_pstate=hex(physical),TPIDR_EL1=hex(self.provider.registers['tpidr_el1']),
            PAuth_profile=base['label'],mapping=c['mapping'])
        self.stop(pc,'NEED_SAME_DOMAIN_SPTM_GXF_VECTOR_EXCEPTION_BANK_AND_MMU_CONTEXT')

    def operation(self,pc,word,a,b):
        if pc not in (STATUS_PC,GENTER_PC):return self.previous.operation(pc,word,a,b)
        expected=STATUS_WORD if pc==STATUS_PC else GENTER_WORD
        if word!=expected or self.bus.code.get(pc)!=word.to_bytes(4,'little'):
            self.stop(pc,'NEED_EXACT_CPU_REGISTRATION_ARCHITECTURE_WORD')
        if pc==GENTER_PC:return self.request(pc,word)
        c=self.validate(pc)
        value=int(c['guarded'])
        self.state['status_reads'].append(dict(pc=hex(pc),word=hex(word),value=value,
            source='explicit caller-selected LAB XNU world; pinned sprr_guarded predicate'))
        self.state['stop']=None
        return value

    def report(self):
        result=self.previous.report()
        result['topology_gxf']=dict(context=self.context,state=self.state)
        return result


def prepare_gxf(kernel,payload,artifact_root,source_checkpoint,target_maps,*,lab_ap_nonguarded=False,lab_daif=None):
    saved,bus,abi,old,maps,image,fixture=prepare_topology(kernel,payload,artifact_root,source_checkpoint,target_maps)
    frame=load_frame(abi,saved);frame.error=frame.detail=0
    retained=saved['architecture'].get('topology_gxf')
    if retained:
        if lab_ap_nonguarded or lab_daif is not None:raise ValueError('retained architecture context must not be replaced')
        context,state=retained['context'],retained['state']
    else:
        if frame.pc!=STATUS_PC:raise ValueError('saved own-ANE GXF_STATUS stop required')
        if lab_ap_nonguarded:
            if lab_daif is None:raise ValueError('LAB choice also requires explicit --lab-daif')
            context=lab_context(bus,old,daif=lab_daif)
        else:
            if lab_daif is not None:raise ValueError('--lab-daif requires --lab-ap-nonguarded')
            context=None
        state=None
    arch=TopologyGXF(old,frame,context,state)
    return saved,bus,abi,arch,maps,image,frame


def run(kernel,payload,artifact_root,source_checkpoint,target_maps,output,lab_ap_nonguarded=False,lab_daif=None):
    saved,bus,abi,arch,maps,image,frame=prepare_gxf(kernel,payload,artifact_root,source_checkpoint,target_maps,
        lab_ap_nonguarded=lab_ap_nonguarded,lab_daif=lab_daif)
    output.mkdir(parents=True,exist_ok=False)
    initial=frame_json(frame);first=len(bus.accesses)
    # Native keeps a private C Machine until a stop. Export the complete Frame
    # at this actual instruction boundary before calling the GENTER service;
    # a callback during the C loop must not inspect its stale outer Frame.
    result=run_maps(bus,arch,frame,abi,maps,boundary=GENTER_PC)
    if not frame.error and frame.pc==GENTER_PC:
        try:arch.operation(GENTER_PC,GENTER_WORD,0,0)
        except GXFBoundary:
            frame.error,frame.detail=3,GENTER_WORD
            result=dict(stop='bound-GENTER-architecture-service',pc=hex(frame.pc),
                        reason=arch.state['stop']['reason'])
    stage=dict(initial_frame=initial,final_frame=frame_json(frame),result=result,
               access_begin=first,access_end=len(bus.accesses))
    cp=worker.checkpoint(frame,arch.provider,bus)
    cp['architecture']=dict(arch.report(),ap_thread=dict(
        registers={k:hex(v)for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests,publications=arch.provider.publications))
    cp['initializer']=dict(saved['initializer'],topology_gxf=dict(
        source_checkpoint=os.path.relpath(source_checkpoint,output),stage=stage,
        topology_returned=False,ANE_allocator_resumed=False))
    with gzip.open(output/'checkpoint.json.gz','wt')as f:json.dump(cp,f,separators=(',',':'))
    with gzip.open(output/'effects.json.gz','wt')as f:json.dump(dict(accesses=bus.accesses,events=bus.events),f,separators=(',',':'))
    report=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),
        status_reads=arch.state['status_reads'],pending_request=arch.state['pending_request'],
        stop=arch.state['stop'],current_world=arch.state['current_world'],
        architecture_transition_committed=arch.state['transition_committed'],
        SPTM_registration_completed=False,topology_returned=False,ANE_allocator_resumed=False)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items()if k!='pending_request'}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','output'):p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    p.add_argument('--lab-ap-nonguarded',action='store_true')
    p.add_argument('--lab-daif',type=lambda v:int(v,0))
    run(**vars(p.parse_args()))
