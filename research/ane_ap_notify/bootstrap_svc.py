"""Produce VBAR with target code, then execute same-Bus SVC/vector/context save."""
from __future__ import annotations
import argparse,ctypes as C,inspect,os,subprocess,textwrap,types
from pathlib import Path
import bootstrap_eret as parent
from ane_exception.architecture import EL1State

pool,clock,client=parent.pool,parent.clock,parent.client
STACK=0x7D900000
EXTRA=((0x92C90,0x92D60),(0xA4A98,0xA4EA8),(0xA4EBC,0xA5028),
       (0x949FC,0x94A0C),(0x92800,0x9284C),(0x92BCC,0x92C90))
OPERATIONS={
    (0x94A04,0xD518C008):'vbar_el1',(0x94A08,0xD50344FF):'abort-mask-clear',
    (0x92808,0xD5385201):'read-esr_el1',(0x92810,0xD53BD060):'read-tpidrro_el0',
    (0x92844,0xD5384103):'read-sp_el0',(0x92C0C,0xD5384025):'read-elr_el1',
    (0x92C10,0xD5384003):'read-spsr_el1',(0x92C18,0xD5381046):'read-cpacr_el1',
    (0x92C20,0xD53B4423):'read-fpsr',(0x92C24,0xD53B4405):'read-fpcr'}


# The existing SVC state transition is unchanged. Only its receipt formatter
# accepts a preserved unknown FAR, instead of assuming a fixture's FAR=0.
svc_source=textwrap.dedent(inspect.getsource(EL1State.enter_svc))
assert 'far_el1=hex(self.far_el1)'in svc_source
svc_source=svc_source.replace('far_el1=hex(self.far_el1)',
    'far_el1=None if self.far_el1 is None else hex(self.far_el1)')
svc_namespace={};exec(compile(svc_source,__file__+':existing-SVC-unknown-FAR-receipt','exec'),svc_namespace)


def native_property(name):
    return property(lambda self:self.native_registers[name],lambda self,value:self.native_registers.__setitem__(name,int(value)))


class Architecture(parent.Architecture):
    enter_svc=svc_namespace['enter_svc'];pstate=EL1State.pstate
    tpidrro_el0=native_property('tpidrro_el0');cpacr_el1=native_property('cpacr_el1')
    fpsr=native_property('fpsr');fpcr=native_property('fpcr')
    def __init__(self):super().__init__();self.operations=[]
    def state(self):return dict(super().state(),exception_operations=list(self.operations))
    def load(self,state):super().load(state);self.operations=list(state.get('exception_operations',[]))
    def operation(self,pc,word,a,b):
        if(pc,word)in OPERATIONS:
            if(pc,word)not in self.system_inputs:raise KeyError(('unadmitted native exception operation',pc,word))
            return EL1State.operation(self,pc,word,a,b)
        return super().operation(pc,word,a,b)


class Continuation:
    stage=parent.Continuation.stage
    admit=clock.Continuation.admit
    region=parent.Continuation.region
    snapshot=parent.Continuation.snapshot
    def __init__(self,args):
        self.args=args;self.out=args.output;self.out.mkdir(parents=True,exist_ok=True);self.rows=[];self.inputs=[]
        self.saved,self.bus,old,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.abi=pool.load_abi(args.artifact_root);self.arch=Architecture();self.arch.load(old.state())
        self.raw=args.payload.read_bytes();self.image=pool.macho(self.raw)
        self.source=pool.read(args.parent/'source.json');self.words=self.source['words']
        self.code={int(w[0],16):bytes.fromhex(w[1])for w in self.words};self.bus.code=self.code
        self.protected={a:self.region(a,0x10000)for a in(0x7D200000,0x7D500000)}
        self.factory=self.saved['check']['suspended_factory_frame'];self.snapshot('native-SVC-missing-VBAR-boundary',self.pending)
        import registry_bootstrap as registry
        builder=types.FunctionType(clock.parent.build.__code__,dict(clock.parent.build.__globals__,
            EXTRA=clock.parent.EXTRA+clock.EXTRA+registry.WINDOWS+EXTRA))
        self.code,self.words,self.raw,self.image=builder(args)
        self.bus.code=self.code;self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],ancestor_guest_replay=0,
            parent_checkpoint=str(args.parent/'checkpoint.json'),VBAR_writer='actual949fc ADR92800;94a04 MSR VBAR_EL1,X8',
            initializer_ABI='independent949fc..94a0c function block on fresh stack; full94920 native startup not executed',
            SVC_implementation='ane_exception.architecture.EL1State.enter_svc; only FAR receipt formatting accepts None; state transition unchanged',
            upstream_selector_ABI='native IRQ delivery and old bootstrap context save remain absent'))
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(self.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
        self.model=C.CDLL(str((self.out/'reference.so').resolve()))

    def sources(self,f,boundary,label):
        while True:
            f=parent.parent.Continuation.sources(self,f,boundary,label)
            key=(int(f.pc),int(f.detail))
            if f.error!=3 or key not in OPERATIONS:return f
            role=OPERATIONS[key]
            self.arch.system_inputs[key]=('native-register-read'if role.startswith('read-')else
                'fiq-native-mask-write'if role=='abort-mask-clear'else'fiq-native-register-write')
            self.inputs.append(dict(pc=hex(f.pc),word=hex(f.detail),role=role,
                source='existing exact EL1State.operation; operand comes from target GPR or this Bus actual SVC/MSR state; no hardware value supplied'))
            pool.write(self.out/'input.json',dict(inputs=self.inputs,architecture=self.arch.state()))
            f=self.stage(label+'-exact-architecture-'+hex(f.pc)[2:],f,boundary)

    def enter_svc(self,f):
        self.arch.capture_active_sp(f)
        initial=pool.frame_json(f);arch_before=self.arch.state();ram=dict(self.bus.bytes)
        self.snapshot('native-SVC-with-produced-VBAR',f)
        reference=self.model.bootstrap_svc_reference
        reference.argtypes=[C.c_uint64]*6+[C.POINTER(C.c_uint64)];reference.restype=None
        expected=(C.c_uint64*6)()
        reference(f.nzcv,self.arch.daif,f.pc,f.sp,self.arch.sp_el1,self.arch.vbar_el1,expected)
        event=self.arch.enter_svc(f,0xD4000001);f.error=f.detail=0
        actual=[self.arch.elr_el1,self.arch.spsr_el1,self.arch.esr_el1,self.arch.sp_el0,f.pc,f.sp]
        assert actual==list(expected)
        assert list(f.x)==[int(v,16)for v in initial['x']]and bytes(f.q).hex()==initial['q']and self.bus.bytes==ram
        assert self.arch.far_el1 is None and(self.arch.current_el,self.arch.spsel,self.arch.daif)==(1,1,0x3C0)
        self.snapshot('actual-SVC-delivery-to-native-vector',f,initial_frame=initial,architecture_before=arch_before,
            independent_C=True,event=event)
        return event,initial,ram

    def check_saved_context(self,initial,ram):
        thread=0xD92C8;context=pool.value(self.bus,thread+0x48)
        seed=(C.c_ubyte*0x348).from_buffer_copy(bytes(ram[context+j]for j in range(0x348)))
        gpr=(C.c_uint64*31)(*[int(v,16)for v in initial['x']]);q=bytes.fromhex(initial['q'])
        call=self.model.bootstrap_svc_context
        call.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p]+[C.c_uint64]*6
        call.restype=None
        call(seed,gpr,q,int(initial['sp'],16),int(initial['pc'],16)+4,
            self.svc_spsr,self.svc_cpacr,self.svc_fpsr,self.svc_fpcr)
        assert bytes(seed)==self.region(context,0x348)
        return hex(context)

    def save(self,f,**extra):
        self.arch.capture_active_sp(f)
        for address,data in self.protected.items():assert self.region(address,len(data))==data
        check=dict(status='PASS_REAL_VBAR_SVC_VECTOR_AND_CONTEXT',new_original_instructions=sum(r['instructions']for r in self.rows),
            new_architectural_SVC=1,ancestor_guest_replay=0,allocation_return_services=0,free_return_services=0,base_return_services=0,
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
            inputs=self.inputs,stages=self.rows,suspended_factory_frame=self.factory,
            config_and_suspended_factory_stacks_preserved=True,unknown_FAR_preserved=self.arch.far_el1 is None,**extra)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='SAME_BUS_NATIVE_VBAR_SVC_VECTOR',frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),architecture=self.arch.state(),check=check))
        return check


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    completed=args.output/'checks.json'
    if completed.exists()and pool.read(completed).get('independent_C_full348B_saved_context'):return pool.read(completed)
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual949fc VBAR producer removes the missing synchronous-vector input; existing SVC semantics can deliver TASKTERMINATOR to native92800 vector, save its real348B context, and select ready worker13',
        initializer_ABI='independent949fc..94a0c block with separate fresh7d900000 stack; fullnative94920/IRQ boot not completed',
        state='same Bus only, all GPR/SIMD/banked return inputs from completed ERET chain; FAR and MDSCR unknown; ESR comes from actual SVC semantics',
        unknown_FAR='existing SVC receipt formatter changed to preserve None, architecture transition unmodified',
        expected='real vector/context-save/scheduler to next strict boundary; no wait return or fabricated old bootstrap context'))
    b=Continuation(args)
    b.admit(STACK,b'\xCC'*0x10000,'separate VBAR initializer software component stack; suspended task/factory/config stacks retained')
    original=pool.frame_json(b.pending);f=pool.restore_frame(b.abi,original)
    f.pc=0x949FC;f.sp=STACK+0xFF00;f.x[30]=STACK+0x10000
    f=b.stage('actual-VBAR-initializer-component',f,0x94A0C)
    f=b.sources(f,0x94A0C,'VBAR-initializer')
    if f.error:return b.save(f,SVC_entered=False)
    assert b.arch.vbar_el1==0x92800
    f=pool.restore_frame(b.abi,original);event,initial,ram=b.enter_svc(f)
    b.svc_spsr=b.arch.spsr_el1;b.svc_cpacr=b.arch.cpacr_el1;b.svc_fpsr=b.arch.fpsr;b.svc_fpcr=b.arch.fpcr
    f=b.stage('real-SVC-vector-context-save-and-scheduler',f,0x3D2B4)
    f=b.sources(f,0x3D2B4,'SVC-vector')
    extra=dict(SVC_entered=True,SVC=event,VBAR_produced_by='949fc->94a04',
        current_thread=hex(pool.value(b.bus,0xD9E28)),ready_count=pool.value(b.bus,parent.parent.COUNT,4),
        ready_mask=hex(pool.value(b.bus,parent.parent.MASK)),full_factory_returned=not f.error and f.pc==0x3D2B4)
    if f.pc==0x92D60:
        extra.update(saved_TASKTERMINATOR_context=b.check_saved_context(initial,ram),independent_C_full348B_saved_context=True,
            remaining_dependency='actual ERET of scheduler-selected native worker context; upstream selector/old-bootstrap-save ABI remains')
    return b.save(f,**extra)


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');abi=pool.load_abi(artifact_root)
    bus=pool.WorkerMemory(payload.read_bytes());bus.bytes=client.unpack(saved['ram_overlay']);bus.storage_admissions=[]
    source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    clock.install_object_boundary(bus);arch=Architecture();arch.load(saved['architecture'])
    f=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,directory/'map/map.so')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-bootstrap-eret'),('output','../../ane-bootstrap-svc'),
        ('base-map','../../ane-target-task/dma-map')]:p.add_argument('--'+name,type=Path,default=Path(default))
    check=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in check.items()if k not in('stages','suspended_factory_frame')},indent=2))
