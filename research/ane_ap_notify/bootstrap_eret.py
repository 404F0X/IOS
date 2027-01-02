"""Resume the same-Bus native TASKTERMINATOR context using the existing ERET rule."""
from __future__ import annotations
import argparse,ctypes as C,os,shutil,subprocess,sys,types
from pathlib import Path
import bootstrap_scheduler as parent
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ane_worker.machine import WorkerState

pool,clock,client=parent.pool,parent.clock,parent.client
PROFILE='armv8.0-aarch64-el1t-no-routing'


class Architecture(parent.Architecture):
    # Reuse the exact accepted implementation, with this Bus's actual inputs.
    eret=WorkerState.eret
    enter_svc=WorkerState.enter_svc
    capture_active_sp=WorkerState.capture_active_sp
    def __init__(self):
        super().__init__();self.current_el=1;self.spsel=1;self.profile=PROFILE
        self.sp_el1=None;self.vbar_el1=None;self.esr_el1=None;self.far_el1=None
    @property
    def sp_el0(self):return self.native_registers['sp_el0']
    @sp_el0.setter
    def sp_el0(self,value):self.native_registers['sp_el0']=int(value)
    @property
    def elr_el1(self):return self.native_registers['elr_el1']
    @elr_el1.setter
    def elr_el1(self,value):self.native_registers['elr_el1']=int(value)
    @property
    def spsr_el1(self):return self.native_registers['spsr_el1']
    @spsr_el1.setter
    def spsr_el1(self,value):self.native_registers['spsr_el1']=int(value)
    def state(self):
        return dict(super().state(),exception_profile=dict(current_el=self.current_el,spsel=self.spsel,
            profile=self.profile,sp_el1=self.sp_el1,vbar_el1=self.vbar_el1,esr_el1=self.esr_el1,far_el1=self.far_el1))
    def load(self,state):
        super().load(state)
        for name,value in state.get('exception_profile',{}).items():setattr(self,name,value)
    def operation(self,pc,word,a,b):
        if(pc,word)in((0x9B3A0,0xD5384248),(0x94754,0xD5384248)):return self.current_el<<2
        if(pc,word)==(0x94760,0xD5384208):return self.spsel
        return super().operation(pc,word,a,b)


class Continuation:
    stage=parent.Continuation.stage
    sources=parent.Continuation.sources
    admit=clock.Continuation.admit
    def __init__(self,args):
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[];self.out.mkdir(parents=True,exist_ok=True)
        self.saved,self.bus,previous,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.abi=pool.load_abi(args.artifact_root);self.arch=Architecture();self.arch.load(previous.state())
        self.arch.sp_el1=int(self.pending.sp)
        self.raw=args.payload.read_bytes();self.image=pool.macho(self.raw)
        self.source=pool.read(args.parent/'source.json');self.words=self.source['words']
        self.code={int(w[0],16):bytes.fromhex(w[1])for w in self.words};self.bus.code=self.code
        (self.out/'map').mkdir(exist_ok=True)
        for name in('map.c','map.h','map.so','lifted.inc','source-receipt.json'):
            shutil.copy2(args.parent/self.source['native_map_directory']/name,self.out/'map'/name)
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.protected={a:bytes(self.bus.bytes[a+j]for j in range(0x10000))for a in(0x7D200000,0x7D500000)}
        self.factory=self.saved['check']['suspended_factory_frame']
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],
            parent_checkpoint=str(args.parent/'checkpoint.json'),ancestor_guest_replay=0,
            eret_implementation='research/ane_worker/machine.py:WorkerState.eret',
            operation_rules='research/ane_thread_switch/machine.py and existing clock/selector exact rules',
            profile_source='explicit inherited software selector EL1h/SPSEL1; new bounded no-routing profile, not native CPU discovery',
            native_register_source='actual prior selector MSR and92c90 context restore on this same Bus; no CPU/RAM fixture loaded'))
        self.snapshot('native-eret-boundary',self.pending)

    def region(self,address,size):return bytes(self.bus.bytes[address+j]for j in range(size))

    def snapshot(self,name,f,**extra):
        pool.write(self.out/(name+'.json.gz'),dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),
            architecture=self.arch.state(),ram_overlay=pool.pack_overlay({},self.bus.bytes),**extra))

    def execute_eret(self):
        f=self.pending;word=int.from_bytes(pool.read_va(self.raw,self.image['segments'],f.pc,4),'little')
        assert(f.pc,f.error,word)==(0x92D60,2,0xD69F03E0)
        registers=list(f.x);simd=bytes(f.q);ram=dict(self.bus.bytes)
        before=self.arch.state();initial=pool.frame_json(f)
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(self.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
        reference=C.CDLL(str((self.out/'reference.so').resolve())).bootstrap_eret_reference
        reference.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint32,C.POINTER(C.c_uint64)];reference.restype=C.c_int
        expected=(C.c_uint64*4)()
        assert reference(self.arch.spsr_el1,self.arch.elr_el1,self.arch.sp_el0,self.arch.current_el,self.arch.spsel,expected)
        event=self.arch.eret(f,word);f.error=f.detail=0
        assert[f.pc,f.sp,self.arch.daif,f.nzcv]==list(expected)
        assert list(f.x)==registers and bytes(f.q)==simd and self.bus.bytes==ram
        assert(self.arch.current_el,self.arch.spsel,self.arch.daif)==(1,0,0)
        self.snapshot('actual-eret-to-constructor-produced-context',f,initial_frame=initial,architecture_before=before,
            implementation='WorkerState.eret, unmodified',independent_C=True,event=event)
        return f,event

    def save(self,f,event,**extra):
        self.arch.capture_active_sp(f)
        for address,data in self.protected.items():assert self.region(address,len(data))==data
        check=dict(status='PASS_REAL_ERET_AND_TASKTERMINATOR_CONTINUATION',
            new_original_instructions=sum(r['instructions']for r in self.rows),new_architectural_ERET=1,
            ancestor_guest_replay=0,allocation_return_services=0,free_return_services=0,base_return_services=0,
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),eret=event,
            independent_C_ERET=True,config_and_suspended_factory_stacks_preserved=True,
            selector_component_upstream_ABI='native IRQ delivery and old bootstrap context save still absent',
            inputs=self.inputs,stages=self.rows,suspended_factory_frame=self.factory,**extra)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='SAME_BUS_REAL_ERET_TASKTERMINATOR',frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),architecture=self.arch.state(),check=check))
        return check


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    completed=args.output/'checks.json'
    if completed.exists()and pool.read(completed).get('SVC_entered')is False:return pool.read(completed)
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual selected constructor-produced ELR/SPSR/SP and GPR/SIMD can run TASKTERMINATOR through the accepted exact EL1h-to-EL1t ERET rule',
        implementation='reuse WorkerState.eret code only; independent C profile/arithmetic check, original-word Unicorn for subsequent native instructions',
        architecture_input='explicit inherited LAB EL1h/SPSEL1 selector context; bounded armv8.0-aarch64-el1t-no-routing profile; all return fields were actually restored on this Bus',
        unknown='VBAR/ESR/FAR/MDSCR and other unproduced registers remain absent; no hardware exception or old bootstrap context save supplied',
        expected='TASKTERMINATOR trampoline/entry/TLS/wait reaches genuine next scheduling/SVC/queue dependency; no wait return or context switch to factory synthesized'))
    b=Continuation(args);f,event=b.execute_eret()
    f=b.stage('real-TASKTERMINATOR-after-eret',f,0x3D2B4)
    f=b.sources(f,0x3D2B4,'TASKTERMINATOR')
    extra=dict(current_thread=hex(pool.value(b.bus,0xD9E28)),current_state=pool.value(b.bus,0xD92C8+0x2A,1),
        ready_count=pool.value(b.bus,parent.COUNT,4),ready_mask=hex(pool.value(b.bus,parent.MASK)),
        full_factory_returned=not f.error and f.pc==0x3D2B4)
    if f.pc==0x9B764:
        b.arch.capture_active_sp(f)
        b.snapshot('native-SVC-boundary',f)
        try:b.arch.enter_svc(f,0xD4000001)
        except ValueError as error:
            extra['remaining_dependency']=str(error);extra['SVC_entered']=False
        else:raise AssertionError('new SVC must not silently use absent native exception inputs')
    return b.save(f,event,**extra)


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');abi=pool.load_abi(artifact_root)
    bus=pool.WorkerMemory(payload.read_bytes());bus.bytes=client.unpack(saved['ram_overlay']);bus.storage_admissions=[]
    source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    clock.install_object_boundary(bus);arch=Architecture();arch.load(saved['architecture'])
    f=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,directory/source.get('native_map_directory','map')/'map.so')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-bootstrap-scheduler'),('output','../../ane-bootstrap-eret')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    check=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in check.items()if k not in('stages','suspended_factory_frame')},indent=2))
