"""Run the actual worker context, startup signal and gate wait on the same Bus."""
from __future__ import annotations
import argparse,ctypes as C,os,shutil,subprocess
from pathlib import Path
import bootstrap_svc as parent

pool,clock,client=parent.pool,parent.clock,parent.client
BOOTSTRAP,TERMINATOR,WORKER=0x7C300000,0xD92C8,0xD89D0
HEADS,MASK,COUNT=0x50A5B8,0x50A5A8,0x50A5B0


class Continuation:
    stage=parent.Continuation.stage;sources=parent.Continuation.sources
    admit=clock.Continuation.admit;region=parent.Continuation.region;snapshot=parent.Continuation.snapshot
    def __init__(self,args):
        self.args=args;self.out=args.output;self.out.mkdir(parents=True,exist_ok=True);self.rows=[];self.inputs=[]
        self.saved,self.bus,self.arch,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.abi=pool.load_abi(args.artifact_root);self.raw=args.payload.read_bytes();self.image=pool.macho(self.raw)
        self.source=pool.read(args.parent/'source.json');self.words=self.source['words']
        self.code={int(w[0],16):bytes.fromhex(w[1])for w in self.words};self.bus.code=self.code
        self.protected={a:self.region(a,0x10000)for a in(0x7D200000,0x7D500000)}
        self.factory=self.saved['check']['suspended_factory_frame'];self.snapshot('native-worker-ERET-boundary',self.pending)
        (self.out/'map').mkdir(exist_ok=True)
        for name in('map.c','map.h','map.so','lifted.inc','source-receipt.json'):shutil.copy2(args.parent/'map'/name,self.out/'map'/name)
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],ancestor_guest_replay=0,
            parent_checkpoint=str(args.parent/'checkpoint.json'),eret='existing arch.eret / WorkerState.eret, same-Bus native worker inputs',
            upstream_ABI='VBAR initializer block and first selector component; fullnative IRQ/old bootstrap context save remain absent',
            target_before_check='stage writes complete -target.json.gz before original-word or C checking; restarts consume cached target'))
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(self.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
        self.model=C.CDLL(str((self.out/'reference.so').resolve()))
        self.threads=(C.c_uint64*3)(BOOTSTRAP,TERMINATOR,WORKER)
        self.heads=(C.c_ubyte*0x400).from_buffer_copy(self.region(HEADS,0x400))
        self.nodes=(C.c_ubyte*48).from_buffer_copy(b''.join(self.region(t,16)for t in self.threads))
        self.states=(C.c_ubyte*3)(*[pool.value(self.bus,t+0x2A,1)for t in self.threads])
        self.priorities=bytes(pool.value(self.bus,t+0x28,1)for t in self.threads)
        self.mask=C.c_uint64(pool.value(self.bus,MASK));self.count=C.c_uint32(pool.value(self.bus,COUNT,4))

    def eret(self):
        f=self.pending;word=int.from_bytes(pool.read_va(self.raw,self.image['segments'],f.pc,4),'little')
        assert(f.pc,f.error,word)==(0x92D60,2,0xD69F03E0)
        initial=pool.frame_json(f);before=self.arch.state();ram=dict(self.bus.bytes)
        reference=self.model.bootstrap_worker_eret;reference.restype=C.c_int
        reference.argtypes=[C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint32,C.c_uint32,C.POINTER(C.c_uint64)]
        expected=(C.c_uint64*4)()
        assert reference(self.arch.spsr_el1,self.arch.elr_el1,self.arch.sp_el0,self.arch.current_el,self.arch.spsel,expected)
        event=self.arch.eret(f,word);f.error=f.detail=0
        assert[f.pc,f.sp,self.arch.daif,f.nzcv]==list(expected)
        assert initial['x']==pool.frame_json(f)['x']and initial['q']==bytes(f.q).hex()and self.bus.bytes==ram
        self.snapshot('actual-worker-ERET',f,initial_frame=initial,architecture_before=before,event=event,independent_C=True)
        return f,event

    def ready_change(self,index,insert):
        reference=self.model.bootstrap_worker_ready_change;reference.restype=C.c_int
        reference.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint,C.c_int,
            C.POINTER(C.c_uint64),C.POINTER(C.c_uint32)]
        assert reference(self.heads,self.nodes,self.threads,self.priorities,self.states,index,insert,C.byref(self.mask),C.byref(self.count))
        assert bytes(self.heads)==self.region(HEADS,0x400)
        assert bytes(self.nodes)==b''.join(self.region(t,16)for t in self.threads)
        assert bytes(self.states)==bytes(pool.value(self.bus,t+0x2A,1)for t in self.threads)
        assert(self.mask.value,self.count.value)==(pool.value(self.bus,MASK),pool.value(self.bus,COUNT,4))

    def save(self,f,**extra):
        self.arch.capture_active_sp(f)
        for address,data in self.protected.items():assert self.region(address,len(data))==data
        check=dict(status='PASS_REAL_WORKER_STARTUP_SIGNAL_AND_GATE_WAIT',
            new_original_instructions=sum(r['instructions']for r in self.rows),new_architectural_ERET=1,
            ancestor_guest_replay=0,allocation_return_services=0,free_return_services=0,base_return_services=0,
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
            inputs=self.inputs,stages=self.rows,suspended_factory_frame=self.factory,
            config_and_suspended_factory_stacks_preserved=True,full_factory_returned=False,**extra)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='SAME_BUS_REAL_WORKER_SIGNAL_WAIT',frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),architecture=self.arch.state(),check=check))
        return check


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    completed=args.output/'checks.json'
    if completed.exists()and pool.read(completed).get('missing_bootstrap_native_context'):return pool.read(completed)
    pool.write(args.output/'experiment.json',dict(
        hypothesis='actual ERET/trampoline/wrapper/23c84 resolves its real owner slot, signals creator startup gate, then waits on the unreleased worker gate; full SVC can expose the original finite bootstrap context gap',
        inputs='same-Bus native worker ELR/SPSR/SP/GPR/SIMD; no new CPU samples, no wait returns or fabricated factory context',
        expected='startup signal:bootstrap state3->0/ready count1->2; worker gate wait:worker state0->3/ready count2->1; next selected bootstrap+48 remains0',
        evidence='save full native-target before checker; independent C ERet and complete64-head/3-node/state transitions; original config/factory live stacks preserved'))
    b=Continuation(args);f,event=b.eret()
    f=b.stage('real-worker-trampoline-entry-and-startup-acknowledgement',f,0x23CD4)
    f=b.sources(f,0x23CD4,'worker-startup')
    if f.error:return b.save(f,eret=event)
    b.ready_change(0,1)
    manager=int(f.x[19]);startup=pool.value(b.bus,manager+0x78);gate=pool.value(b.bus,manager+0x80)
    assert pool.value(b.bus,BOOTSTRAP+0x18)==0 and pool.value(b.bus,startup)==0
    b.snapshot('native-startup-acknowledged',f,manager=hex(manager),startup_event=hex(startup),worker_gate=hex(gate),
        independent_C_full64_heads3_nodes_and_states=True)
    f=b.stage('real-worker-gate-wait-to-SVC',f,0x3D2B4)
    f=b.sources(f,0x3D2B4,'worker-gate-wait')
    if(f.pc,f.error)!=(0x9B764,2):return b.save(f,eret=event,manager=hex(manager))
    b.ready_change(2,0)
    assert pool.value(b.bus,gate)==WORKER and pool.value(b.bus,WORKER+0x18)
    b.arch.capture_active_sp(f);b.snapshot('native-worker-gate-SVC',f,
        independent_C_full64_heads3_nodes_and_states=True)
    svc_before=pool.frame_json(f);ram=dict(b.bus.bytes)
    saved_flags=(b.arch.cpacr_el1,b.arch.fpsr,b.arch.fpcr)
    svc=b.arch.enter_svc(f,0xD4000001);f.error=f.detail=0
    b.snapshot('actual-worker-gate-SVC-delivery',f,event=svc)
    # Stop immediately after the actual selector loads the ready bootstrap's
    # missing context, before it publishes a current thread with no CPU state.
    f=b.stage('real-worker-vector-save-to-selected-bootstrap-context-load',f,0x94878)
    f=b.sources(f,0x94878,'worker-gate-vector')
    extra=dict(eret=event,worker_SVC=svc,manager=hex(manager),startup_event=hex(startup),worker_gate=hex(gate),
        startup_acknowledged=True,worker_gate_waiting=True,independent_C_ready_transitions=True)
    if not f.error and f.pc==0x94878:
        assert f.x[10]==BOOTSTRAP and f.x[21]==0 and pool.value(b.bus,BOOTSTRAP+0x48)==0
        assert pool.value(b.bus,0xD9E28)==WORKER
        context=pool.value(b.bus,WORKER+0x48)
        expected=(C.c_ubyte*0x348).from_buffer_copy(bytes(ram[context+j]for j in range(0x348)))
        gpr=(C.c_uint64*31)(*[int(v,16)for v in svc_before['x']]);q=bytes.fromhex(svc_before['q'])
        reference=b.model.bootstrap_svc_context;reference.restype=None
        reference.argtypes=[C.c_void_p]*3+[C.c_uint64]*6
        reference(expected,gpr,q,int(svc_before['sp'],16),int(svc['elr_el1'],16),int(svc['spsr_el1'],16),*saved_flags)
        assert bytes(expected)==b.region(context,0x348)
        b.snapshot('native-ready-bootstrap-missing-context',f,missing_field='7c300048=0',context_load_PC='94874')
        extra.update(missing_bootstrap_native_context=True,independent_C_full348B_worker_context=True,
            selected_ready_thread=hex(BOOTSTRAP),selected_context='0x0',current_thread_not_republished=hex(WORKER),
            context_load_retry_PC='0x94874',
            remaining_dependency='ready finite bootstrap has native context+48=0 at real94874 LDR; supply actual context producer/save lifecycle before current publication; original factory Frame remains suspended')
    return b.save(f,**extra)


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');abi=pool.load_abi(artifact_root)
    bus=pool.WorkerMemory(payload.read_bytes());bus.bytes=client.unpack(saved['ram_overlay']);bus.storage_admissions=[]
    source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    clock.install_object_boundary(bus);arch=parent.Architecture();arch.load(saved['architecture'])
    f=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,directory/'map/map.so')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-bootstrap-svc'),('output','../../ane-bootstrap-worker')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    check=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in check.items()if k not in('stages','suspended_factory_frame')},indent=2))
