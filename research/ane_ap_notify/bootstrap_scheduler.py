"""Execute the missing ready producer of the finite bootstrap-thread component."""
from __future__ import annotations
import argparse,ctypes as C,os,shutil,subprocess,types
from pathlib import Path
import registry_bootstrap as parent

pool,clock,client=parent.pool,parent.clock,parent.client
THREAD,STACK=parent.THREAD,0x7D800000
HEADS,MASK,COUNT=0x50A5B8,0x50A5A8,0x50A5B0
ANCESTOR='clock/factory-bound-original-9ba40.json.gz'
NATIVE_OPERATIONS={
    (0xA4E40,0xD53B4228):'daif-read',(0xA4E24,0xD53B4228):'daif-read',
    (0xA4E44,0xD50341DF):'fiq-mask',(0xA4E84,0xD50341DF):'fiq-mask',(0xA4E30,0xD50341FF):'fiq-unmask',
    (0x94818,0xD50344FF):'clear-abort-mask',
    (0x948AC,0xD51BD075):'tpidrro_el0',(0x948BC,0xD518D028):'contextidr_el1',
    (0x92C90,0xD53BD061):'read-tpidrro_el0',(0x92CA4,0xD5181042):'cpacr_el1',
    (0x92CF0,0xD51B4403):'fpcr',(0x92CF4,0xD51B4422):'fpsr',
    (0x92D00,0xD5184025):'elr_el1',(0x92D04,0xD5184003):'spsr_el1',
    (0x92D14,0xD5184102):'sp_el0'}


class Architecture(clock.Architecture):
    def __init__(self):super().__init__();self.native_registers={}
    def state(self):
        state=super().state()
        if self.native_registers:state['native_registers']=dict(self.native_registers)
        return state
    def load(self,state):super().load(state);self.native_registers=dict(state.get('native_registers',{}))
    def operation(self,pc,word,a,b):
        key=(pc,word)
        if key in NATIVE_OPERATIONS:
            if key not in self.system_inputs:raise KeyError(('undeclared native architecture operation',key))
            role=NATIVE_OPERATIONS[key]
            if role=='daif-read':return self.daif
            if role=='fiq-mask':self.daif|=0x40;return 0
            if role=='fiq-unmask':self.daif&=~0x40;return 0
            if role=='clear-abort-mask':self.daif&=~0x100;return 0
            if role=='read-tpidrro_el0':return self.native_registers['tpidrro_el0']
            self.native_registers[role]=int(a);return 0
        return super().operation(pc,word,a,b)


class OracleSource(parent.OracleSource):
    @staticmethod
    def getsource(function):
        source=parent.OracleSource.getsource(function)
        if function is pool.oracle:
            old='value=arch.operation(pc,word,0,0)'
            new="value=arch.operation(pc,word,machine.reg_read(getattr(A,'UC_ARM64_REG_X'+str(word&31))) if arch.system_inputs.get((pc,word))=='fiq-native-register-write' else 0,0)"
            marker='    source=inspect.getsource(original_check)'
            source=source.replace(marker,"    dc_hook=globals()['dc_hook'].replace("+repr(old)+','+repr(new)+')\n'+marker)
        return source


original=types.FunctionType(parent.original.__code__,dict(parent.original.__globals__,OracleSource=OracleSource))


class Continuation:
    stage=types.FunctionType(clock.Continuation.stage.__code__,dict(clock.Continuation.stage.__globals__,original=original))
    admit=clock.Continuation.admit

    def __init__(self,args):
        self.args=args;self.out=args.output;self.out.mkdir(parents=True,exist_ok=True)
        self.rows=[];self.inputs=[];self.abi=pool.load_abi(args.artifact_root)
        saved,self.bus,self.arch,self.pending,_=parent.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        self.source=pool.read(args.parent/'clock/source.json')
        self.raw=args.payload.read_bytes();self.image=pool.macho(self.raw)
        self.words=self.source['words'];self.code={int(w[0],16):bytes.fromhex(w[1])for w in self.words}
        pool.write(self.out/'native-incomplete-bootstrap-wait.json.gz',dict(
            source_checkpoint=str(args.parent/'checkpoint.json'),frame=pool.frame_json(self.pending),
            error=int(self.pending.error),detail=hex(self.pending.detail),architecture=self.arch.state(),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),guest_replay=0))
        # Ordered ancestor of this exact Bus, before the wait's partial unlink.
        ancestor=pool.read(args.parent/ANCESTOR)
        assert(ancestor['frame']['pc'],ancestor['error'])==('0x9ab1c',2)
        self.bus.bytes=client.unpack(ancestor['ram_overlay']);self.arch.load(ancestor['architecture_after'])
        architecture=Architecture();architecture.load(self.arch.state());self.arch=architecture
        self.pending=pool.restore_frame(self.abi,ancestor['frame'],ancestor['error'],int(ancestor['detail'],16))
        self.bus.code=self.code
        source_map=args.parent/'clock'/self.source['native_map_directory']
        (self.out/'map').mkdir(exist_ok=True)
        for name in('map.c','map.h','map.so','lifted.inc','source-receipt.json'):shutil.copy2(source_map/name,self.out/'map'/name)
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.factory=pool.frame_json(self.pending)
        self.stacks={a:bytes(self.bus.bytes[a+j]for j in range(0x10000))for a in(0x7D200000,0x7D500000)}
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],
            parent=str(args.parent),ordered_ancestor=ANCESTOR,ancestor_guest_replay=0,
            native_order='9b3dc->9b5f4 ready heads;9b468 registry;9b530..540 ready enqueue;9b584 first current',
            component_ABI='finite bootstrap record already cleared/registered/current; execute its omitted post-registry ready stage before factory waits; priority read from its existing+28 field, not a native startup-priority claim',
            allocation_return_services=0,free_return_services=0,base_return_services=0))

    def sources(self,f,boundary,label):
        while True:
            f=clock.Continuation.sources(self,f,boundary,label)
            key=(int(f.pc),int(f.detail))
            if f.error!=3 or key not in NATIVE_OPERATIONS:return f
            role=NATIVE_OPERATIONS[key]
            self.arch.system_inputs[key]=('daif'if role=='daif-read'else role if role in('fiq-mask','fiq-unmask')else
                'native-register-read'if role.startswith('read-')else
                'fiq-native-mask-write'if role=='clear-abort-mask'else'fiq-native-register-write')
            self.inputs.append(dict(pc=hex(f.pc),word=hex(f.detail),role=role,
                source='exact ane_thread_switch.machine.SwitchState/EL1State operation rule; target-produced GPR operand or earlier target MSR result, no device sample or foreign CPU state'))
            pool.write(self.out/'input.json',dict(inputs=self.inputs,architecture=self.arch.state()))
            f=self.stage(label+'-target-system-operation-'+hex(f.pc)[2:],f,boundary)

    def bind_restore(self):
        extra=((0x92C90,0x92D60),(0xA4A98,0xA4EA8),(0xA4EBC,0xA5028))
        if all(a in self.code for lo,hi in extra for a in range(lo,hi,4)):return
        builder=types.FunctionType(clock.parent.build.__code__,dict(clock.parent.build.__globals__,
            EXTRA=clock.parent.EXTRA+clock.EXTRA+parent.WINDOWS+extra))
        options=argparse.Namespace(**dict(vars(self.args),output=self.out/'restore-build'))
        self.code,self.words,self.raw,self.image=builder(options)
        self.bus.code=self.code;self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'restore-build/map/map.so')
        source=pool.read(self.out/'source.json');source.update(words=self.words,native_map_directory='restore-build/map')
        pool.write(self.out/'source.json',source)

    def region(self,address,size):return bytes(self.bus.bytes[address+j]for j in range(size))

    def model(self):
        subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(self.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
        lib=C.CDLL(str((self.out/'reference.so').resolve()))
        self.heads=(C.c_ubyte*0x400).from_buffer_copy(self.region(HEADS,0x400))
        self.node=(C.c_ubyte*16).from_buffer_copy(self.region(THREAD,16))
        self.mask=C.c_uint64(pool.value(self.bus,MASK));self.count=C.c_uint32(pool.value(self.bus,COUNT,4))
        self.priority=pool.value(self.bus,THREAD+0x28,1)
        fn=lib.bootstrap_scheduler_change;fn.restype=C.c_int
        fn.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64),C.POINTER(C.c_uint32),C.c_int]
        self.reference=fn

    def compare(self):
        assert bytes(self.heads)==self.region(HEADS,0x400)
        assert bytes(self.node)==self.region(THREAD,16)
        assert self.mask.value==pool.value(self.bus,MASK)and self.count.value==pool.value(self.bus,COUNT,4)

    def save(self,f,extra):
        assert self.region(0x7D200000,0x10000)==self.stacks[0x7D200000]
        check=dict(status='PASS_REAL_BOOTSTRAP_READY_PRODUCER_AND_WAIT',
            new_original_instructions=sum(r['instructions']for r in self.rows),ancestor_guest_replay=0,
            allocation_return_services=0,free_return_services=0,base_return_services=0,
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
            config_live_stack_preserved=True,factory_stack_preserved_during_component=True,
            inputs=self.inputs,stages=self.rows,**extra)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(self.args.parent/'checkpoint.json',self.out),
            lifecycle='FINITE_BOOTSTRAP_REAL_READY_AND_NATIVE_WAIT',frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),architecture=self.arch.state(),original_factory_frame=self.factory,check=check))
        return check


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    completed=args.output/'checks.json'
    if completed.exists():
        check=pool.read(completed)
        if check.get('native_context_all31_GPR_and32_SIMD'):return check
    pool.write(args.output/'experiment.json',dict(
        hypothesis='native first-thread constructor enqueues runnable record before publishing current; finite bootstrap omitted that stage and semaphore wait therefore unlinks a zero successor',
        expected='actual9b530..544/9b66c produces thread+0/+8, ready head/mask/count; original factory wait then actually removes it and reaches a real scheduling boundary',
        branch='ordered same-Bus9ab1c ancestor before9ba68 partial unlink; explicit finite bootstrap post-registry ready-stage input, software priority0 from record+28; original9ba6c strict Frame retained',
        stop='real9b75c scheduler-request publisher ->9b760; inherited LAB EL1h IRQ-masked bootstrap has no native running CPU context/thread+48, so do not infer a wakeup from uninterrupted software control flow',
        reject='manual self-links, replaying old pool input, fabricated scheduler return/SVC/ERET or native startup-priority claim',
        native_order='9b3dc ->9b5f4 ->9b3e0 registry ->9b530/540 ready ->9b584 current'))
    b=Continuation(args);b.model();initial_count=b.count.value
    assert b.priority==0 and pool.value(b.bus,THREAD+0x2A,1)==0
    assert b.reference(b.heads,b.node,THREAD,b.priority,C.byref(b.mask),C.byref(b.count),1)
    b.admit(STACK,b'\xCC'*0x10000,'separate finite ready-component software call stack; original live config/factory stacks retained')
    f=pool.restore_frame(b.abi,b.factory);f.pc=0x9B530;f.sp=STACK+0xFF00;f.x[19]=THREAD;f.x[20]=b.priority;f.x[30]=STACK+0x10000
    f=b.stage('actual-post-registry-ready-caller-and-enqueue',f,0x9B544)
    f=b.sources(f,0x9B544,'bootstrap-ready')
    if f.error:return b.save(f,{})
    b.compare();assert b.region(0x7D500000,0x10000)==b.stacks[0x7D500000]
    produced=dict(thread=hex(THREAD),priority=b.priority,ready_before=initial_count,ready_after_enqueue=b.count.value,
        actual_node=[hex(pool.value(b.bus,THREAD+i*8))for i in range(2)],
        ready_mask_after_enqueue=hex(b.mask.value),independent_C_full64_heads_and_node_enqueue=True)
    f=pool.restore_frame(b.abi,b.factory)
    f=b.stage('original-factory-wait-through-real-scheduler-request-publisher',f,0x9B760)
    f=b.sources(f,0x9B760,'factory')
    assert b.reference(b.heads,b.node,THREAD,b.priority,C.byref(b.mask),C.byref(b.count),0)
    b.compare();produced.update(independent_C_full64_heads_and_node_remove=True,ready_after_wait=b.count.value,
        bootstrap_wait_state=pool.value(b.bus,THREAD+0x2A,1),bootstrap_wait_record=hex(pool.value(b.bus,THREAD+0x18)),
        full_factory_returned=not f.error and f.pc==0x3D2B4,
        scheduler_request=pool.value(b.bus,0x50AC28,1),
        native_context_pointer=hex(pool.value(b.bus,THREAD+0x48)),
        remaining_dependency='scheduler CPU/exception dispatch of blocked finite bootstrap: inherited software EL1h DAIF80/SPSEL1; native thread execution context+48 is0; pending request50ac28=1 is real, no wakeup or exception completion supplied')
    assert f.pc==0x9B760 and not f.error and pool.value(b.bus,0x50AC28,1)==1
    pool.write(b.out/'scheduler-request-boundary.json.gz',dict(frame=pool.frame_json(f),error=int(f.error),detail=hex(f.detail),
        ram_overlay=pool.pack_overlay({},b.bus.bytes),architecture=b.arch.state(),check=produced))
    # Explicit selector-service component entry. Native IRQ delivery and saving
    # the finite bootstrap's missing execution context remain upstream gaps.
    pool.write(b.out/'selector-experiment.json',dict(
        hypothesis='the real pending request and native ready inventory select TASKTERMINATOR62 before worker13',
        ABI='finite scheduler-selector service947ec on a separate software call stack; native IRQ entry/current-context save not supplied',
        architecture='only exact register writes/DAIF mask operations derived from native operands; missing operations save strict Frames first',
        next='restore selected actual constructor-produced348B context through92c90; stop before real ERET'))
    suspended=pool.frame_json(f);call=pool.restore_frame(b.abi,suspended)
    call.pc=0x947EC;call.sp=STACK+0xEF00;call.x[30]=STACK+0x10000
    b.bind_restore()
    call=b.stage('actual-pending-request-scheduler-selector',call,STACK+0x10000)
    call=b.sources(call,STACK+0x10000,'native-selector')
    if call.error:return b.save(call,dict(produced,suspended_factory_frame=suspended))
    selected=pool.value(b.bus,0xD9E28);context=pool.value(b.bus,selected+0x48)
    assert selected==0xD92C8 and call.x[0]==1 and context
    b.compare()
    produced.update(selector_component_ABI=True,selected_thread=hex(selected),selected_priority=62,
        selected_context=hex(context),selector_return=1,suspended_factory_frame=suspended)
    b.bind_restore();call.pc=0x92C90;call.x[0]=0
    call=b.stage('actual-selected-native-context-restore',call,0x3D2B4)
    call=b.sources(call,0x3D2B4,'native-context-restore')
    assert(call.pc,call.error,call.detail)==(0x92D60,2,0x92D60)
    assert pool.read_va(b.raw,b.image['segments'],0x92D60,4)==bytes.fromhex('e0039fd6')
    assert list(call.x)==[pool.value(b.bus,context+i*8)for i in range(31)]
    assert bytes(call.q)==b.region(context+0x128,0x200)
    registers=b.arch.native_registers
    for name,offset in [('sp_el0',0xF8),('elr_el1',0x100),('spsr_el1',0x108),('cpacr_el1',0x110),('fpsr',0x118),('fpcr',0x120)]:
        assert registers[name]==pool.value(b.bus,context+offset)
    produced.update(native_context_all31_GPR_and32_SIMD=True,native_system_registers={k:hex(v)for k,v in registers.items()},
        remaining_dependency='real92d60 ERET, derived native next-context ELR/SPSR/SP ready; IRQ delivery and old bootstrap execution-context save remain explicit selector-service upstream ABI')
    f=call
    return b.save(f,produced)


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json');abi=pool.load_abi(artifact_root)
    bus=pool.WorkerMemory(payload.read_bytes());bus.bytes=client.unpack(saved['ram_overlay']);bus.storage_admissions=[]
    source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    clock.install_object_boundary(bus)
    arch=Architecture();arch.load(saved['architecture'])
    f=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,directory/source.get('native_map_directory','map')/'map.so')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-registry-bootstrap'),('output','../../ane-bootstrap-scheduler'),
        ('base-map','../../ane-target-task/dma-map')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    print(__import__('json').dumps(run(p.parse_args()),indent=2))
