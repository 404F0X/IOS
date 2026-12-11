"""Recover native first-thread context allocation before the finite bootstrap ABI."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,types
from pathlib import Path
import bootstrap_worker as history
import bootstrap_scheduler as scheduler
import registry_bootstrap as registry

pool,clock,client=history.pool,history.clock,history.client
STACK=0x7DA00000
EXTRA=((0x7C14,0x7C34),(0x9B200,0x9B3A4),(0x96850,0x96874),(0x9F6F4,0x9F7AC))


class OracleSource(scheduler.OracleSource):
    @staticmethod
    def getsource(function):
        source=scheduler.OracleSource.getsource(function)
        if function is pool.oracle:
            marker="    exec(compile(source,__file__+':original-unicorn','exec'),namespace)"
            # A loop's next strict instruction can precede the stage entry PC.
            # Its code hook, rather than UC's numeric end-address, owns stop.
            source=source.replace(marker,"    source=source.replace('final_pc + 4, count=', '0, count=')\n"+marker)
        return source


original=types.FunctionType(scheduler.original.__code__,
    dict(scheduler.original.__globals__,OracleSource=OracleSource))


class Context:
    stage=types.FunctionType(clock.Continuation.stage.__code__,
        dict(clock.Continuation.stage.__globals__,original=original))
    admit=clock.Continuation.admit

    def __init__(self,args):
        self.args=args;self.out=args.output;self.rows=[];self.inputs=[]
        self.abi=pool.load_abi(args.artifact_root)
        # Preserve the entire current worker/old bootstrap dependency, including
        # the actual saved worker context and the original live factory stacks.
        old,bus,arch,f,_=history.restore_checkpoint(args.payload,args.artifact_root,args.parent)
        pool.write(self.out/'native-selected-bootstrap-missing-context.json.gz',dict(
            frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            architecture=arch.state(),ram_overlay=pool.pack_overlay({},bus.bytes),
            check=old['check'],source_checkpoint=str(args.parent/'checkpoint.json'),guest_replay=0))
        ancestor=pool.read(args.cold_parent/'fresh-bootstrap-thread-record-clear.json.gz')
        self.bus=pool.WorkerMemory(args.payload.read_bytes());self.bus.bytes=client.unpack(ancestor['ram_overlay'])
        self.bus.storage_admissions=[];self.arch=clock.Architecture();self.arch.daif=int(ancestor['DAIF'],16)
        self.pending=pool.restore_frame(self.abi,ancestor['frame'],ancestor['error'],int(ancestor['detail'],16))
        self.ancestor_stack=bytes(self.bus.bytes[registry.STACK+j]for j in range(0x10000))
        builder=types.FunctionType(clock.parent.build.__code__,dict(clock.parent.build.__globals__,
            EXTRA=clock.parent.EXTRA+clock.EXTRA+registry.WINDOWS+EXTRA))
        self.code,self.words,self.raw,self.image=builder(args);self.bus.code=self.code
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        self.bindings()

    def bindings(self):
        from capstone import Cs,CS_ARCH_ARM64
        md=Cs(CS_ARCH_ARM64,0)
        spans=((0x7B84,0x7C34),(0x9B200,0x9B224),(0x9B274,0x9B2B8),
               (0x9B2D0,0x9B304),(0x9B330,0x9B3CC),(0x9B530,0x9B544),
               (0x9B57C,0x9B58C),(0x92BCC,0x92C90),(0x94920,0x94974),(0x9C254,0x9C268))
        bound=[dict(pc=hex(i.address),word=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
            for lo,hi in spans for i in md.disasm(pool.read_va(self.raw,self.image['segments'],lo,hi-lo),lo)]
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],bindings=bound,
            native_first_caller='7c14..7c30 ->9b200/9b224, System Thread, entry sentinel1, arg0, stack0/size0,priority1',
            exact_producer='9b274 allocateB0;9b298 allocate348;9b29c publish thread+48;9b37c clear348;9b384 initializeX0/X1;9b394 LR poison;9b39c CPACR',
            changed_input_branch='same ordered ancestor after only finite record clear, before finite registry/current injection; execute original first-thread factory instead of inserting a context into finite7c300000',
            history_checkpoint='native-selected-bootstrap-missing-context.json.gz',
            native_IRQ_gap='first selector component skipped native bootstrap exception/context save; existing factory9b760 is EL1h/SPSel1 software-call ABI, not native EL1t saved context',
            allocation_return_services=0,base_return_services=0,unchanged_parent_input_replay=0))

    def file(self,address,size,role):
        self.admit(address,pool.read_va(self.raw,self.image['segments'],address,size),role+'; actual target file initializer')

    def sources(self,f,boundary):
        while f.error:
            if f.error==3:break  # In particular, never supply CurrentEL at9b3a0.
            if f.error==2 and int(f.pc)in self.code:
                f=self.stage('first-thread-bound-'+hex(f.pc)[2:],f,boundary);continue
            if f.error!=1:break
            saved=pool.read(self.out/(self.last_stage+'.json.gz'));address=int(f.detail)
            fault=next((a for a in reversed(saved['accesses'])if a[0]=='fault'and a[1]==f.pc and a[2]==address),None)
            if fault is None:fault=('fault',*saved['result'][1][-1])
            size=fault[3]
            section=next((s for s in pool.image_sections(self.raw)if int(s['address'],16)<=address and address+size<=int(s['address'],16)+int(s['size'],16)),None)
            if 0xD8900<=address<0xD9900:
                self.file(0xD8900,0x1000,'same-lineage cold static runtime heap')
            elif address==clock.heap.GUARD:
                self.admit(address,clock.heap.LAB_GUARD.to_bytes(8,'little'),
                    'same-lineage explicit software allocator guard after strict native entropy boundary; not a device input')
            elif address==0xD9E28 or address==0xD4120:
                self.file(address,size,'first-thread sentinel or original boot stack pointer')
            elif section and section['name']=='_rtk_init_stack':
                self.file(int(section['address'],16),int(section['size'],16),
                    'cold target file-backed _rtk_init_stack storage; active CPU boot stack/EL not inferred')
            elif section and section['name']=='__const':self.file(address,size,'immutable constructor input')
            elif 0xD9AB0<=address<0xD9C60:
                self.file(0xD9AB0,0x1B0,'actual built-in accounting descriptors')
            elif section and int(section['flags'],16)&255==1:
                self.admit(address,bytes(size),'explicit software cold S_ZEROFILL at native first read/write; no current/thread/context pointer supplied')
            else:break
            f=self.stage('first-thread-source-'+hex(f.pc)[2:]+'-'+hex(address)[2:],f,boundary)
        return f

    def save(self,f):
        assert self.ancestor_stack==bytes(self.bus.bytes[registry.STACK+j]for j in range(0x10000))
        record=int(f.x[19]);context=pool.value(self.bus,record+0x48)if all(record+0x48+j in self.bus.bytes for j in range(8))else None
        check=dict(status='PASS_REAL_FIRST_CONTEXT_NATIVE_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),
            pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
            actual_allocated_thread=hex(record),actual_context=None if context is None else hex(context),
            current_thread=hex(pool.value(self.bus,0xD9E28))if 0xD9E28 in self.bus.bytes else None,
            allocation_return_services=0,free_return_services=0,base_return_services=0,
            unchanged_parent_input_replay=0,old_worker_and_factory_history_preserved=True,
            context_injected_into_old_bootstrap=False,ancestor_live_stack_preserved=True,
            inputs=self.inputs,stages=self.rows)
        if context is not None and f.pc==0x9B3A0:
            subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(self.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
            lib=C.CDLL(str((self.out/'reference.so').resolve()));reference=lib.bootstrap_context_prefix
            reference.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64];reference.restype=None
            expected=(C.c_ubyte*0x348)();reference(expected,0,1)
            assert bytes(expected)==bytes(self.bus.bytes[context+j]for j in range(0x348))
            check.update(independent_C_entire348B_context_prefix=True,
                exact_missing_input='9b3a0 MRS CurrentEL; native EL/SPSel profile and actual boot continuation/first exception context save are not produced by the earlier finite bootstrap ABI',
                native_record_priority=pool.value(self.bus,record+0x28,1),
                stack_base=hex(pool.value(self.bus,record+0x38)),stack_size=pool.value(self.bus,record+0x40),
                full_factory_returned=False)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),
            architecture=self.arch.state(),ram_overlay=pool.pack_overlay({},self.bus.bytes),check=check,
            lifecycle='REAL_FIRST_THREAD_FACTORY_CHANGED_INPUT_BRANCH',history_checkpoint='native-selected-bootstrap-missing-context.json.gz'))
        return check


def restore_checkpoint(payload,artifact_root,directory,*,history_state=False):
    """Restore new first-thread prefix or preserved complete worker Bus; guest0."""
    saved=pool.read(directory/('native-selected-bootstrap-missing-context.json.gz'if history_state else'checkpoint.json'))
    abi=pool.load_abi(artifact_root);bus=pool.WorkerMemory(payload.read_bytes());bus.bytes=client.unpack(saved['ram_overlay']);bus.storage_admissions=[]
    source=pool.read(directory/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    if history_state:
        # Historical objects need their own previously bound vector/worker map.
        original=Path(pool.read(directory/'native-selected-bootstrap-missing-context.json.gz')['source_checkpoint']).parent
        old=pool.read(original/'source.json');bus.code={int(w[0],16):bytes.fromhex(w[1])for w in old['words']}
        arch=history.parent.Architecture();library=original/'map/map.so'
    else:arch=clock.Architecture();library=directory/'map/map.so'
    arch.load(saved['architecture']);f=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,library)


def preserve_before_selector(directory,scheduler_parent):
    """Archive the exact ordered wait ancestor without executing its prefix."""
    destination=directory/'ordered-factory-before-first-selector.json.gz'
    if not destination.exists():
        saved=pool.read(scheduler_parent/'scheduler-request-boundary.json.gz')
        assert saved['frame']['pc']=='0x9b760'
        pool.write(destination,saved)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    preserve_before_selector(args.output,args.scheduler_parent)
    if(args.output/'checks.json').exists()and not args.continue_saved:return pool.read(args.output/'checks.json')
    pool.write(args.output/'experiment.json',dict(
        hypothesis='old finite bootstrap skipped9b290 allocation and9b29c context publisher; original first System Thread factory has a real producer before first registry/current publication',
        branch='ordered same-lineage ancestor after only record clear; actual7c14 caller constants -> full9b200 constructor prefix using real runtime allocator',
        expected='actualB0/348 allocation andthread+48 publication, original boot-stack/accounting/context initialization; strict stop at first unavailable nativeCPU/boot input',
        rejection='oldbootstrap+48 insertion, copied worker context, fabricated factory wakeup, unknown CurrentEL/PAR/SPSel input or overwriting old scheduler snapshots',
        preserved='complete current worker/native missing-context Bus and original factory/config stacks saved separately; no history RAM imported into changed input branch'))
    b=Context(args)
    b.admit(STACK,b'\xCC'*0x10000,'separate first-thread constructor component call stack; no native boot stack claim')
    f=b.abi.Frame();f.pc=0x7C14;f.sp=STACK+0xFF00
    f=b.stage('actual-System-Thread-caller-to-native-first-context',f,0x7C34)
    f=b.sources(f,0x7C34)
    return b.save(f)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-bootstrap-worker'),
        ('cold-parent','../../ane-cold-heap-context'),('scheduler-parent','../../ane-bootstrap-scheduler'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-bootstrap-context')]:
        p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--continue-saved',action='store_true',help='consume cached targets and execute only new successors')
    result=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in result.items()if k not in('inputs','stages')},indent=2))
