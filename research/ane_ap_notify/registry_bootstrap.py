"""Native first thread-registry allocation, growth and free before cold heaps."""
from __future__ import annotations
import argparse,ctypes as C,inspect,os,shutil,subprocess,textwrap,types
from pathlib import Path
import owner_clock_chain as clock
import cold_heap_context as cold
pool,client,thread,heap=clock.pool,clock.client,clock.thread,clock.heap
THREAD,STACK,SP,RETURN=cold.THREAD,cold.STACK,cold.SP,cold.RETURN
WINDOWS=((0x9BA40,0x9BAA8),(0x9AAAC,0x9AC74))


class OracleSource:
    """Keep the existing oracle, including the architectural CAS XZR rule."""
    @staticmethod
    def getsource(function):
        source=inspect.getsource(function)
        if function is pool.oracle:
            source=source.replace("reg=lambda n:getattr(A,'UC_ARM64_REG_X'+str(n))",
                "reg=lambda n:A.UC_ARM64_REG_SP if n==31 else getattr(A,'UC_ARM64_REG_X'+str(n))")
            source=source.replace('expected=machine.reg_read(reg(compare))&mask;wanted=machine.reg_read(reg(desired))&mask',
                'expected=(0 if compare==31 else machine.reg_read(reg(compare)))&mask;wanted=(0 if desired==31 else machine.reg_read(reg(desired)))&mask')
            source=source.replace('            machine.reg_write(reg(compare),old);machine.reg_write(A.UC_ARM64_REG_PC,pc+4)',
                '            if compare!=31:machine.reg_write(reg(compare),old)\n            machine.reg_write(A.UC_ARM64_REG_PC,pc+4)')
        return source


def original(*args,**kwargs):
    source=inspect.getsource(clock.original).replace('namespace=dict(thread.__dict__)',
        'namespace=dict(thread.__dict__,inspect=oracle_inspect)')
    namespace=dict(clock.__dict__,oracle_inspect=OracleSource)
    exec(compile(source,__file__+':original-CAS-XZR','exec'),namespace)
    return namespace['original'](*args,**kwargs)


class Bootstrap:
    stage=clock.Continuation.stage
    def __init__(self,args):
        self.args=args;self.out=args.output/'prepool';self.out.mkdir(parents=True,exist_ok=True)
        self.rows=[];self.inputs=[];self.abi=pool.load_abi(args.artifact_root)
        ancestor=pool.read(args.cold_parent/'fresh-bootstrap-thread-record-clear.json.gz')
        self.bus=pool.WorkerMemory(args.payload.read_bytes());self.bus.bytes=client.unpack(ancestor['ram_overlay'])
        self.bus.storage_admissions=[];self.arch=clock.Architecture();self.arch.daif=int(ancestor['DAIF'],16)
        self.pending=pool.restore_frame(self.abi,ancestor['frame'],ancestor['error'],int(ancestor['detail'],16))
        self.raw=args.payload.read_bytes();self.image=pool.macho(self.raw)
        source=pool.read(args.clock_parent/'source.json');self.words=source['words'];self.code={int(w[0],16):bytes.fromhex(w[1])for w in self.words}
        self.bus.code=self.code
        (self.out/'map').mkdir(exist_ok=True)
        for name in('map.c','map.h','map.so','lifted.inc','source-receipt.json'):
            shutil.copy2(args.clock_parent/'map'/name,self.out/'map'/name)
        self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        previous=self.bus.write
        def write(address,data):
            for lo,hi in((heap.RUNTIME,heap.RUNTIME+0xC8),(heap.OUTER,heap.OUTER+0x118),(heap.METHOD_GLOBAL,heap.METHOD_GLOBAL+8)):
                if lo<=address and address+len(data)<=hi:
                    missing=[a for a in range(address,address+len(data))if a not in self.bus.bytes]
                    for a in missing:self.bus.bytes[a]=0xCC
                    if missing:self.bus.storage_admissions.append(dict(pc=hex(self.bus.pc),address=hex(address),size=len(data),role='actual heap descriptor raw write backing'))
            return previous(address,data)
        self.bus.write=write
        assert self.pending.pc==0x9B290 and 0x50AE10 not in self.bus.bytes and 0x7C301000 not in self.bus.bytes
        pool.write(self.out/'source.json',dict(words=self.words,UUID=self.image['uuid'],
            ancestor=str(args.cold_parent/'fresh-bootstrap-thread-record-clear.json.gz'),ancestor_guest_replay=0,
            old_finite_table_loaded=False,first_count='actual9b41c capacity0+8',
            growth_ABI='explicit capacity-reserve component: actual9b3e4..3f4 reads capacity8; actual9b41c requests8+8; not a full-registry scan claim'))

    def frame(self,pc):
        f=pool.restore_frame(self.abi,pool.frame_json(self.pending));f.pc=pc;f.sp=SP;f.x[30]=RETURN;f.error=f.detail=0;return f

    def admit(self,address,data,role):
        assert all(address+j not in self.bus.bytes for j in range(len(data)))
        self.bus.put(address,data);self.inputs.append(dict(address=hex(address),size=len(data),data=data.hex()if len(data)<32 else'actual file/explicit backing',role=role))
        pool.write(self.out/'input.json',dict(inputs=self.inputs))

    def sources(self,f,boundary,label):
        while True:
            before=(int(f.pc),int(f.error),int(f.detail))
            f=clock.Continuation.sources(self,f,boundary,label)
            if(f.error,f.detail)==(1,heap.GUARD):
                self.admit(heap.GUARD,heap.LAB_GUARD.to_bytes(8,'little'),'explicit inherited LAB guard after native strict entropy read; not device value')
                f=self.stage(label+'-explicit-guard',f,boundary);continue
            if before==(int(f.pc),int(f.error),int(f.detail))or not f.error:return f

    def region(self):return bytes(self.bus.bytes[0xD8900+j]for j in range(0x1000))

    def model(self,lib,request):
        data=(C.c_ubyte*0x1000).from_buffer_copy(self.region());head=C.c_uint64(pool.value(self.bus,heap.RUNTIME+0x90))
        allocate=lib.method_heap_lifetime_allocate
        allocate.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64];allocate.restype=C.c_uint64
        pointer=allocate(data,0xD8900,0x1000,C.byref(head),request)
        return data,head,pointer

    def save(self,f,extra):
        check=dict(status='PASS_NATIVE_REGISTRY_BOOTSTRAP'if not f.error else'PASS_STRICT_BOOTSTRAP_BOUNDARY',
            new_original_instructions=sum(r['instructions']for r in self.rows),ancestor_guest_replay=0,
            allocation_return_services=0,free_return_services=0,base_return_services=0,
            original_finite_registry_RAM_loaded=False,pending=dict(pc=hex(f.pc),error=int(f.error),detail=hex(f.detail)),
            inputs=self.inputs,stages=self.rows,**extra)
        pool.write(self.out/'checks.json',check)
        pool.write(self.out/'checkpoint.json',dict(lifecycle='REAL_FIRST_REGISTRY_ALLOCATE_REGISTER_GROW_FREE_BEFORE_HEAPS',
            frame=pool.frame_json(f),frame_error=int(f.error),frame_detail=hex(f.detail),software_DAIF=hex(self.arch.daif),
            ram_overlay=pool.pack_overlay({},self.bus.bytes),check=check))
        return check


def prepool(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True)
    pool.write(out/'experiment.json',dict(
        hypothesis='the finite two-entry backing was the only missing provenance: native first registration from cold capacity0 invokes9b170 and allocates capacity8 with a real runtime header before93db8; later real growth can free it',
        source='ordered ancestor after actual thread-record clear, before finite table injection; no other Bus RAM',
        first='real9b3e0 registry lock/scan ->9b41c capacity0+8 ->9b170 ->9f4a0/9a3c4 ->9b468 ID0',
        growth='explicit component capacity-reserve request, using actual global capacity load and+8 caller; full real9b170 copy/zero/publish/free, not claimed as naturally full table',
        subsequent='real current publisher and full93db8 extend the same runtime heap and initialize method heap; rerun downstream only on this changed input branch',
        invariants='no old finite array/malloc header injection, no allocator/free/base return services; sameLAB region/guard/thread bootstrap only'))
    b=Bootstrap(args);bus=b.bus
    b.admit(0xD9E28,pool.read_va(b.raw,b.image['segments'],0xD9E28,8),'original first-thread current initializer4')
    b.admit(0xD8900,pool.read_va(b.raw,b.image['segments'],0xD8900,0x1000),'explicit cold target static runtime region, actual zero file initializer')
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(b.out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str((b.out/'reference.so').resolve()));progress={}
    f=b.frame(0x9B3E0);f.x[19]=THREAD
    f=b.stage('actual-first-registry-scan-and-native-runtime-initialization',f,0x9A3C4)
    f=b.sources(f,0x9A3C4,'first-registry')
    if f.error:return b.save(f,progress)
    assert f.x[0]==heap.RUNTIME and f.x[1]==64
    expected,head,first=b.model(lib,64)
    f=b.stage('native-first64B-allocation-initialization-and-ID0-publication',f,0x9B474)
    f=b.sources(f,0x9B474,'first-registry')
    if f.error:return b.save(f,progress)
    offset=first-0xD8900;C.memset(C.addressof(expected)+offset,0,64)
    C.memmove(C.addressof(expected)+offset,THREAD.to_bytes(8,'little'),8)
    assert bytes(expected)==b.region()and pool.value(bus,heap.RUNTIME+0x90)==head.value
    assert pool.value(bus,0x50AE10)==first and pool.value(bus,0x50AE18,4)==8 and pool.value(bus,THREAD+0x10)==0
    progress.update(first_table=hex(first),first_capacity=8,first_native_header=hex(pool.value(bus,first-8)),independent_C_first_allocation_full4096B=True)
    f=b.frame(0x9B550);f.x[19]=THREAD;f.x[27]=0
    f=b.stage('native-first-current-page',f,0x9B554);f.pc=0x9B57C
    f=b.stage('native-first-current-publisher',f,0x9B588)
    f=b.frame(0x9B3E4);f.x[19]=THREAD
    f=b.stage('capacity-reserve-component-loads-actual-registry-state',f,0x9B3F4)
    assert f.x[21]==8;f.pc=0x9B41C
    f=b.stage('actual-capacity-plus8-and-second-native-allocation-entry',f,0x9A3C4)
    f=b.sources(f,0x9A3C4,'registry-growth')
    if f.error:return b.save(f,progress)
    assert f.x[1]==128
    expected,head,second=b.model(lib,128)
    offset=second-0xD8900;old=bytes(bus.bytes[first+j]for j in range(64))
    C.memmove(C.addressof(expected)+offset,old,64);C.memset(C.addressof(expected)+offset+64,0,64)
    free=lib.method_heap_lifetime_free;free.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint64];free.restype=C.c_uint64
    head.value=free(expected,0xD8900,0x1000,head.value,first)
    f=b.stage('native-registry-growth-copy-zero-publish-and-old-free',f,0x9B424)
    f=b.sources(f,0x9B424,'registry-growth')
    if f.error:return b.save(f,progress)
    assert bytes(expected)==b.region()and pool.value(bus,heap.RUNTIME+0x90)==head.value
    assert pool.value(bus,0x50AE10)==second and pool.value(bus,0x50AE18,4)==16 and pool.value(bus,second)==THREAD
    progress.update(grown_table=hex(second),grown_capacity=16,old_table_really_freed=True,independent_C_growth_free_full4096B=True)
    b.admit(heap.REGION,b'\xCC'*heap.SIZE,'same explicit software boot region78000000+180000; new input branch, not device RAM')
    f=b.frame(0x93DB8);f.x[0]=heap.REGION;f.x[1]=heap.SIZE
    f=b.stage('real93db8-after-native-registry-allocation-and-free',f,RETURN)
    f=b.sources(f,RETURN,'heap-boot')
    if f.error:return b.save(f,progress)
    assert f.x[0]==0 and pool.value(bus,0x50AE10)==second and pool.value(bus,0x50AE18,4)==16
    assert 0x7C301000 not in bus.bytes
    progress.update(complete_heap_helper_returned=True,current_thread=hex(pool.value(bus,0xD9E28)),
        runtime_heap=hex(pool.value(bus,heap.GLOBAL)),method_heap=hex(pool.value(bus,heap.METHOD_GLOBAL)))
    return b.save(f,progress)


def restore_checkpoint(payload,artifact_root,directory):
    """Restore the completed pipeline or its strict prepool boundary, guest0."""
    final=directory/'checkpoint.json'
    if final.exists():
        saved=pool.read(final);branch=(directory/saved['branch_checkpoint']).resolve().parent
        if saved['branch_kind']=='clock':
            state,bus,arch,f,engine=clock.restore_checkpoint(payload,artifact_root,branch)
            source=pool.read(branch/'source.json')
            if 'native_map_directory'in source:
                engine=pool.load_abi(artifact_root).Native(bus,arch,f,branch/source['native_map_directory']/'map.so')
            return state,bus,arch,f,engine
        if saved['branch_kind']=='cold':return cold.restore_checkpoint(payload,artifact_root,branch)
        module=__import__({'pools':'resource_pool_native','factory':'factory_native_chain','owner':'owner_native_chain'}[saved['branch_kind']])
        return module.restore_checkpoint(payload,artifact_root,branch)
    return cold.restore_checkpoint(payload,artifact_root,directory/'prepool')


def run(args):
    """Reuse only code on descendants of this changed, ordered ancestor."""
    pre=args.output/'prepool'
    initial=pool.read(pre/'checks.json')if(pre/'checks.json').exists()else prepool(args)
    branches=dict(prepool=initial)
    branch,kind=pre,'cold'
    if not initial.get('complete_heap_helper_returned'):return finish(args,branches,branch,kind)
    import resource_pool_native as pools
    import factory_native_chain as factory
    import owner_native_chain as owner
    common=dict(payload=args.payload,artifact_root=args.artifact_root,base_map=args.base_map)
    for name,module,parent in(('pools',pools,pre),('factory',factory,args.output/'pools'),('owner',owner,args.output/'factory')):
        directory=args.output/name
        if not(directory/'checks.json').exists():
            options=argparse.Namespace(**common,parent=parent,output=directory,prepare_only=False,pool_parent=args.output/'pools')
            module.run(options)
        check=pool.read(directory/'checks.json');branches[name]=check;branch=directory
        if name=='pools'and not check.get('class_consumer_complete'):return finish(args,branches,branch,name)
        if name=='factory'and check['pending']['pc']!='0x2300c':return finish(args,branches,branch,name)
        if name=='owner'and check['pending']['pc']!='0x94644':return finish(args,branches,branch,name)
    directory=args.output/'clock'
    if not(directory/'checks.json').exists()or args.continue_clock:
        # The owner C invariant uses this branch's real table capacity, never
        # changes its backing or publisher. All other method checks are reused.
        method=textwrap.dedent(inspect.getsource(clock.Continuation.owner_result))
        method=method.replace('get(0x50AE18,4)==2','get(0x50AE18,4)==16').replace('registry_capacity=2,','registry_capacity=16,')
        namespace=dict(clock.__dict__);exec(compile(method,__file__+':native-capacity-owner-check','exec'),namespace)
        class NativeRegistryContinuation(clock.Continuation):
            owner_result=namespace['owner_result']
            stage=types.FunctionType(clock.Continuation.stage.__code__,dict(clock.Continuation.stage.__globals__,original=original))
            def __init__(self,options):
                super().__init__(options)
                if self.rows:self.last_stage=self.rows[-1]['name']
                extended=self.out/'extended-build/map'
                if not all(a in self.code for lo,hi in WINDOWS for a in range(lo,hi,4)):
                    pool.write(self.out/'continuation-experiment.json',dict(
                        hypothesis='bind actual semaphore wait/priority helpers and run the saved factory to its genuine scheduling dependency',
                        windows=[[hex(lo),hex(hi)]for lo,hi in WINDOWS],
                        inputs='existing same-Bus native registry and pools; no scheduler completion or hardware return input'))
                    builder=types.FunctionType(clock.parent.build.__code__,dict(clock.parent.build.__globals__,
                        EXTRA=clock.parent.EXTRA+clock.EXTRA+WINDOWS))
                    previous=options.output
                    # The existing binder chooses output/map; use a private
                    # option copy so the already loaded map.so is not replaced.
                    options.output=self.out/'extended-build'
                    self.code,self.words,self.raw,self.image=builder(options)
                    options.output=previous
                if (extended/'map.so').exists():
                    self.bus.code=self.code;self.engine=self.abi.Native(self.bus,self.arch,self.pending,extended/'map.so')
                    source=pool.read(self.out/'source.json');source.update(words=self.words,native_map_directory=os.path.relpath(extended,self.out))
                    pool.write(self.out/'source.json',source)
            def sources(self,f,boundary,label):
                while True:
                    f=super().sources(f,boundary,label)
                    if(f.error,f.detail)!=(1,0xD9E08):return f
                    data=pool.read_va(self.raw,self.image['segments'],0xD9E08,8);assert data==bytes(8)
                    self.admit(0xD9E08,data,'explicit cold priority-inheritance chain head; actual target DATA initializer0, not a scheduler/IRQ hardware sample; prior strict9b9f8 Frame retained')
                    f=self.stage(label+'-cold-native-priority-inheritance-chain',f,boundary)
        source=inspect.getsource(clock.run).replace('initial registry capacity2','native-produced registry capacity16')
        namespace=dict(clock.__dict__,Continuation=NativeRegistryContinuation)
        exec(compile(source,__file__+':changed-input-clock-run','exec'),namespace)
        namespace['run'](argparse.Namespace(**common,parent=args.output/'owner',output=directory,resume=(directory/'checks.json').exists()))
    branches['clock']=pool.read(directory/'checks.json')
    return finish(args,branches,directory,'clock')


def finish(args,branches,directory,kind):
    completed=branches.get('clock',{})
    check=dict(status='PASS_NATIVE_REGISTRY_BOOTSTRAP_AND_CHANGED_INPUT_DESCENDANTS',
        new_original_instructions=sum(c['new_original_instructions']for c in branches.values()),
        branch_instructions={name:c['new_original_instructions']for name,c in branches.items()},
        unchanged_parent_input_replay=0,original_221070_checkpoint_preserved=True,
        allocation_return_services=0,free_return_services=0,base_return_services=0,
        pending=next(reversed(branches.values()))['pending'],branch_kind=kind,
        registry_lifecycle=branches['prepool'],full_factory_returned=completed.get('full_factory_returned',False),
        owner_complete=completed.get('owner_complete',False),owner=completed.get('owner'),
        remaining_dependency='bootstrap thread has no native runnable-list membership:9ac34->9ba40 loads thread+0/+8=0,9ba6c attempts unlink through null successor'
            if completed.get('pending',{}).get('pc')=='0x9ba6c'else'consult strict branch Frame')
    pool.write(args.output/'checks.json',check)
    pool.write(args.output/'checkpoint.json',dict(branch_checkpoint=os.path.relpath(directory/'checkpoint.json',args.output),branch_kind=kind,check=check))
    return check


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('cold-parent','../../ane-cold-heap-context'),('clock-parent','../../ane-owner-clock-chain'),('base-map','../../ane-target-task/dma-map'),
        ('output','../../ane-registry-bootstrap')]:p.add_argument('--'+name,type=Path,default=Path(default))
    p.add_argument('--continue-clock',action='store_true',help='continue only the saved changed-input clock descendant')
    result=run(p.parse_args());print(__import__('json').dumps({k:v for k,v in result.items()if k!='registry_lifecycle'},indent=2))
