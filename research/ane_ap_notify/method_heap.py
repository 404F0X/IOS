"""Install both real firmware heaps on the current cold service Bus.

The original full boot-region helper receives a declared software region. Its
native guard stop is preserved. Every allocation below then executes the real
allocator, mutex and split code, without an allocation-return service.
"""
from __future__ import annotations
import argparse,ctypes as C,inspect,os,subprocess
from pathlib import Path
import resource_pool as pool
import resource_pool_client as client
import resource_pool_thread as thread
import semaphore_pool as semaphore

REGION,SIZE,RUNTIME_BYTES=0x78000000,0x180000,0x80000
RUNTIME,GLOBAL,MUTEX=0x50AD40,0x50AE20,0x50AC70
METHOD,OUTER,METHOD_GLOBAL=0x50A460,0x50A410,0x50A408
STACK,SP,RETURN=0x7D000000,0x7D00FF00,0x7D010000
GUARD,LAB_GUARD=0xD9CB0,0x4F5A7B6C89102132
EXTRA=((0x93DB8,0x94138),(0x9F2AC,0x9F4E8),(0x99F98,0x9A4E8),
       (0xA5028,0xA50AC),(0xA54A4,0xA54AC),(0xA5680,0xA5690))


def shared_tail_windows(payload,windows):
    """Bind reachable compiler-shared blocks, including their real epilogues."""
    from capstone import Cs,CS_ARCH_ARM64
    raw=payload.read_bytes();image=pool.macho(raw);md=Cs(CS_ARCH_ARM64,0)
    pending=[];visited=set()
    def target(i):
        if i.mnemonic in ('b','bl')or i.mnemonic.startswith(('b.','cb','tb')):
            operand=i.op_str.rsplit(',',1)[-1].strip()
            if operand.startswith('#'):
                address=int(operand[1:],0)
                if 0xA5000<=address<0xA5900:pending.append(address)
    for lo,hi in windows:
        for i in md.disasm(pool.read_va(raw,image['segments'],lo,hi-lo),lo):target(i)
    while pending:
        pc=pending.pop()
        while pc not in visited and 0xA5000<=pc<0xA5900:
            i=next(md.disasm(pool.read_va(raw,image['segments'],pc,4),pc))
            visited.add(pc);target(i)
            if i.mnemonic in ('ret','br','b','brk','udf'):break
            pc+=4
    return tuple((pc,pc+4)for pc in visited)


def build(payload,artifacts,base_map,output):
    # Extend the existing pure builder with only the missing conditional CMN.
    source=inspect.getsource(pool.build_map)
    extra="""elif instruction.mnemonic == 'ccmn':
                left=ns['val'](instruction,instruction.operands[0]);right=ns['val'](instruction,instruction.operands[1])
                bits=32 if op.startswith('w') else 64
                body=f'if(cond(s,{instruction.cc})){{a={left};b={right};c=a+b;flags(s,a,b,c,{bits},0,0);}}else{{s->nzcv={instruction.operands[2].imm};}}break;'
            elif instruction.mnemonic == 'prfm':"""
    marker='    bound={int(w[0],16)'
    assert marker in source
    source=source.replace(marker,"    source=source.replace(\"elif instruction.mnemonic == 'prfm':\","+repr(extra)+")\n"+marker,1)
    namespace=dict(pool.__dict__)
    exec(compile(source,__file__+':existing-builder','exec'),namespace)
    windows=thread.merge(pool.MAIN+pool.PROBE+client.CLIENT+thread.WINDOWS+semaphore.WINDOWS+EXTRA)
    windows=thread.merge(windows+shared_tail_windows(payload,windows))
    return namespace['build_map'](payload,artifacts,base_map,output,windows)


class MethodHeap:
    stage=thread.Thread.stage
    def __init__(self,args,context=None):
        self.args=args;self.out=args.output;self.out.mkdir(parents=True,exist_ok=True)
        assert(self.out/'experiment.json').exists()
        self.saved,self.bus,self.arch,self.pending,_=(semaphore.restore_checkpoint(
            args.payload,args.artifact_root,args.parent)if context is None else context)
        self.abi=pool.load_abi(args.artifact_root);self.rows=[]
        self.code,self.words,self.raw,self.image=build(args.payload,args.artifact_root,args.base_map,self.out/'map')
        assert self.image['uuid']==['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
        assert all(self.bus.code[pc]==self.code[pc]for pc in self.bus.code.keys()&self.code.keys())
        self.bus.code=self.code;self.engine=self.abi.Native(self.bus,self.arch,self.pending,self.out/'map/map.so')
        previous_write=self.bus.write
        def write(address,data):
            if any(a<=address and address+len(data)<=z for a,z in
                   [(RUNTIME,RUNTIME+0xC8),(OUTER,OUTER+0x118),(METHOD_GLOBAL,METHOD_GLOBAL+8)]):
                missing=[address+j for j in range(len(data))if address+j not in self.bus.bytes]
                for p in missing:self.bus.bytes[p]=0xCC
                if missing:self.bus.storage_admissions.append(dict(pc=hex(self.bus.pc),address=hex(address),size=len(data)))
            return previous_write(address,data)
        self.bus.write=write

    def frame(self,pc,argument=0):
        f=pool.restore_frame(self.abi,pool.frame_json(self.pending));f.pc=pc;f.sp=SP
        f.x[0]=argument;f.x[30]=RETURN;f.error=f.detail=0;return f


def restore_checkpoint(payload,artifact_root,directory):
    saved=pool.read(directory/'checkpoint.json')
    parent=(directory/saved['source_checkpoint']).resolve().parent
    _,bus,arch,_,_=semaphore.restore_checkpoint(payload,artifact_root,parent)
    source=pool.read(directory/'source.json');abi=pool.load_abi(artifact_root)
    bus.bytes=client.unpack(saved['ram_overlay'])
    bus.code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    arch.daif=int(saved['software_DAIF'],16)
    frame=pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def run(args):
    out=args.output;out.mkdir(parents=True,exist_ok=True)
    assert not(out/'checks.json').exists(),'completed new-input result exists'
    pool.write(out/'experiment.json',dict(
        hypothesis='the complete original93db8 helper can register its512KiB runtime region and remaining method region on this same cold service Bus; subsequent real allocations need no allocation-return ABI',
        expected='real method global publisher, full boot helper return, actual locked allocations matching independent high-end split model',
        reject='replace an existing heap, import other Bus RAM, reset resource inventories, or claim software region/guard as device values',
        software_region=dict(base=hex(REGION),size=SIZE),native_guard='preserve actual missing9f328 Frame before LAB guard'))
    h=MethodHeap(args);bus=h.bus;ancestor=dict(bus.bytes)
    for a,n in [(REGION,SIZE),(STACK,0x10000),(GLOBAL,8),(MUTEX,8),(METHOD_GLOBAL,8),(GUARD,8)]:
        assert all(a+j not in bus.bytes for j in range(n)),('existing input',hex(a))
    bus.put(REGION,b'\xCC'*SIZE);bus.put(STACK,b'\xCC'*0x10000)
    bus.put(GLOBAL,bytes(8));bus.put(MUTEX,bytes(8))
    static=pool.read_va(h.raw,h.image['segments'],0xD8900,0x1000)
    assert static==bytes(0x1000)and all(0xD8900+j not in bus.bytes for j in range(0x1000))
    bus.put(0xD8900,static)
    pool.write(out/'source.json',dict(words=h.words,target_UUID=h.image['uuid'],
        entry='93db8',full_return='93f48',runtime_registration='93df8',method_publisher='93e78',
        runtime_heap=dict(context=hex(RUNTIME),global_pointer=hex(GLOBAL),cold_mutex=hex(MUTEX)),
        method_heap=dict(context=hex(METHOD),global_pointer=hex(METHOD_GLOBAL),outer=hex(OUTER)),
        software_region=dict(address=hex(REGION),size=SIZE,initial='CC',native_boot_ownership_known=False),
        static_region=dict(address='d8900',size=0x1000,source='target file-backed zeros; first-use component'),
        guard=dict(address=hex(GUARD),LAB=hex(LAB_GUARD),native_entropy_known=False),
        cold_runtime_globals='explicit first-use unowned runtime mutex and NULL heap; method pointer remains absent until target publisher',
        cold_method_mutex='50a418 static owner word admitted only after preserving actual9bae8 missing read; target helper initializes its remaining fields',
        previous_allocations='external finite allocation-return objects retained; no prior heap global or metadata replaced'))
    boot=h.frame(0x93DB8,REGION);boot.x[1]=SIZE
    strict=h.stage('native-boot-heap-guard-boundary',boot,RETURN,missing=(1,0x9F328,GUARD))
    pool.write(out/'native-guard-frame.json',dict(frame=pool.frame_json(strict),error=int(strict.error),detail=hex(strict.detail)))
    bus.put(GUARD,LAB_GUARD.to_bytes(8,'little'))
    boot=h.stage('complete-two-real-heaps-and-boot-helper-return',strict,RETURN,
        missing=(2,0xA54A4,0xA54A4))
    boot=h.stage('heap-registration-shared-epilogue-and-full-return',boot,RETURN,
        missing=(2,0xA563C,0xA563C))
    boot=h.stage('complete-method-region-and-reserved-allocation',boot,RETURN,
        missing=(1,0x9BAE8,OUTER+8))
    assert all(OUTER+8+j not in bus.bytes for j in range(8))
    bus.put(OUTER+8,bytes(8))
    boot=h.stage('complete-method-heap-under-cold-static-mutex',boot,RETURN)
    assert boot.x[0]==0 and boot.sp==SP
    assert pool.value(bus,GLOBAL)==RUNTIME and pool.value(bus,METHOD_GLOBAL)==METHOD
    assert pool.value(bus,OUTER,4)==1
    assert(pool.value(bus,OUTER+0x10),pool.value(bus,OUTER+0x18))==(REGION+RUNTIME_BYTES,SIZE-RUNTIME_BYTES)
    so=out/'reference.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(so.resolve()))
    lib.method_heap_first.argtypes=[C.c_uint64];lib.method_heap_first.restype=C.c_uint64
    lib.method_heap_end.argtypes=[C.c_uint64,C.c_uint64];lib.method_heap_end.restype=C.c_uint64
    lib.method_heap_pop.argtypes=[C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64,C.POINTER(C.c_uint64)];lib.method_heap_pop.restype=C.c_uint64
    first=lib.method_heap_first(REGION+RUNTIME_BYTES)
    remaining=C.c_uint64(lib.method_heap_end(REGION+RUNTIME_BYTES,SIZE-RUNTIME_BYTES)-first)
    header=C.c_uint64();reserved=lib.method_heap_pop(first,C.byref(remaining),4,C.byref(header))
    assert pool.value(bus,reserved-8)==header.value and pool.value(bus,first)==remaining.value|1
    allocations=[]
    for request in (0x58,0x20):
        f=h.stage('real-operator-new-'+hex(request)[2:],h.frame(0x940B4,request),RETURN)
        expected=lib.method_heap_pop(first,C.byref(remaining),request,C.byref(header))
        assert f.x[0]==expected and f.sp==SP
        assert pool.value(bus,expected-8)==header.value and pool.value(bus,first)==remaining.value|1
        allocations.append(dict(request=request,address=hex(expected),block_bytes=header.value&~3))
    # Earlier resource objects and released class/region locks keep their state.
    assert all(bus.bytes[a]==v for a,v in ancestor.items()),'heap installation changed pre-existing component RAM'
    check=dict(status='PASS',new_original_instructions=sum(r['instructions']for r in h.rows),
        complete_boot_region_helper_returned=True,runtime_heap=hex(RUNTIME),method_heap=hex(METHOD),
        method_region=hex(REGION+RUNTIME_BYTES),method_region_size=SIZE-RUNTIME_BYTES,
        reserved_boot_allocation=hex(reserved),real_locked_allocations=allocations,
        allocation_return_services_used=0,independent_C_region_and_split=True,
        old_resource_objects_and_locks_preserved=True,native_guard_known=False,native_boot_region_known=False,
        old_parent_inputs_reexecuted=0,caller_pending=pool.frame_json(h.pending),stages=h.rows)
    pool.write(out/'checkpoint.json',dict(source_checkpoint=os.path.relpath(args.parent/'checkpoint.json',out),
        lifecycle='COLD_SERVICE_BUS_WITH_REAL_RUNTIME_AND_METHOD_HEAPS',frame=pool.frame_json(h.pending),
        frame_error=int(h.pending.error),frame_detail=hex(h.pending.detail),ram_overlay=pool.pack_overlay({},bus.bytes),
        check=check,native_guard_frame='native-guard-frame.json',software_DAIF=hex(h.arch.daif)))
    pool.write(out/'checks.json',check);print(__import__('json').dumps(check,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('parent','../../ane-semaphore-pool'),
        ('base-map','../../ane-target-task/dma-map'),('output','../../ane-method-heap')]:
        parser.add_argument('--'+name,type=Path,default=Path(default))
    run(parser.parse_args())
