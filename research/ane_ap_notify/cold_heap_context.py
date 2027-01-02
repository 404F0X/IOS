"""Fresh pre-pool software context with real RTKit publishers and both heaps.

No previous pool/heap RAM is imported. The bootstrap record, finite registry,
call stack, region and entropy are explicit software inputs; heap and subsequent
resource allocations execute firmware code.
"""
from __future__ import annotations
import argparse
import ctypes as C
import subprocess
import types
from pathlib import Path
import method_heap as heap

pool, client, thread = heap.pool, heap.client, heap.thread
THREAD, REGISTRY = 0x7C300000, 0x7C301000
STACK, SP, RETURN = 0x7D400000, 0x7D40FF00, 0x7D410000


def original(bus,arch,initial,ram,final,expected,accesses,trace):
    # A plain LDR can be reached repeatedly before its final missing input.
    # End the independent execution at that invocation, rather than the first
    # successful lock-owner read at the same PC. Never reexecute the target.
    visits=1
    if int(final['pc'],16)==0x9BAE8:
        visits+=sum(a[0]=='r' and a[1]==0x9BAE8 for a in accesses)
    return thread.original(bus,arch,initial,ram,final,expected,accesses,trace,
                           stop_pc_visits=visits)


class Context:
    stage = types.FunctionType(thread.Thread.stage.__code__,
        dict(thread.Thread.stage.__globals__,original=original),
        argdefs=thread.Thread.stage.__defaults__)

    def __init__(self, args):
        self.args, self.out, self.rows, self.inputs = args, args.output, [], []
        self.abi = pool.load_abi(args.artifact_root)
        self.code, self.words, self.raw, self.image = heap.build(
            args.payload, args.artifact_root, args.base_map, self.out/'map')
        self.bus = pool.WorkerMemory(self.raw)
        self.bus.code, self.bus.storage_admissions = self.code, []
        self.arch = thread.Architecture()
        self.arch.software_irq = True
        self.pending = self.abi.Frame()
        self.engine = self.abi.Native(self.bus, self.arch, self.pending, self.out/'map/map.so')
        previous_write = self.bus.write

        def write(address, data):
            for lo, hi in ((heap.RUNTIME, heap.RUNTIME+0xC8),
                           (heap.OUTER, heap.OUTER+0x118),
                           (heap.METHOD_GLOBAL, heap.METHOD_GLOBAL+8)):
                if lo <= address and address+len(data) <= hi:
                    missing = [a for a in range(address, address+len(data)) if a not in self.bus.bytes]
                    for a in missing:
                        self.bus.bytes[a] = 0xCC
                    if missing:
                        self.bus.storage_admissions.append(dict(pc=hex(self.bus.pc),address=hex(address),size=len(data)))
            return previous_write(address, data)
        self.bus.write = write

    def frame(self, pc):
        frame = self.abi.Frame()
        frame.pc, frame.sp, frame.x[30] = pc, SP, RETURN
        return frame

    def admit(self, address, data, role):
        assert all(address+i not in self.bus.bytes for i in range(len(data)))
        self.bus.put(address, data)
        self.inputs.append(dict(address=hex(address), size=len(data), role=role,
                                data=data.hex() if len(data)<=32 else 'backing'))

    def file_initial(self, address, size, role):
        data = pool.read_va(self.raw, self.image['segments'], address, size)
        self.admit(address, data, role+'; target file initializer')
        return data


def restore_checkpoint(payload, artifact_root, directory):
    saved, source = pool.read(directory/'checkpoint.json'), pool.read(directory/'source.json')
    abi = pool.load_abi(artifact_root)
    bus = pool.WorkerMemory(payload.read_bytes())
    bus.bytes = client.unpack(saved['ram_overlay'])
    bus.code = {int(w[0],16):bytes.fromhex(w[1]) for w in source['words']}
    bus.storage_admissions = []
    arch = thread.Architecture()
    arch.software_irq, arch.daif = True, int(saved['software_DAIF'],16)
    frame = pool.restore_frame(abi,saved['frame'],saved['frame_error'],int(saved['frame_detail'],16))
    return saved,bus,arch,frame,abi.Native(bus,arch,frame,directory/'map/map.so')


def run(args):
    out = args.output
    out.mkdir(parents=True,exist_ok=True)
    assert not (out/'checks.json').exists(), 'completed new-input result exists'
    pool.write(out/'experiment.json',dict(
        hypothesis='real thread ID/current writers and real93db8 heaps can initialize on a fresh software Bus before any resource pool or callback registry; later pools can use true allocation and base constructors',
        expected='no preexisting pool/registry globals, no allocation/base return services; actual thread/global/heap publishers and full helper return',
        reject='import another Bus RAM, seed registry guard1, reset live inventories, or call software bootstrap state native boot',
        ABI='postallocation/post-runtime-registration software thread; finite registry; region/guard/stack/DAIF80'))
    h = Context(args)
    b = h.bus
    assert h.image['uuid']==['ccdf9835-1b7b-3e14-b2f9-a57ed24f0167']
    assert not b.bytes
    h.admit(STACK,b'\xCC'*0x10000,'fresh software function-call stack')
    h.admit(THREAD,b'\xCC'*0xB0,'software bootstrap thread backing; target9b258 sizeb0, actual9b28c clears')
    record=h.frame(0x9B280)
    record.x[19]=THREAD
    h.stage('fresh-bootstrap-thread-record-clear',record,0x9B290)
    assert h.file_initial(0xD9E28,8,'first-thread current slot') == (4).to_bytes(8,'little')
    h.admit(REGISTRY,bytes(16),'finite two-entry empty thread registry backing')
    h.admit(0x50AE10,REGISTRY.to_bytes(8,'little'),'finite thread registry pointer')
    h.admit(0x50AE18,(2).to_bytes(4,'little'),'finite registry capacity')
    h.admit(0x50A9C8,bytes(8),'fresh registry mutex S_ZEROFILL owner0')
    h.admit(0x50A5A0,bytes(4),'fresh thread-ID lookup critical word0')
    registration=h.frame(0x9B3E0)
    registration.x[19]=THREAD
    h.stage('fresh-thread-ID-registry-publication',registration,0x9B474)
    assert pool.value(b,REGISTRY)==THREAD and pool.value(b,THREAD+0x10)==0
    current=h.frame(0x9B550)
    current.x[19],current.x[27]=THREAD,0
    current=h.stage('actual-first-thread-current-page',current,0x9B554)
    current.pc=0x9B57C
    h.stage('actual-first-thread-current-publication',current,0x9B588)
    assert pool.value(b,0xD9E28)==THREAD and pool.value(b,0x50A9C8)==0

    h.admit(heap.REGION,b'\xCC'*heap.SIZE,'explicit software CC region, not device boot physical ownership')
    h.admit(heap.GLOBAL,bytes(8),'first-use runtime heap pointer0')
    h.admit(heap.MUTEX,bytes(8),'first-use runtime mutex owner0')
    assert h.file_initial(0xD8900,0x1000,'first-use static runtime region')==bytes(0x1000)
    boot=h.frame(0x93DB8)
    boot.x[0],boot.x[1]=heap.REGION,heap.SIZE
    boot=h.stage('native-entropy-boundary',boot,RETURN,missing=(1,0x9F328,heap.GUARD))
    pool.write(out/'native-guard-frame.json',dict(frame=pool.frame_json(boot),error=int(boot.error),detail=hex(boot.detail)))
    h.admit(heap.GUARD,heap.LAB_GUARD.to_bytes(8,'little'),'explicit software guard; native entropy remains missing')
    boot=h.stage('real-two-heap-initialization-to-first-method-mutex',boot,RETURN,missing=(1,0x9BAE8,heap.OUTER+8))
    h.admit(heap.OUTER+8,bytes(8),'method mutex cold owner0 after preserving actual missing read')
    boot=h.stage('complete-real-heap-helper-before-any-pool',boot,RETURN)
    assert boot.x[0]==0 and boot.sp==SP
    assert pool.value(b,heap.GLOBAL)==heap.RUNTIME and pool.value(b,heap.METHOD_GLOBAL)==heap.METHOD
    assert pool.value(b,heap.OUTER+8)==pool.value(b,heap.MUTEX)==0
    forbidden=[0x50858C,0x508728,0x508730,0x508738,0x508740,0x508758,0x508760]
    assert all(address not in b.bytes for address in forbidden), 'pre-pool context depended on a pool or callback registry'
    library=out/'reference.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),str(Path(__file__).with_name('method_heap.c'))],check=True)
    lib=C.CDLL(str(library.resolve()))
    lib.method_heap_first.argtypes=[C.c_uint64];lib.method_heap_first.restype=C.c_uint64
    lib.method_heap_end.argtypes=[C.c_uint64,C.c_uint64];lib.method_heap_end.restype=C.c_uint64
    lib.method_heap_pop.argtypes=[C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64,C.POINTER(C.c_uint64)];lib.method_heap_pop.restype=C.c_uint64
    base,size=heap.REGION+heap.RUNTIME_BYTES,heap.SIZE-heap.RUNTIME_BYTES
    first=lib.method_heap_first(base)
    remaining=C.c_uint64(lib.method_heap_end(base,size)-first)
    header=C.c_uint64()
    reserved=lib.method_heap_pop(first,C.byref(remaining),4,C.byref(header))
    assert pool.value(b,reserved-8)==header.value and pool.value(b,first)==remaining.value|1
    assert pool.value(b,heap.METHOD+0x90)==first
    source=dict(words=h.words,UUID=h.image['uuid'],inputs=h.inputs,
        actual_publishers=dict(thread_ID='9b468/46c',current_thread='9b584',runtime_heap='9f408',method_heap='93e78'),
        untouched_prepool_globals=[hex(a)for a in forbidden],new_allocation_return_services=0,new_base_return_services=0)
    pool.write(out/'source.json',source)
    check=dict(status='PASS',new_original_instructions=sum(r['instructions']for r in h.rows),
        thread=hex(THREAD),thread_ID=0,current_published=True,complete_heap_helper_returned=True,
        runtime_heap=hex(heap.RUNTIME),method_heap=hex(heap.METHOD),method_free_bytes=remaining.value,
        actual_reserved_allocation=hex(reserved),independent_C_region_and_reserved_block=True,
        old_Bus_RAM_loaded=False,allocation_return_services=0,base_return_services=0,
        callback_registry_and_pools_absent=True,software_ABI=source['inputs'],stages=h.rows)
    pool.write(out/'checkpoint.json',dict(lifecycle='FRESH_SOFTWARE_PREPOOL_CONTEXT_WITH_REAL_THREAD_PUBLISHERS_AND_HEAPS',
        frame=pool.frame_json(boot),frame_error=int(boot.error),frame_detail=hex(boot.detail),
        ram_overlay=pool.pack_overlay({},b.bytes),software_DAIF=hex(h.arch.daif),check=check))
    pool.write(out/'checks.json',check)
    print(__import__('json').dumps({k:v for k,v in check.items()if k not in ('software_ABI','stages')},indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for name,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('artifact-root','../recovered-artifacts'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-cold-heap-context')]:
        parser.add_argument('--'+name,type=Path,default=Path(default))
    run(parser.parse_args())
