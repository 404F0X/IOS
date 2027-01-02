"""One new worker lifecycle: real constructors/heap -> ready -> block creator -> SVC -> worker."""
import argparse
import ctypes
from dataclasses import asdict
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane'))
from check_handler import Memory
from ane_inspect import macho
from ipc_buffer_validation import read_va
import handler_adapter
from machine import WorkerState


class WorkerMemory(Memory):
    def __init__(self,raw):
        super().__init__(raw)
        self.atomic_active=False
        self.events=[]

    def atomic_begin(self):
        assert not self.atomic_active
        self.atomic_active=True

    def atomic_end(self):
        self.atomic_active=False

    def emit(self,row):
        assert row[0]=='event' and row[2] in (3,4,5),row
        if row[2] in (4,5):
            assert self.atomic_active
            self.atomic_end()
        self.events.append(row)
        return True


def checkpoint(frame,arch,bus):
    arch.capture_active_sp(frame)
    result=dict(frame=dict(x=[hex(v) for v in frame.x],pc=hex(frame.pc),sp=hex(frame.sp),
        nzcv=hex(frame.nzcv),q=bytes(frame.q).hex()),architecture=asdict(arch),ram=[])
    keys=sorted(bus.bytes)
    k=0
    while k<len(keys):
        end=k+1
        while end<len(keys) and keys[end]==keys[end-1]+1:
            end+=1
        result['ram'].append(dict(address=hex(keys[k]),data=bytes(bus.bytes[a] for a in keys[k:end]).hex()))
        k=end
    return result


def check(payload,source_checkpoint,artifact_root,map_directory,output,
          prepare_owner=None,return_after_construct=False):
    raw=payload.read_bytes()
    parsed=macho(raw)
    saved=json.loads(source_checkpoint.read_text())
    bus=WorkerMemory(raw)
    # Preserve the accepted blocked sender/barrier RAM as an explicit input.
    # This is a NEW creator-thread invocation, not continuation of the old Frame.
    for region in saved['ram']:
        bus.put(int(region['address'],16),bytes.fromhex(region['data']))
    creator,creator_context,creator_stats=0x3D0000,0x3D1000,0x3D2000
    stack_bottom,stack_top=0x3D4000,0x3D9000
    owner,pool,start_event,index_queue,cells,holder,terminator=tuple(0x3E0000+n*0x1000 for n in range(7))
    manager=0x200000
    creator_wait=0x3E7000
    heap,block,block_size=0x600000,0x610000,0x10000
    inputs=[]
    def put(address,data,why):
        bus.put(address,data)
        inputs.append(dict(address=hex(address),size=len(data),description=why))
    def field(address,fmt,value,why):
        put(address,struct.pack(fmt,value),why)
    for address,size,label in ((creator,0xB0,'upstream creator thread'),
            (creator_context,0x348,'upstream creator context; target vector overwrites it'),
            (creator_stats,0x40,'upstream creator accounting object'),
            (stack_bottom,stack_top-stack_bottom,'creator stack'),
            (owner,0x100,'pre-existing worker pool owner'),(pool,0xF0,'one pre-existing free wrapper slot'),
            (start_event,8,'wrapper startup event, initially zero'),(index_queue,0x38,'free-wrapper-index queue'),
            (cells,9,'one queued free wrapper index'),(holder,8,'upstream owner handle'),
            (terminator,8,'manager endpoint array terminator'),(heap,0x100,'pre-existing runtime/primary heap'),
            (creator_wait,8,'distinct creator wait event, initially unsignalled'),
            (block,block_size+8,'single finite free block; allocations split it in target code')):
        put(address,bytes(size),label)
    for address,size,label in ((0x332000,0x40,'upstream thread registry capacity8'),
            (0x50A5B8,0x400,'upstream empty ready-list heads'),
            (0x50AB08,0x60,'upstream accounting initial mode/nesting/counters')):
        put(address,bytes(size),label)
    fields=[(creator+0x10,'<Q',0),(creator+0x28,'<B',63),(creator+0x29,'<B',63),
        (creator+0x2A,'<B',0),(creator+0x2B,'<B',1),(creator+0x48,'<Q',creator_context),
        (creator+0xA8,'<Q',creator_stats),(0xD9E28,'<Q',creator),(0xD9E08,'<Q',0),
        (0x332000,'<Q',creator),(0x332008,'<Q',0x310000),(0x50AE18,'<I',8),
        (0x50A5A4,'<B',1),(0x50A5A8,'<Q',0),(0x50A5B0,'<I',0),
        (0x50A9B8,'<B',1),(0x50A9C8,'<Q',0),(0x50AC70,'<Q',0),
        (0x50AC68,'<Q',0),
        (0x50AC28,'<I',1),(0x50AC34,'<I',0),(0x50ACB0,'<H',0),
        (0x50A408,'<Q',heap),(0x50A418,'<Q',0),(0x50AE20,'<Q',heap),
        (heap+0x90,'<Q',block),(block,'<Q',block_size|1),
        (block+block_size-8,'<Q',block_size),(block+block_size,'<Q',2),
        (owner+0x78,'<Q',pool),(owner+0x80,'<Q',index_queue),(owner+0x90,'<Q',1),
        (0x5087A0,'<Q',owner),
        (pool+0x70,'<Q',start_event),(index_queue,'<I',1),(index_queue+8,'<Q',8),
        (index_queue+0x14,'<I',1),(index_queue+0x18,'<Q',cells),
        (cells,'<B',1),(holder,'<Q',owner),(manager+0x60,'<Q',terminator),
        (manager+0x90,'<I',0x74)]
    for priority in range(64):
        head=0x50A5B8+priority*16
        fields.append((head+8,'<Q',head))
    for address,fmt,value in fields:
        field(address,fmt,value,'explicit finite upstream field')
    put(manager+0x18,b'ANE endpoint worker\0'.ljust(32,b'\0'),'explicit manager worker name')
    put(0xD9D08,read_va(raw,parsed['segments'],0xD9D08,0x60),'target timer boot bytes, explicit offset/sign initial assumption')
    abi=handler_adapter.load_abi(artifact_root)
    frame=abi.Frame()
    frame.x[:]=[0x100+n for n in range(31)]
    frame.sp=stack_top
    address=ctypes.addressof(frame)
    arch=WorkerState(sp_el0=stack_top,sp_el1=0xEBA70,daif=0,
        tpidrro_el0=creator_context,cpacr_el1=0x300000,fpsr=0,fpcr=0,
        vbar_el1=0x92800,cntpct_el0=0x123450)
    observations=[]
    internal_exceptions=[]
    output.mkdir(parents=True,exist_ok=True)
    def get(a,n):
        return int.from_bytes(bytes(bus.bytes[a+k] for k in range(n)),'little')
    def resume(boundary,label):
        while True:
            stop=handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                    map_directory=map_directory,boundary=boundary)
            if frame.error!=2 or frame.pc!=0x9B764:
                break
            arch.capture_active_sp(frame)
            svc=arch.enter_svc(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
            handler_adapter.run(bus,arch,frame,artifact_root=artifact_root,
                                map_directory=map_directory,boundary=0x92D60)
            if frame.error or frame.pc!=0x92D60:
                break
            ret=arch.eret(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
            internal_exceptions.append(dict(svc=svc,eret=ret))
        observations.append(dict(label=label,pc=hex(frame.pc),error=int(frame.error),
            x0=hex(frame.x[0]),lr=hex(frame.x[30]),sp=hex(frame.sp),stop=stop))
        (output/'checkpoint.json').write_text(json.dumps(checkpoint(frame,arch,bus),indent=2)+'\n')
        (output/'trace.json').write_text(json.dumps(dict(observations=observations,inputs=inputs,
            failed_beat=getattr(bus,'failed_beat',None),accesses=bus.accesses,events=bus.events),indent=2)+'\n')
        assert frame.error==0 and frame.pc==boundary,observations[-1]
    # Real ready insertion also produces the initial creator's queue links/mask.
    frame.pc,frame.x[0],frame.x[1],frame.x[30]=0x9B66C,creator,63,0x400100
    resume(0x400100,'real upstream creator ready insertion')
    owner_produced={}
    if prepare_owner is not None:
        owner_produced=prepare_owner(bus,arch,frame,resume)
        pool=owner_produced['pool']
    frame.pc,frame.x[19],frame.x[20],frame.x[24],frame.x[8]=0x23A94,manager,0x100,holder,0
    factory_marker=len(bus.accesses)
    resume(0x23AC4,'manager thread publication after full factory/wrapper/thread construction')
    wrapper=pool
    thread=get(manager+0x108,8)
    assert get(wrapper+0x48,8)==thread
    context=get(thread+0x48,8)
    worker_stack,worker_stack_size=get(thread+0x38,8),get(thread+0x40,8)
    assert get(thread+0x2A,1)==0
    assert get(context,8)==wrapper and get(context+8,8)==0x38738
    assert get(context+0xF8,8)==worker_stack+worker_stack_size
    assert get(context+0x100,8)==0x9C254 and get(context+0x108,4)==4
    assert get(thread+0x28,1)==5 and get(0x50A5A8,8)==((1<<63)|(1<<5)|owner_produced.get('extra_ready_mask',0))
    assert get(0x50A5B0,4)==2+owner_produced.get('extra_ready_count',0)
    constructor_writes=[r for r in bus.accesses[factory_marker:] if r[0]=='w']
    (output/'constructed-checkpoint.json').write_text(json.dumps(checkpoint(frame,arch,bus),indent=2)+'\n')
    if return_after_construct:
        return dict(frame=frame,bus=bus,arch=arch,wrapper=wrapper,thread=thread,
                    context=context,owner=owner,owner_produced=owner_produced,
                    observations=observations,inputs=inputs,resume=resume)
    # A new explicit full wait-service invocation on a distinct unsignalled event.
    # Its actual lock/CAS/wait-descriptor writer supplies all lower-helper arguments.
    frame.pc,frame.x[0],frame.x[30]=0x9AB1C,creator_wait,0x400200
    resume(0x9B764,'real full creator wait/block/remove-ready/scheduler reaches SVC')
    assert get(creator+0x2A,1)==3 and get(0x50A5A8,8)==1<<5
    arch.capture_active_sp(frame)
    exception=arch.enter_svc(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
    resume(0x947EC,'real vector reaches existing selector with constructed worker')
    resume(0x92D60,'real selector consumes produced ready/context and restores worker')
    assert get(0xD9E28,8)==thread and arch.tpidrro_el0==context
    assert arch.elr_el1==0x9C254 and arch.sp_el0==worker_stack+worker_stack_size
    assert frame.x[0]==wrapper and frame.x[1]==0x38738
    returned=arch.eret(frame,int.from_bytes(raw[frame.pc+0x4000:frame.pc+0x4004],'little'))
    resume(0xA4490,'actual new-thread trampoline/worker entry reaches accounting query service')
    assert ctypes.addressof(frame)==address
    assert frame.x[0]==get(thread+0x10,8) and frame.x[1]==2
    assert get(0x31002A,1)==3 and get(0x342000,8)==0x310000
    assert get(0x340010,4)==0 and get(0x340014,4)==1
    report=dict(status='PASS',cases=1,reused_blocked_sender_ram=str(source_checkpoint),
        fresh_creator_invocation=True,same_frame_and_bus=True,observations=observations,
        produced=dict(wrapper=hex(wrapper),thread=hex(thread),context=hex(context),
            stack=hex(worker_stack),stack_size=hex(worker_stack_size),priority=get(thread+0x28,1),
            worker_entry='0x38738',manager_callback='0x23c84',ready_mask_before_wait=hex((1<<63)|(1<<5)),
            ready_mask_after_wait=hex(1<<5),current_thread=hex(get(0xD9E28,8))),
        actual_heap_calls=[r for r in bus.accesses if r[0]=='w' and r[1] in (0x9A444,0x9A480,0x9F790)],
        constructor_writes=constructor_writes,exception=exception,eret=returned,
        internal_exceptions=internal_exceptions,
        next=dict(pc=hex(frame.pc),x0=hex(frame.x[0]),x1=hex(frame.x[1]),lr=hex(frame.x[30]),
            service='A4490(thread_id, accounting_selector=2): accumulated tick query'),
        barrier=dict(queued=True,read_index=0,write_index=1,replied=False),
        provenance='Creator thread/stack/context, pre-existing empty wrapper pool/one free index, heap free block and explicit manager parameters are finite upstream inputs. Worker thread/context/stack allocations, object fields/ready links, selector inputs and worker entry come from real instructions. Accepted blocked sender RAM is reused; old exception Frame is not resumed.',
        explicit_inputs=inputs,events=bus.events)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,wrapper=hex(wrapper),thread=hex(thread),
        context=hex(context),worker_entry='0x38738',next_pc=hex(frame.pc),barrier_replied=False)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--payload',required=True,type=Path)
    p.add_argument('--source-checkpoint',required=True,type=Path)
    p.add_argument('--artifact-root',required=True,type=Path)
    p.add_argument('--map-directory',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.source_checkpoint,a.artifact_root,a.map_directory,a.output)
