"""Check callback registration against saved target accesses; never run guest."""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,struct,subprocess,types
from pathlib import Path
from mmu_block import walk_s1e1

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_size_t,C.POINTER(C.c_ubyte))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_size_t,C.POINTER(C.c_ubyte))
Invoke=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))
class Bus(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write),('invoke',Invoke)]
class Result(C.Structure):
    _fields_=[(n,U)for n in ('x0','head_slot','node','existing_nodes','stop_pc','stop_address')]+[
        ('completed',C.c_uint32),('stop_kind',C.c_uint32)]

def load(path):
    with (gzip.open(path,'rt')if path.suffix=='.gz'else path.open())as f:return json.load(f)
def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')
def fetch(row):return row[0]=='r'and row[1]==row[2]and row[3]==4
def image(raw):
    segments=[];stacks=[];position=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,size=struct.unpack_from('<II',raw,position)
        if command==0x19:
            name=raw[position+8:position+24].rstrip(b'\0').decode()
            va,_,off,length=struct.unpack_from('<QQQQ',raw,position+24)
            segments.append((name,va,off,length))
            for i in range(struct.unpack_from('<I',raw,position+64)[0]):
                p=position+72+80*i;section=raw[p:p+16].rstrip(b'\0').decode()
                if 'stack'in section:
                    a,n=struct.unpack_from('<QQ',raw,p+32);stacks.append((a,a+n,section))
        position+=size
    return segments,stacks

class Memory:
    def __init__(self,target,source,raw):
        self.blocks=[(int(r['address'],16),bytearray.fromhex(r['data']))for r in target['initial_ram']]
        self.raw=raw;self.source=source;self.segments,self.stacks=image(raw)
        self.ranges=target['file_data_ranges'];self.arch=types.SimpleNamespace(**target['initial_architecture'])
    def physical(self,address,width):
        for base,data in self.blocks:
            if base<=address and address+width<=base+len(data):return bytes(data[address-base:address-base+width])
        text=next(s for s in self.segments if s[0]=='__TEXT');va=address-int(self.source['code_base'],16)
        if text[1]<=va and va+width<=text[1]+text[3]:
            p=text[2]+va-text[1];return self.raw[p:p+width]
        if any(lo<=address and address+width<=hi for lo,hi in self.ranges):
            va=address-int(self.source['data_delta'],16)
            segment=next(s for s in self.segments if s[1]<=va and va+width<=s[1]+s[3])
            p=segment[2]+va-segment[1];return self.raw[p:p+width]
        raise KeyError(('missing physical backing',hex(address)))
    def pa(self,address,kind):return walk_s1e1(self,self.arch,address,kind)['pa']
    def read(self,address,width):
        return b''.join(self.physical(self.pa(address+j,'r'),1)for j in range(width))
    def write(self,address,data):
        for j,value in enumerate(data):
            pa=self.pa(address+j,'w')
            for base,block in self.blocks:
                if base<=pa<base+len(block):block[pa-base]=value;break
            else:raise KeyError(('write backing missing',hex(pa)))
    def stack(self,address):return any(a<=address<b for a,b,_ in self.stacks)

def check_receipt(args):
    args.output.mkdir(parents=True,exist_ok=True)
    prefix_name='actual-config-wrapper-before-thread-factory-code-955bc'
    tail_name='actual-config-wrapper-before-thread-factory-constant-d8838'
    source=load(args.targets/'source.json');prefix=load(args.targets/(prefix_name+'.json.gz'))
    target=load(args.targets/(tail_name+'.json.gz'));raw=args.payload.read_bytes();access=target['accesses']
    def at(pc,start=0):return next(i for i in range(start,len(access))if fetch(access[i])and access[i][1]==pc)
    end=at(int(prefix['initial_frame']['x'][30],16))
    service_specs=[(0x955fc,0xa575c,0x95600),(0x95614,0x9baa8,0x95618),(0x95638,0x9b964,0x9563c)]
    services={at(pc)+1:dict(pc=pc,target=callee,stop=at(resume,at(pc)+1))for pc,callee,resume in service_specs}
    node=next(r[2]for r in access[:end]if r[0]=='w'and r[1]==0x95610)
    inputs=dict(hypothesis='955F4..9563C reads its current event-list slot, allocates and initializes a callback node, locks, appends and unlocks',
        prefix=prefix_name,tail=tail_name,scope='955BC type filter and resumable955F4..9563C algorithm; no stack or compiler-epilogue emulation',
        entry=target['initial_frame'],return_boundary=hex(int(prefix['initial_frame']['x'][30],16)),
        service_ABI='external allocation/mutex callees consume their own cached original accesses and actual allocation receipt; they are not independently implemented by this C list model',
        allocation_receipt=dict(target='0xa575c',size=16,node=hex(node),source='actual95610 STP destination after original allocator return'),
        services=[dict(pc=hex(v['pc']),target=hex(v['target']),start=k,stop=v['stop'])for k,v in services.items()],
        words=[row for row in source['words']if 0x955bc<=int(row[0],16)<0x95650 or 0xa575c<=int(row[0],16)<0xa5764],
        parent_guest_replay=0,new_guest_instructions=0,Unicorn_runs=0,new_RAM_inputs=0)
    save(args.output/'input.json',inputs)
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_suffix('.c').with_name('mmu_runtime_callbacks.c')),'-o',str(args.output/'callbacks.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'callbacks.so').resolve()))
    lib.ane_callback_register.argtypes=[C.POINTER(Bus),U,C.c_uint32,C.POINTER(Result)]
    lib.ane_callback_register_resume955f4.argtypes=[C.POINTER(Bus),U,U,C.c_uint32,C.POINTER(Result)]
    errors=[];guard_memory=Memory(prefix,source,raw);guard_writes=[]
    @Read
    def guard_read(_,pc,address,width,out):
        try:C.memmove(out,guard_memory.read(address,width),width);return 1
        except KeyError:return 0
    @Write
    def guard_write(_,pc,address,width,data):guard_writes.append([pc,address,width]);return 0
    @Invoke
    def guard_invoke(_,pc,callee,arg,out):errors.append(('unexpected prefix service',pc,callee));return 0
    guard_bus=Bus(None,guard_read,guard_write,guard_invoke);guard=Result()
    g=prefix['initial_frame'];guard_status=lib.ane_callback_register(C.byref(guard_bus),int(g['x'][0],16),int(g['x'][1],16),C.byref(guard))
    memory=Memory(target,source,raw);operations=[];i=0
    while i<end:
        if i in services:
            service=services[i];operations.append(('service',service,access[i:service['stop']]));i=service['stop'];continue
        row=access[i]
        if not fetch(row)and row[0]in ('r','w')and 0x955f4<=row[1]<0x95640:operations.append((row[0],row))
        i+=1
    cursor=0;written=[];services_seen=[]
    def consume(kind):
        nonlocal cursor
        if cursor>=len(operations):raise AssertionError(('C produced extra operation',kind))
        operation=operations[cursor];cursor+=1
        if operation[0]!=kind:raise AssertionError(('operation kind',kind,operation[0]))
        return operation
    @Read
    def read(_,pc,address,width,out):
        try:
            _,row=consume('r');data=memory.read(address,width)
            if [pc,address,width,data.hex()]!=row[1:]:errors.append(('core read',row,[pc,address,width,data.hex()]))
            C.memmove(out,data,width);return 1
        except Exception as exc:errors.append(('read callback',str(exc)));return 0
    @Write
    def write(_,pc,address,width,data):
        try:
            _,row=consume('w');value=bytes(data[:width]);actual=['w',pc,address,width,value.hex()]
            written.append(actual);memory.write(address,value)
            if actual!=row:errors.append(('core write',row,actual))
            return 1
        except Exception as exc:errors.append(('write callback',str(exc)));return 0
    @Invoke
    def invoke(_,pc,callee,arg,out):
        try:
            _,service,rows=consume('service');expected_arg=int(target['initial_frame']['x'][0],16)if callee==0xa575c else 0x50a540
            services_seen.append([pc,callee,arg])
            if (pc,callee,arg)!=(service['pc'],service['target'],expected_arg):errors.append(('service arguments',pc,callee,arg,service))
            for row in rows:
                if fetch(row):continue
                if row[0]=='r':
                    actual=memory.read(row[2],row[3]).hex()
                    if actual!=row[4]:errors.append(('cached external read',row,actual))
                elif row[0]=='w':memory.write(row[2],bytes.fromhex(row[4]))
                else:raise AssertionError(('unexpected cached external operation',row))
            if out:
                if callee!=0xa575c:raise AssertionError('only allocator return consumed')
                out[0]=node
            return 1
        except Exception as exc:errors.append(('service callback',str(exc)));return 0
    bus=Bus(None,read,write,invoke);result=Result();f=target['initial_frame']
    status=lib.ane_callback_register_resume955f4(C.byref(bus),int(f['x'][0],16),int(f['x'][9],16),int(f['x'][8],16)&0xffffffff,C.byref(result))
    observed=dict(status=status,result={n:int(getattr(result,n))for n,_ in Result._fields_},direct_writes=written,
        service_calls=services_seen,consumed_operations=cursor,total_operations=len(operations),errors=errors,
        prefix_guard=dict(status=guard_status,result={n:int(getattr(guard,n))for n,_ in Result._fields_},writes=guard_writes))
    # Save the new C outcome before any comparison; target files stay read-only.
    save(args.output/'c-observed.json',observed)
    assert not errors,errors
    assert(guard_status,guard.stop_pc,guard.stop_address,guard.stop_kind,guard.completed)==(-1,0x955f4,0xd8838,1,0)
    assert not guard_writes and prefix['frame']['pc']==hex(guard.stop_pc)and prefix['detail']==hex(guard.stop_address)
    assert status==0 and result.completed==1 and result.x0==0 and cursor==len(operations)
    direct=[r for r in access[:end]if r[0]=='w'and 0x955bc<=r[1]<0x95650 and not memory.stack(r[2])]
    assert written==direct,('all direct nonstack writes',written,direct)
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        final=finals[base];assert len(block)==len(final)
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==final,('complete nonstack region',hex(base))
        compared+=len(block)
    head=memory.read(result.head_slot,8);payload=memory.read(result.node,16)
    assert int.from_bytes(head,'little')==node and int.from_bytes(payload[:8],'little')==int(f['x'][0],16)and payload[8:]==bytes(8)
    report=dict(status='PASS_CACHED_RUNTIME_CALLBACK_REGISTRATION',algorithm_range='955BC type filter;955F4..9563C resume tail',
        cached_return='955BC -> A5038 compiler epilogue ->84B0',cached_stage_final=target['frame']['pc'],
        actual_event_class=int(prefix['initial_frame']['x'][1],16),head_slot=hex(result.head_slot),node=hex(result.node),callback=hex(int(f['x'][0],16)),next='0x0',existing_nodes=result.existing_nodes,
        direct_nonstack_writes=len(written),direct_written_bytes=sum(r[3]for r in written),complete_nonstack_RAM_bytes=compared,
        cached_external_service_calls=len(services_seen),external_services_independent_C=False,
        prefix_missing_constant_guard='955F4 readD8838 strict matches cached original stop',
        parent_guest_replay=0,new_guest_instructions=0,Unicorn_runs=0,new_RAM_inputs=0)
    save(args.output/'checks.json',report);print(json.dumps(report))

class HeapResult(C.Structure):
    _fields_=[(n,U)for n in ('heap','extent_base','extent_size','sentinel','allocation',
                           'allocation_size','stop','missing','missing_size')]
class HeapBridgeResult(C.Structure):
    _fields_=[('registration',Result),('heap',HeapResult)]+[(n,U)for n in
        ('service_calls','allocation_calls','lock_calls','unlock_calls','unsupported_target')]+[('heap_error',C.c_int32)]

def check_heap(args):
    """Only initial RAM/Frame enter C; target writes are examined afterwards."""
    args.output.mkdir(parents=True,exist_ok=True)
    name='actual-config-wrapper-before-thread-factory-constant-d8838'
    source=load(args.targets/'source.json');target=load(args.targets/(name+'.json.gz'))
    raw=args.payload.read_bytes();f=target['initial_frame'];memory=Memory(target,source,raw)
    save(args.output/'heap-input.json',dict(
        hypothesis='existing boundary-tag allocator and serialized mutex C algorithms produce the callback node and all nonstack service writes from this same cached initial RAM',
        target=name,entry=f,allocator_request=16,
        algorithm='mmu_runtime_heap.c allocate/take_lock/drop_lock;955BC callback registration',
        inputs=['cached initial RAM','initial Frame','same-image admitted file bytes','initial architecture translation registers/profile'],
        cached_allocation_receipts=0,callee_effect_replay=0,new_RAM_inputs=0,new_guest_instructions=0,
        strict_branches=['unknown backing','heap global NULL first-use initialization','mutex contention/ownership slow path','heap integrity failure','guard mismatch','fatal/unknown callee']))
    directory=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(directory/'mmu_runtime_callbacks.c'),str(directory/'mmu_runtime_callbacks_heap.c'),'-o',str(args.output/'callbacks-heap.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-heap.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'callbacks-heap.so').resolve()))
    lib.ane_callback_register_heap_resume955f4.argtypes=[C.POINTER(Bus),U,U,C.c_uint32,C.POINTER(HeapBridgeResult)]
    errors=[];writes=[];reads=0
    @Read
    def read(_,pc,address,width,out):
        nonlocal reads
        try:
            data=memory.read(address,width);C.memmove(out,data,width);reads+=1;return 1
        except Exception as exc:errors.append(('read',hex(pc),hex(address),width,str(exc)));return 0
    @Write
    def write(_,pc,address,width,data):
        try:
            value=bytes(data[:width]);memory.write(address,value)
            writes.append(dict(pc=hex(pc),address=address,width=width,bytes=value.hex()));return 1
        except Exception as exc:errors.append(('write',hex(pc),hex(address),width,str(exc)));return 0
    # A NULL invoke pointer makes any attempted receipt/effect service absent.
    bus=Bus(None,read,write,Invoke());out=HeapBridgeResult()
    status=lib.ane_callback_register_heap_resume955f4(C.byref(bus),int(f['x'][0],16),
        int(f['x'][9],16),int(f['x'][8],16)&0xffffffff,C.byref(out))
    observed=dict(status=status,registration={n:int(getattr(out.registration,n))for n,_ in Result._fields_},
        heap={n:int(getattr(out.heap,n))for n,_ in HeapResult._fields_},
        services={n:int(getattr(out,n))for n in ('service_calls','allocation_calls','lock_calls','unlock_calls','unsupported_target','heap_error')},
        writes=writes,reads=reads,errors=errors)
    save(args.output/'heap-c-observed.json',observed)
    with gzip.open(args.output/'heap-c-memory.json.gz','wt')as stream:
        json.dump(dict(ram_overlay=[dict(address=hex(a),data=bytes(b).hex())for a,b in memory.blocks]),stream)
    # The original writes and final RAM are oracle-only, consumed after C.
    assert not errors,errors
    assert status==0 and out.registration.completed==1 and out.registration.x0==0,observed
    assert out.heap_error==0 and out.unsupported_target==0,observed
    return_pc=int(f['x'][30],16);access=target['accesses']
    end=next(i for i,r in enumerate(access)if fetch(r)and r[1]==return_pc)
    expected=[r for r in access[:end]if r[0]=='w'and not memory.stack(r[2])]
    actual=[[w['address'],w['width'],w['bytes']]for w in writes]
    assert actual==[[r[2],r[3],r[4]]for r in expected],('all nonstack ordered writes',actual,expected)
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete nonstack region',hex(base))
        compared+=len(block)
    registration=out.registration
    assert registration.node==out.heap.allocation
    assert int.from_bytes(memory.read(registration.head_slot,8),'little')==registration.node
    assert memory.read(registration.node,16)==int(f['x'][0],16).to_bytes(8,'little')+bytes(8)
    report=dict(status='PASS_INDEPENDENT_C_CALLBACK_HEAP_LIFECYCLE',cached_target=name,
        algorithm_scope='955F4..9563C plus complete used allocator/serialized mutex subcalls; stack excluded',
        node=hex(registration.node),head_slot=hex(registration.head_slot),callback=hex(int(f['x'][0],16)),
        allocator_request=out.heap.allocation_size,heap=hex(out.heap.heap),
        complete_ordered_nonstack_writes=len(writes),written_bytes=sum(w['width']for w in writes),
        complete_nonstack_RAM_bytes=compared,services=observed['services'],
        cached_allocation_receipts=0,callee_effect_replay=0,new_guest_instructions=0,Unicorn_runs=0,
        parent_guest_replay=0,new_RAM_inputs=0,
        remaining='cold heap first-use, contention/ownership slow paths and fatal callees remain strict; current cached path completes')
    save(args.output/'heap-checks.json',report);print(json.dumps(report))

if __name__=='__main__':
    parser=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    parser.add_argument('--targets',type=Path,default=q/'ane-mmu-runtime-configuration')
    parser.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    parser.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-callbacks')
    parser.add_argument('--mode',choices=('heap','receipt'),default='heap')
    args=parser.parse_args()
    (check_heap if args.mode=='heap'else check_receipt)(args)
