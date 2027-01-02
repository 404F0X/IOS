"""Resume the existing communication constructor; retain native allocator stops.

The successful frame-buffer allocator is deliberately not emulated.  The
optional all-allocation-fail method branch exercises the complete constructor
and its real error handling without manufacturing DMA memory or a mapped VA.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

import decode_wrapper as parent
from decode_request_execute import execute
from community_provider import B

COMM,OWNER,PROVIDER=parent.COMM,0x520000,parent.PROVIDER
BACKING,TRACKERS,DMA_COMMAND=0x8000000,0x8010000,0x8020000
BUFFER_VIEW,TRACKER_VIEW=B+0x7b5f430,B+0x7b5b710
RANGES=((0x85ed560,0x85ed578),(0x8026c54,0x8026d10),
        (0x89d9168,0x89d92a4),(0x896cbd4,0x896cf14),
        (0x8653214,0x8653268),(0x896d000,0x896d018),(0x896d4d0,0x896d54c),
        (0x896e0bc,0x896e13c),(0x85eced0,0x85ecef4))


def save(path,obj):
    raw=(json.dumps(obj,separators=(',',':'))+'\n').encode()
    if str(path).endswith('.gz'):
        with gzip.open(path,'wb')as f:f.write(raw)
    else:path.write_bytes(raw)


def load(path):
    if str(path).endswith('.gz'):
        with gzip.open(path,'rt')as f:return json.load(f)
    return json.loads(Path(path).read_text())


class Bus(parent.Bus):
    def write(self,pc,address,width,value):
        if BACKING<=address and address+width<=DMA_COMMAND+0x100:
            value&=(1<<(8*width))-1;parent.put(self.memory,address,value,width)
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:super().write(pc,address,width,value)


def binding(kernel):
    im,code,rows,sizes=parent.binding(kernel)
    for lo,hi in RANGES:
        for r in im.window(lo,hi):code[r['pc']]=bytes.fromhex(r['bytes']);rows.append(r)
    for p in range(BACKING,DMA_COMMAND+0x1000,4096):code.setdefault(p,b'')
    tracker_size=int.from_bytes(im.read(TRACKER_VIEW+0x2c,4),'little')
    assert tracker_size==0x50
    page=im.fixup(B+0x7b54aa8);page.pop('page_chain')
    return im,code,rows,sizes,tracker_size,page


def restore(kernel,checkpoint):
    s=load(checkpoint)
    assert s['provenance']=='COMMUNICATION_CTOR_CONTINUATION_ON_EXISTING_AVD_BUS'
    old=parent.restore(kernel,s['parent_checkpoint']);_,code,_,sizes,_,_=binding(kernel)
    bus=Bus(sizes['inner']);bus.memory=old['bus'].memory
    for e in s['memory_delta']:
        bus.memory.update({e['address']+j:v for j,v in enumerate(bytes.fromhex(e['bytes']))})
    return dict(bus=bus,frame=s['frame'],code=code,caller_frame=s['caller_frame'],
        retained_native_frames=s['retained_native_frames'],input_abi=s['input_abi'],stop=s['stop'])


def delta(before,after):
    result=[];start=None;data=bytearray()
    for a in sorted(after):
        if after[a]==before.get(a):continue
        if data and a!=start+len(data):result.append(dict(address=start,bytes=data.hex()));data=bytearray()
        if not data:start=a
        data.append(after[a])
    if data:result.append(dict(address=start,bytes=data.hex()))
    return result


def preserve_native_prefixes(kernel,results_root,output):
    """Materialize original stop RAM from saved writes, with zero guest replay.

    A pending allocator's old stack must not be paired with the later ctor's
    reused stack bytes. Stage receipts supply those exact original writes.
    """
    q,out=Path(results_root),Path(output)
    specs=(('01-real64KiB-allocator-native-stop','native-buffer-allocation-stop','communication_buffer_allocator',0,0),
           ('02-real-buffer-publication-and-native-log-stop','native-first-log-stop','communication_first_native_log',1,1),
           ('03-real-frame-inventory-to-native-log-stop','native-inventory-log-stop','frame_inventory_native_log',1,2),
           ('04-real-frame-tracker-native-allocation-stop','native-tracker-allocation-stop','frame_tracker_allocator',1,3))
    if all((out/(name+'.json.gz')).exists()for _,name,_,_,_ in specs):return
    old=parent.restore(kernel,q/'avd-decode-wrapper/checkpoint.json')
    before=old['bus'].memory;memory=dict(before);native=copy.deepcopy(old['retained_native_frames'])
    template=load(out/'native-constructor-needs-page-size.json.gz');stages=[]
    for stage_name,name,key,alloc_count,service_count in specs:
        r=load(out/(stage_name+'.json.gz'))
        if alloc_count:
            allocation=template['input_abi']['allocations'][0]
            if allocation['address']not in memory:
                memory.update({allocation['address']+j:0 for j in range(allocation['size'])})
        for e in r['accesses']:
            if e['op']=='write':parent.put(memory,e['address'],e['value'],e['width'])
        native[key]=copy.deepcopy(r['frame'])
        stages.append(dict(name=stage_name,instructions=r['retired_instructions'],stop=r['stop']))
        if not(out/(name+'.json.gz')).exists():
            c=copy.deepcopy(template);c.update(frame=r['frame'],stop=r['stop'],
                retained_native_frames=copy.deepcopy(native),memory_delta=delta(before,memory),stages=copy.deepcopy(stages))
            c['input_abi']['allocations']=c['input_abi']['allocations'][:alloc_count]
            c['input_abi']['services']=c['input_abi']['services'][:service_count]
            c['original_native_stack_from_saved_stage']=stage_name
            save(out/(name+'.json.gz'),c)


def run(kernel,results_root,output,*,page_size,revision,allocation_failure_branch):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    params=dict(page_size=page_size,revision=revision,allocation_failure_branch=allocation_failure_branch)
    if (out/'checks.json').exists():
        old=load(out/'checks.json');assert old['parameters']==params
        preserve_native_prefixes(kernel,results_root,output)
        print(json.dumps(dict(old,cached=True),indent=2));return old
    assert page_size in (4096,16384,65536)and revision==0x198
    save(out/'experiment.json',dict(
        hypothesis='the retained89d9164 call requests a Z_ZERO64KiB uint32 buffer; real ctor publishes it then allocates eight frame records through896cbd4; real frame allocator reaches IOBufferMemoryDescriptor factory before missing native class state',
        expected='target-created backing pointer and frame tracking pointer; first native allocation/config stops retained; optional explicit failing IOBuffer service returns through real eight-iteration ctor and exposes its error handling',
        reject='replay3535/268/324, reset prior objects, invent successful DMA allocation or mapped-base, convert PA to VA, report an allocation-failure ctor as successfully provisioned',
        parameters=params,old_cases_reexecuted=0))
    source=q/'avd-decode-wrapper/checkpoint.json';old=parent.restore(kernel,source)
    im,code,rows,sizes,tracker_size,page=binding(kernel)
    bus=Bus(sizes['inner']);bus.memory=old['bus'].memory;before=dict(bus.memory)
    native=copy.deepcopy(old['retained_native_frames']);caller=copy.deepcopy(old['frame'])
    incoming=copy.deepcopy(native['communication_constructor_after_inner'])
    assert incoming['pc']==B+0x85ed560 and incoming['x'][:2]==[BUFFER_VIEW,0x10000]
    assert incoming['x'][30]==B+0x89d9168
    stages=[];accesses=[];services=[];allocations=[]

    def stage(name,f,boundaries=()):
        path=out/(name+'.json.gz');r=None
        if path.exists():
            c=load(path);written=set();valid=c['incoming_frame']==f
            for e in c['accesses']:
                if e['op']=='write':written.update(range(e['address'],e['address']+e['width']))
                elif e['op']=='read':valid&=all(a in written or bus.memory.get(a)==v for a,v in
                    zip(range(e['address'],e['address']+e['width']),e['value'].to_bytes(e['width'],'little')))
            valid&=all(code.get(t['pc'],b'').hex()==t['bytes']for t in c['trace'])
            valid&=c['stop']['kind']!='memory'or c['stop']['first_missing']not in bus.memory
            if valid:
                for e in c['accesses']:
                    if e['op']=='write':parent.put(bus.memory,e['address'],e['value'],e['width'])
                r=c
        if r is None:
            bus.accesses=[];r=execute(code,f,bus,boundaries=boundaries)
            r.update(incoming_frame=copy.deepcopy(f),accesses=copy.deepcopy(bus.accesses))
            save(path,r)
        stages.append(dict(name=name,instructions=r['retired_instructions'],stop=r['stop']))
        accesses.extend(r['accesses']);return r

    def missing(r,pc,address):
        assert r['frame']['pc']==B+pc and r['stop']['kind']=='memory',r['stop']
        assert r['stop']['address']==address,r['stop']

    def boundary(r,pc):assert r['stop']==dict(kind='component_boundary',pc=pc),r['stop']

    def fresh_zero(address,size,role):
        assert all(address+j not in bus.memory for j in range(size))
        bus.memory.update({address+j:0 for j in range(size)})
        allocations.append(dict(address=address,size=size,role=role,origin='explicit fresh Z_ZERO allocation-return ABI; software storage'))

    def service(f,pc=None,value=None,role=''):
        f=copy.deepcopy(f);f['pc']=pc if pc is not None else f['x'][30]
        if value is not None:f['x'][0]=value
        services.append(dict(role=role,return_frame=copy.deepcopy(f)))
        return f

    def snapshot(name,r,abi):
        checkpoint=dict(provenance='COMMUNICATION_CTOR_CONTINUATION_ON_EXISTING_AVD_BUS',
            parent_checkpoint=str(source),frame=copy.deepcopy(r['frame']),stop=r['stop'],caller_frame=caller,
            retained_native_frames=native,input_abi=copy.deepcopy(abi),memory_delta=delta(before,bus.memory),stages=stages)
        save(out/name,checkpoint);return checkpoint

    baseabi=dict(parameters=params,allocations=allocations,services=services,
        software_inputs=[],native_hardware_configuration_known=False)
    # Do not consume cold view flags. Execute the real var wrapper up to its
    # unknown processed-view metadata, retaining that full native allocator.
    r=stage('01-real64KiB-allocator-native-stop',incoming)
    missing(r,0x8026c88,BUFFER_VIEW+0x48);native['communication_buffer_allocator']=r['frame']
    snapshot('native-buffer-allocation-stop.json.gz',r,baseabi)
    fresh_zero(BACKING,0x10000,'IOMallocTypeVarImpl(view.uint32_t,0x10000); target85ed568 flags include Z_ZERO4')
    f=service(incoming,value=BACKING,role='whole IOMallocTypeVarImpl64KiB allocation-return; caller SP/LR from entry, not partial allocator stack')
    r=stage('02-real-buffer-publication-and-native-log-stop',f)
    missing(r,0x89d91ac,B+0x7b54a60);native['communication_first_native_log']=r['frame']
    snapshot('native-first-log-stop.json.gz',r,baseabi)
    f=service(r['frame'],B+0x89d91c0,role='finite void constructor diagnostic-expression return; unknown native logger retained')
    r=stage('03-real-frame-inventory-to-native-log-stop',f)
    missing(r,0x89d9230,B+0x7b54a60);native['frame_inventory_native_log']=r['frame']
    snapshot('native-inventory-log-stop.json.gz',r,baseabi)
    f=service(r['frame'],B+0x89d9258,role='finite first-iteration diagnostic-expression return; original inventory stack retained')
    r=stage('04-real-frame-tracker-native-allocation-stop',f)
    missing(r,0x85ecce0,TRACKER_VIEW+0x28);native['frame_tracker_allocator']=r['frame']
    snapshot('native-tracker-allocation-stop.json.gz',r,baseabi)
    assert r['frame']['x'][30]==B+0x896cc0c
    fresh_zero(TRACKERS,tracker_size,'real fixed view site.kern_mem_info; size50; wrapper85ecce8/cc flags4or8004 both Z_ZERO')
    f=service(r['frame'],value=TRACKERS,role='fresh50B tracking allocation-return; native runtime view remains absent')
    # Only the file-backed format8 pointer is a declaration. Its pointee is a
    # runtime page-size variable and stays absent in the strict continuation.
    assert all(B+0x7b54aa8+j not in bus.memory for j in range(8))
    parent.put(bus.memory,B+0x7b54aa8,page['target'],8)
    r=stage('05-real-frame-prefix-to-native-page-size',f)
    missing(r,0x896cd14,page['target']);native['frame_native_page_size']=r['frame']
    strict=snapshot('native-constructor-needs-page-size.json.gz',r,baseabi)
    # A separate explicit function input permits further software execution;
    # these three fields are not claimed to be native boot/driver production.
    for a,v,n,role in ((page['target'],page_size,8,'explicit software page-size method environment'),
                      (OWNER+0x1b0,revision,4,'explicit software revision198 of existing owner parameter'),
                      (OWNER+0xc8,DMA_COMMAND,8,'opaque software DMA-command reference; no body or DMA state supplied')):
        assert all(a+j not in bus.memory for j in range(n));parent.put(bus.memory,a,v,n)
        baseabi['software_inputs'].append(dict(address=a,value=v,width=n,origin=role))
    r=stage('06-real-page-rounding-selection-to-trace-service',r['frame'],(B+0x84197d8,))
    boundary(r,B+0x84197d8);native['frame_trace_service']=r['frame']
    f=service(r['frame'],role='finite void kernel trace service; no device state or timestamp produced')
    for j,v in enumerate(im.read(B+0x896e4b4,32)):
        assert B+0x896e4b4+j not in bus.memory;bus.memory[B+0x896e4b4+j]=v
    r=stage('07-real-frame-switch-to-IOBuffer-factory-entry',f,(B+0x8653214,))
    if r['stop']==dict(kind='unbound_code',pc=B+0x896d000):
        r=stage('07b-real-type1-IOBuffer-factory-call',r['frame'],(B+0x8653214,))
    boundary(r,B+0x8653214);factory_entry=copy.deepcopy(r['frame']);native['frame_IOBuffer_factory_entry']=factory_entry
    assert factory_entry['x'][:3]==[0x403,(0xb88d8+page_size-1)&-page_size,page_size]
    r=stage('08-real-IOBuffer-factory-native-class-stop',factory_entry)
    missing(r,0x865323c,B+0xaba3f60);native['frame_IOBuffer_factory_native_class']=r['frame']
    native_snapshot=snapshot('checkpoint.json.gz',r,baseabi)
    functional_before_failure=dict(bus.memory)
    failure=None
    if allocation_failure_branch:
        # An allocation FAILURE method ABI produces no descriptor, mapping,
        # physical inventory or hardware success. Its complete target cleanup
        # and eight-slot caller loop can consequently run without any fake I/O.
        f=service(factory_entry,value=0,role='explicit software IOBufferMemoryDescriptor::withOptions allocation FAILURE return, no descriptor')
        for i in range(8):
            if i:
                r=stage(f'failure-{i}-next-tracker-allocation',f)
                missing(r,0x85ecce0,TRACKER_VIEW+0x28)
                native[f'failure_{i}_tracker_allocator']=r['frame']
                fresh_zero(TRACKERS+i*0x100,tracker_size,'next real frame tracking request; same exactZ_ZERO ABI')
                f=service(r['frame'],value=TRACKERS+i*0x100,role='fresh50B tracking allocation-return')
                r=stage(f'failure-{i}-next-real-frame-to-trace',f,(B+0x84197d8,))
                boundary(r,B+0x84197d8)
                f=service(r['frame'],role='finite void kernel trace service')
                r=stage(f'failure-{i}-next-real-factory-call',f,(B+0x8653214,))
                boundary(r,B+0x8653214)
                f=service(r['frame'],value=0,role='explicit software IOBuffer allocation FAILURE return')
            r=stage(f'failure-{i}-real-failure-to-native-log',f)
            missing(r,0x896d530,B+0x7b54a60)
            f=service(r['frame'],B+0x896d544,role='finite void allocation-failure diagnostic return')
            r=stage(f'failure-{i}-real-cleanup-to-free-service',f,(B+0x85eced0,B+0x84197d8))
            if r['frame']['pc']==B+0x84197d8:
                f=service(r['frame'],role='finite void allocation-failure kernel trace service')
                r=stage(f'failure-{i}-real-error-unwind-to-free-service',f,(B+0x85eced0,))
            boundary(r,B+0x85eced0)
            assert r['frame']['x'][0]==B+0x7b5b750 and r['frame']['x'][1]==TRACKERS+i*0x100
            f=service(r['frame'],role='finite deallocation service for the just-created software tracker; no native allocator inventory supplied')
        r=stage('failure-8-real-final-loop-and-constructor-return',f,(0x7fffa000,))
        boundary(r,0x7fffa000)
        assert r['frame']['x'][0]==COMM
        failure=snapshot('allocation-failure-constructor-return.json.gz',r,baseabi)
    # Save all target results before compiling/running the independent model.
    save(out/'target-bindings.json',dict(words=rows,page_size_pointer=page,
        buffer_view=BUFFER_VIEW,tracker_view=TRACKER_VIEW,tracker_size=tracker_size,
        source='XNU10063.141.1 IOLib.cpp:IOMallocTypeVarImpl; Z_ZERO=4; target21G93 actual words',
        read_only_jump_table=im.read(B+0x896e4b4,32).hex()))
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
                    str(Path(__file__).with_suffix('.c')),'-o',str(out/'communication_init.so')],check=True)
    lib=C.CDLL(str((out/'communication_init.so').resolve()));ptr=C.c_void_p;u64=C.c_uint64
    lib.communication_prefix.argtypes=[ptr,u64,u64];lib.communication_failure_finish.argtypes=[ptr]
    expected=C.create_string_buffer(parent.body(before,COMM,0x8e0),0x8e0)
    lib.communication_prefix(expected,BACKING,TRACKERS)
    # Strict/native snapshot is before any software configuration environment.
    strict_mem=dict(before)
    for e in strict['memory_delta']:
        strict_mem.update({e['address']+j:v for j,v in enumerate(bytes.fromhex(e['bytes']))})
    assert expected.raw==parent.body(strict_mem,COMM,0x8e0)
    assert not any(parent.body(strict_mem,BACKING,0x10000))
    assert not any(parent.body(strict_mem,TRACKERS,tracker_size))
    assert all(page['target']+j not in strict_mem for j in range(8))
    lib.frame_capacity.argtypes=[u64,u64];lib.frame_capacity.restype=u64
    for n in (1,0x4000,0xb88d8,0xffffffff):
        c=lib.frame_capacity(n,page_size)
        assert c==(n+page_size-1)&-page_size
    assert lib.frame_capacity(0xb88d8,page_size)==factory_entry['x'][1]
    assert parent.body(functional_before_failure,OWNER+0xc8,8)==DMA_COMMAND.to_bytes(8,'little')
    if failure:
        lib.communication_failure_finish(expected)
        assert expected.raw==parent.body(bus.memory,COMM,0x8e0)
        assert r['frame']['sp']==incoming['sp']+0x30
        for i in range(8):assert not any(parent.body(bus.memory,TRACKERS+i*0x100,tracker_size))
    # The pending actual full caller is retained; its provider/map requirement
    # is independent of the ctor's pure storage/initialization progression.
    assert caller==old['frame']and caller['pc']==B+0x8919448
    assert all(PROVIDER+0x10+j not in bus.memory for j in range(8))
    for name,saved in (('checkpoint.json.gz',native_snapshot),('allocation-failure-constructor-return.json.gz',failure)):
        if saved:
            rr=restore(kernel,out/name);m=dict(before)
            for e in saved['memory_delta']:m.update({e['address']+j:v for j,v in enumerate(bytes.fromhex(e['bytes']))})
            assert rr['bus'].memory==m and rr['frame']==saved['frame']and rr['caller_frame']==caller
    checks=dict(status='PASS',parameters=params,old_cases_reexecuted=0,
        new_retired_instructions=sum(s['instructions']for s in stages),stages=stages,
        zero_backing_size=0x10000,backing_pointer_writer=B+0x89d9168,
        first_tracker_size=tracker_size,first_tracker_pointer_writer=B+0x896cc10,
        frame_capacity=factory_entry['x'][1],frame_count=8,frame_size=0xb88d8,
        native_constructor_complete=False,allocation_failure_constructor_complete=bool(failure),
        successful_frame_allocations=0,hardware_reads_completed=0,hardware_writes=0,
        original_caller_frame_retained=True,independent_C_equal=True,restore_equal=True,
        native_stop=native_snapshot['stop'],failure_return=failure['frame']if failure else None)
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','results-root','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--page-size',type=lambda v:int(v,0),required=True)
    p.add_argument('--revision',type=lambda v:int(v,0),required=True)
    p.add_argument('--allocation-failure-branch',action='store_true')
    run(**vars(p.parse_args()))
