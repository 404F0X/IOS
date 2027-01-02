"""Normal IOBuffer class/zone construction on the retained AVD Bus.

No successful zone, descriptor, kernel_task or VM mapping is supplied.  Finite
class-load and small Z_ZERO allocation-return contracts are explicit services;
all actual native stops retain their own original stack/RAM snapshots.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
from pathlib import Path
import json
import subprocess
import communication_init as parent
from decode_request_execute import execute
from community_irq_copy import DA,sign
from accessor import blend

B=parent.B
META,NAME,SUPER,ZONE=(B+n for n in (0xaba3f60,0x70a6002,0xaba2bd0,0x7a99908))
STALLED,ACCOUNT,DEBUG=(B+n for n in (0xabf75b0,0xaba38b8,0xab3f41a))
CONTEXT,CLASSES,EXPANSION=0x8030000,0x8030100,0x8030200
STACK,END,RETURN=0x8040000,0x8044000,0x7fffa300
RANGES=((0x8652c64,0x8652cec),(0x857d86c,0x857d9e8),
        (0x857e6b4,0x857e788),(0x80275fc,0x802764c),
        (0x8026c54,0x8026e40),(0x808a2f8,0x808a458))


class Bus(parent.Bus):
    def write(self,pc,address,width,value):
        writable=((CONTEXT,EXPANSION+24),(STACK,END),(META,META+40),
                  (STALLED,STALLED+8),(ACCOUNT,ACCOUNT+8),(ZONE,ZONE+8))
        if any(a<=address and address+width<=z for a,z in writable):
            value&=(1<<(8*width))-1;parent.parent.put(self.memory,address,value,width)
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:super().write(pc,address,width,value)


def binding(kernel):
    im,code,rows,sizes,tracker_size,page=parent.binding(kernel)
    for lo,hi in RANGES:
        for r in im.window(lo,hi):code[r['pc']]=bytes.fromhex(r['bytes']);rows.append(r)
    for lo,hi in ((STACK,END),(CONTEXT,EXPANSION+24),(META,META+40),
                  (STALLED,STALLED+8),(ACCOUNT,ACCOUNT+8),(ZONE,ZONE+8)):
        for p in range(lo&~4095,(hi+4095)&~4095,4096):code.setdefault(p,b'')
    code.setdefault(RETURN,b'')
    bss=[s for image in im.images for s in image['sections']
         if s['va']<=META and META+40<=s['va']+s['size']]
    assert len(bss)==1 and bss[0]['zero_fill']
    assert im.read(NAME,25).split(b'\0')[0]==b'IOBufferMemoryDescriptor'
    return im,code,rows,sizes,bss[0]


def restore(kernel,checkpoint):
    s=parent.load(checkpoint);assert s['provenance']=='IOBUFFER_CLASS_ON_RETAINED_AVD_COMMUNICATION_BUS'
    old=parent.restore(kernel,s['parent_checkpoint']);_,code,_,sizes,_=binding(kernel)
    bus=Bus(sizes['inner']);bus.memory=old['bus'].memory
    for d in s['memory_delta']:
        bus.memory.update({d['address']+j:v for j,v in enumerate(bytes.fromhex(d['bytes']))})
    return dict(bus=bus,frame=s['frame'],code=code,caller_frame=s['caller_frame'],
        constructor_ancestor_frame=s['constructor_ancestor_frame'],factory_frame=s['factory_frame'],
        native_frames=s['native_frames'],input_abi=s['input_abi'],stop=s['stop'])


def run(kernel,results_root,output,*,class_debug_byte):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    assert 0<=class_debug_byte<256 and not class_debug_byte&0x40
    if (out/'checks.json').exists():
        c=parent.load(out/'checks.json');assert c['class_debug_byte']==class_debug_byte
        print(json.dumps(dict(c,cached=True),indent=2));return c
    parent.save(out/'experiment.json',dict(
        hypothesis='actual IOBufferMemoryDescriptor metaclass constructor produces base class fields in same AVD Bus; real preModLoad supplies its registration context; normal zone-enabled path reaches actual zone_create CPU/inventory prerequisite before withOptions can proceed',
        expected='real metadata+context/class-array stores, strict original allocator/lock/debug stops, then real zone_create until missing CPU input; no descriptor or zone fabricated',
        reject='import completed metadata/PAC/RAM, replace vptr, fake successful zone or mapping, use failure branch to claim successful resources',
        input_ABI='new cold unconstructed40B IOBuffer static metaclass storage; serialized class-load critical section and finite24/32/80B zero allocation-return services',
        class_debug_byte=dict(value=class_debug_byte,provenance='explicit software method environment for gIOKitDebug byte2; native value retained unknown'),
        old_cases_reexecuted=0))
    source=q/'avd-communication-init/checkpoint.json.gz';old=parent.restore(kernel,source)
    im,code,rows,sizes,bss=binding(kernel)
    bus=Bus(sizes['inner']);bus.memory=old['bus'].memory;before=dict(bus.memory)
    factory=copy.deepcopy(old['frame']);communication=copy.deepcopy(old['retained_native_frames']['communication_constructor_after_inner'])
    caller=copy.deepcopy(old['caller_frame']);native={};stages=[];admissions=[];services=[];accesses=[]
    assert factory['pc']==B+0x865323c and all(META+j not in bus.memory for j in range(40))

    def stage(name,f,boundaries=()):
        path=out/(name+'.json.gz');r=None
        if path.exists():
            c=parent.load(path);written=set();valid=c['incoming_frame']==f
            for e in c['accesses']:
                if e['op']=='write':written.update(range(e['address'],e['address']+e['width']))
                elif e['op']=='read':valid&=all(a in written or bus.memory.get(a)==v for a,v in
                    zip(range(e['address'],e['address']+e['width']),e['value'].to_bytes(e['width'],'little')))
            valid&=all(code.get(t['pc'],b'').hex()==t['bytes']for t in c['trace'])
            valid&=c['stop']['kind']!='memory'or c['stop']['first_missing']not in bus.memory
            if valid:
                for e in c['accesses']:
                    if e['op']=='write':parent.parent.put(bus.memory,e['address'],e['value'],e['width'])
                r=c
        if r is None:
            bus.accesses=[];r=execute(code,f,bus,boundaries=boundaries)
            r.update(incoming_frame=copy.deepcopy(f),accesses=copy.deepcopy(bus.accesses))
            parent.save(path,r)
        if (r['stop']['kind']=='unicorn_error'and r['trace']and
                r['trace'][-1]['pc']==r['stop']['pc']and'unretired_fault_pc'not in r):
            r['unretired_fault_pc']=r['stop']['pc'];r['retired_instructions']-=1
            parent.save(path,r)
        stages.append(dict(name=name,instructions=r['retired_instructions'],stop=r['stop']))
        accesses.extend(r['accesses']);return r

    def missing(r,pc,a):
        assert r['stop']['kind']=='memory'and r['frame']['pc']==B+pc,r['stop']
        assert r['stop']['address']==a,r['stop']

    def snapshot(name,r):
        s=dict(provenance='IOBUFFER_CLASS_ON_RETAINED_AVD_COMMUNICATION_BUS',parent_checkpoint=str(source),
            frame=r['frame'],stop=r['stop'],caller_frame=caller,constructor_ancestor_frame=communication,factory_frame=factory,
            memory_delta=parent.delta(before,bus.memory),native_frames=copy.deepcopy(native),stages=copy.deepcopy(stages),
            input_abi=dict(admissions=copy.deepcopy(admissions),services=copy.deepcopy(services),
                inherited=old['input_abi'],native_class_debug_known=False,native_zone_known=False,
                constructor_ancestor_role='historical85ed560 entry, already progressed in parent; resume only current class producer/factory Frame'))
        parent.save(out/name,s);return s

    def zero(a,n,role):
        assert all(a+j not in bus.memory for j in range(n)),(hex(a),role)
        bus.memory.update({a+j:0 for j in range(n)});admissions.append(dict(address=a,size=n,role=role,origin='explicit software cold class-load ABI'))

    def resume(f,pc,value=None,role=''):
        f=copy.deepcopy(f);f['pc']=B+pc if pc<0x10000000 else pc
        if value is not None:f['x'][0]=value
        services.append(dict(role=role,return_frame=copy.deepcopy(f)));return f

    def fresh(pc,x0,sp):
        f=copy.deepcopy(factory);f.update(pc=B+pc,sp=sp,nzcv=0)
        f['x'][0]=x0;f['x'][30]=RETURN;return f

    zero(META,40,'target __DATA,__common static storage before this class constructor; runtime members produced below')
    ctor_entry=fresh(0x8652c64,META,END-0x1000)
    r=stage('01-real-static-metaclass-to-native-ExpansionData-flags',ctor_entry)
    missing(r,0x857d8bc,B+0x7ae47c8);native['class_ExpansionData_flags']=r['frame']
    class_native=snapshot('native-class-ExpansionData-flags.json.gz',r)
    base_frame=copy.deepcopy(r['frame'])
    class_stack=tuple(bus.memory.get(a)for a in range(base_frame['sp'],END-0x1000))
    # Produce registration context on a disjoint independent stack; do not
    # overwrite the actual pending class constructor's saved frames.
    r=stage('02-real-preModLoad-native-lock',fresh(0x857e6b4,NAME,END-0x3000))
    missing(r,0x857e6d0,B+0xaba1678);native['preModLoad_lock']=r['frame']
    snapshot('native-preModLoad-lock.json.gz',r)
    r=stage('03-real-preModLoad-to-StalledData-allocator',resume(r['frame'],0x857e6ec,
        role='explicit serialized class-load critical-section return ABI; no successful native lock supplied'))
    missing(r,0x802760c,B+0x7ae4820);native['StalledData_allocator']=r['frame']
    snapshot('native-StalledData-allocation.json.gz',r)
    zero(CONTEXT,32,'fresh Z_ZERO StalledData allocation-return; exact target/source size20')
    r=stage('04-real-context-publication-to-array-allocator',resume(r['frame'],0x8027644,CONTEXT,
        'bounded StalledData allocator-return at actual epilogue'))
    if r['stop']['kind']=='unicorn_error'and r['frame']['pc']==B+0x857e700:
        r=stage('04b-real-context-store-after-global-page-binding',r['frame'])
    missing(r,0x8026c88,B+0x7aef2c8);native['classes_allocator']=r['frame']
    snapshot('native-classes-allocation.json.gz',r)
    zero(CLASSES,80,'fresh zero ten-entry metaclass array allocation-return')
    literal=im.read(B+0x700e598,8)
    for j,v in enumerate(literal):
        assert bus.memory.get(B+0x700e598+j,v)==v;bus.memory[B+0x700e598+j]=v
    r=stage('05-real-array-publication-to-native-accounting',resume(r['frame'],0x8026e0c,CLASSES,
        'bounded class-array allocator-return at actual epilogue; packed initializer from immutable target constant'))
    missing(r,0x857e744,ACCOUNT);native['class_accounting']=r['frame']
    snapshot('native-class-accounting.json.gz',r)
    zero(ACCOUNT,8,'explicit initial0 detached finite class-load accounting lifecycle; target LDADD produces112')
    r=stage('06-real-preModLoad-complete',r['frame'],(RETURN,))
    assert r['stop']==dict(kind='component_boundary',pc=RETURN)
    assert r['frame']['sp']==END-0x3000 and r['frame']['x'][0]==CONTEXT
    assert tuple(bus.memory.get(a)for a in range(base_frame['sp'],END-0x1000))==class_stack
    assert int.from_bytes(im.read(B+0x7ae47cc,4),'little')&0xffffff==24
    zero(EXPANSION,24,'fresh zero OSMetaClass::ExpansionData allocation-return; native flags read retained')
    r=stage('07-real-base-constructor-return-to-class-debug-input',resume(base_frame,0x857d8d4,EXPANSION,
        'whole kalloc_type ExpansionData expression return; original base SP unchanged because native allocator was not entered'))
    missing(r,0x8652c94,DEBUG);native['class_debug']=r['frame']
    debug_native=snapshot('native-class-debug.json.gz',r)
    assert all(DEBUG+j not in bus.memory for j in range(1))
    bus.memory[DEBUG]=class_debug_byte
    admissions.append(dict(address=DEBUG,size=1,value=class_debug_byte,
        role='explicit software normal zone-enabled class method environment; unknown native gIOKitDebug byte2 retained'))
    r=stage('08-real-normal-class-zone-create-to-CPU-input',r['frame'])
    assert r['stop']['kind']=='system_register'and r['frame']['pc']==B+0x808a34c,r['stop']
    native['zone_create_cpu']=r['frame'];final=snapshot('checkpoint.json.gz',r)
    parent.save(out/'target-bindings.json',dict(words=rows,class_bss=bss,
        metaclass=META,name=NAME,superclass=SUPER,instance_size=0xe8,
        metaclass_constructor=B+0x8652c64,zone_create=B+0x808a2f8,
        zone_global=ZONE,immutable_context_initializer=literal.hex(),
        source='XNU10063.141.1 IOBufferMemoryDescriptor.cpp:79,571; OSMetaClass.cpp:constructor/preModLoad; OSMetaClass.h:WithZone macro'))
    # Save target output first, then check object semantics independently.
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        str(Path(__file__).with_suffix('.c')),'-o',str(out/'communication_frames.so')],check=True)
    lib=C.CDLL(str((out/'communication_frames.so').resolve()));ptr=C.c_void_p;u64=C.c_uint64
    lib.class_registration.argtypes=[ptr,ptr,ptr,ptr]+[u64]*7
    meta=C.create_string_buffer(40);ctx=C.create_string_buffer(32);classes=C.create_string_buffer(80);exp=C.create_string_buffer(24)
    signed=sign(B+0x7a90b00,blend(META,0xcda1),DA)
    lib.class_registration(meta,ctx,classes,exp,META,NAME,SUPER,CONTEXT,CLASSES,EXPANSION,signed)
    for a,expected in ((META,meta.raw),(CONTEXT,ctx.raw),(CLASSES,classes.raw),(EXPANSION,exp.raw)):
        assert bytes(bus.memory[a+j]for j in range(len(expected)))==expected,hex(a)
    assert int.from_bytes(bytes(bus.memory[ACCOUNT+j]for j in range(8)),'little')==112
    assert r['frame']['x'][1]==0xe8 and r['frame']['x'][2]==0x2000000
    assert r['frame']['x'][3]==0xffff and r['frame']['x'][4]==0
    assert r['frame']['x'][26]==0xe8
    assert all(ZONE+j not in bus.memory for j in range(8))
    assert all(parent.PROVIDER+0x10+j not in bus.memory for j in range(8))
    assert caller==old['caller_frame']and factory==old['frame']
    for name,s in (('native-class-ExpansionData-flags.json.gz',class_native),
                   ('native-class-debug.json.gz',debug_native),('checkpoint.json.gz',final)):
        restored=restore(kernel,out/name);m=dict(before)
        for d in s['memory_delta']:m.update({d['address']+j:v for j,v in enumerate(bytes.fromhex(d['bytes']))})
        assert restored['bus'].memory==m and restored['frame']==s['frame']
    c=dict(status='PASS',class_debug_byte=class_debug_byte,
        new_retired_instructions=sum(s['instructions']for s in stages),stages=stages,
        old_cases_reexecuted=0,metadata_and_context_C_equal=True,same_bus=True,
        actual_base_vptr=B+0x7a90b00,derived_vptr_produced=False,
        class_count=1,class_capacity=10,class_accounting=112,
        static_constructor_complete=False,normal_communication_constructor_complete=False,
        successful_frame_resources=0,zone_produced=False,hardware_reads_completed=0,
        factory_frame_retained=True,full_caller_frame_retained=True,restore_equal=True,
        stop=r['stop'],next_input='TPIDR_EL1 of same kernel CPU; actual zone_create follows thread+1a8 and zone lock/inventory')
    parent.save(out/'checks.json',c);print(json.dumps(c,indent=2));return c


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','results-root','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--class-debug-byte',type=lambda v:int(v,0),required=True)
    run(**vars(p.parse_args()))
