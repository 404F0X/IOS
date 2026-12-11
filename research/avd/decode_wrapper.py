"""Same-Bus wrapper construction and actual DECODE caller -> native map stop."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess

import decode_request as request
from decode_request_execute import execute
from community_provider import Image,B
from community_packet import IA
from community_irq_copy import sign,DA
from accessor import blend

WRAPPER,DRIVER,INNER,LOCK=0x5c0000,0x5d0000,0x5e0000,0x5f0000
QUEUE,SESSIONS,SESSION=0x720000,0x730000,0x734000
RAW,DESCRIPTOR=0x6c0000,0x6d0000
STACK,END,RETURN=0x7c0000,0x7d0000,0x7fffa200
COPY_SP,REQUEST=STACK+0x4000,STACK+0x4060
SLOT,HOST,POLICY=STACK+0x7000,STACK+0x7008,STACK+0x7010
VIEW,INNER_VIEW=B+0x7b5bd10,B+0x7b5d950
COMM,PROVIDER=0x580000,0x590000
RANGES=((0x8966994,0x89669b0),(0x8974cc8,0x8974eb8),
        (0x899f36c,0x899f650),(0x89600a8,0x8960104),
        (0x899acb4,0x899acdc),(0x89caa6c,0x89cab50),
        (0x89d910c,0x89d9168),(0x895ee98,0x895ef9c),
        (0x899aff8,0x899b0fc),(0x8919440,0x8919480),
        (0x7fc0c00,0x7fc0dc0))
LITERALS=((B+0x71676d0,8),(B+0x7158900,16),
          (B+0x7167840,96),(B+0x71bf298,8))


def save(path,obj):path.write_text(json.dumps(obj,indent=2)+'\n')
def body(memory,a,n):return bytes(memory[a+j]for j in range(n))
def put(memory,a,value,n):request.put(memory,a,value,n)


class Bus(request.Bus):
    def __init__(self,inner_size):super().__init__();self.inner_size=inner_size
    def write(self,pc,address,width,value):
        extents=((WRAPPER,WRAPPER+0x268),(INNER,INNER+self.inner_size),
                 (QUEUE,QUEUE+0x4800),(STACK,END))
        if any(a<=address and address+width<=z for a,z in extents):
            value&=(1<<(8*width))-1;put(self.memory,address,value,width)
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:super().write(pc,address,width,value)


def binding(kernel):
    im,code,rows=request.binding(kernel)
    for lo,hi in RANGES:
        for r in im.window(lo,hi):code[r['pc']]=bytes.fromhex(r['bytes']);rows.append(r)
    for page in [*range(STACK,END,4096),*range(QUEUE,QUEUE+0x5000,4096),WRAPPER,INNER,RETURN]:
        code.setdefault(page,b'')
    sizes=dict(wrapper=int.from_bytes(im.read(VIEW+0x2c,4),'little'),
               inner=int.from_bytes(im.read(INNER_VIEW+0x2c,4),'little'))
    assert sizes['wrapper']==0x268
    return im,code,rows,sizes


def restore(kernel,checkpoint):
    saved=json.loads(Path(checkpoint).read_text())
    assert saved['provenance']=='EXPLICIT_WRAPPER_CALLER_ON_EXISTING_AVD_BUS'
    _,code,_,sizes=binding(kernel);bus=Bus(sizes['inner'])
    bus.memory={r['address']:r['value']for r in saved['memory']}
    return dict(bus=bus,frame=copy.deepcopy(saved['frame']),code=code,
        retained_native_frames=copy.deepcopy(saved['retained_native_frames']),
        input_abi=copy.deepcopy(saved['input_abi']))


def run(kernel,results_root,output,*,tag,session_mode,modulus,word3):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    params=dict(tag=tag,session_mode=session_mode,modulus=modulus,word3=word3)
    assert 0<=tag<32 and session_mode!=1 and 0<modulus<1<<32
    if (out/'checks.json').exists():
        old=json.loads((out/'checks.json').read_text());assert old['parameters']==params
        print(json.dumps(dict(old,cached=True),indent=2));return old
    save(out/'experiment.json',dict(
        hypothesis='real wrapper constructor publishes driver/controller and queue fields; actual derived tail publishes existing communication reference; restored pending communication constructor creates real inner register-access object; full89755dc reaches provider through its own generic enqueue/kick',
        expected='no direct transport entry; real caller stack passes validation/descriptor loads and stops on actual provider mapped-base read',
        reject='replay old268/324, reset existing objects with a fresh constructor, treat inherited zero modulus as real policy, fabricate mapped base or hardware completion',
        software_parameters=params,old_cases_reexecuted=0))
    source=q/'avd-decode-request/checkpoint.json';old=request.restore(kernel,source)
    im,code,rows,sizes=binding(kernel);bus=Bus(sizes['inner']);bus.memory=old['bus'].memory
    before=copy.deepcopy(bus.memory);native=copy.deepcopy(old['retained_native_frames'])
    native['old_pending_transport']=old['frame'];stages=[];all_accesses=[];services=[]
    for a,n in LITERALS:
        for j,v in enumerate(im.read(a,n)):
            assert a+j not in bus.memory or bus.memory[a+j]==v
            bus.memory[a+j]=v

    def fresh(pc,args=None,sp=END-0x100):
        f=copy.deepcopy(old['frame']);f.update(pc=B+pc,sp=sp,nzcv=0,q=[0]*32,fpcr=0,fpsr=0)
        f['x'][30]=RETURN
        for k,v in (args or {}).items():f['x'][k]=v
        return f

    def stage(name,frame,boundaries=()):
        path=out/(name+'.json');result=None
        if path.exists():
            c=json.loads(path.read_text());valid=c['incoming_frame']==frame;written=set()
            for e in c['accesses']:
                if e['op']=='write':written.update(range(e['address'],e['address']+e['width']))
                elif e['op']=='read':valid&=all(a in written or bus.memory.get(a)==v for a,v in
                    zip(range(e['address'],e['address']+e['width']),e['value'].to_bytes(e['width'],'little')))
            valid&=c['stop']['kind']!='memory' or c['stop']['first_missing']not in bus.memory
            valid&=all(code.get(r['pc'],b'').hex()==r['bytes']for r in c['trace'])
            if valid and c['stop']['kind']not in ('unicorn_error','unbound_code','unsupported_load_address'):
                for e in c['accesses']:
                    if e['op']=='write':put(bus.memory,e['address'],e['value'],e['width'])
                result=c
        if result is None:
            bus.accesses=[];result=execute(code,frame,bus,boundaries=boundaries)
            result.update(incoming_frame=copy.deepcopy(frame),accesses=copy.deepcopy(bus.accesses),
                memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())])
            save(path,result)
        stages.append(dict(name=name,instructions=result['retired_instructions'],stop=result['stop']))
        all_accesses.extend(result['accesses']);return result

    def boundary(result,pc):assert result['stop']==dict(kind='component_boundary',pc=B+pc if pc<0x70000000 else pc),result['stop']
    def missing(result,pc,a):
        assert result['stop']['kind']=='memory' and result['frame']['pc']==B+pc,result['stop']
        assert result['stop']['address']==a,result['stop']
    def returned(entry,result,value,role):
        f=copy.deepcopy(result['frame']);f['pc']=f['x'][30];f['x'][0]=value
        services.append(dict(role=role,native_entry=entry,return_frame=f,value=value))
        return f

    # Explicit software driver/session method ABI, the actual upstream ctor's
    # x1 AppleAVD driver and x2 driver+b0 CAvdWrapCtrlCatnip reference.
    declarations=((DRIVER+0xb0,PROVIDER,8),(DRIVER+0xa0,SESSIONS,8),
        (SESSIONS+tag*8,SESSION,8),(SESSION+0x305c,session_mode,4),(DRIVER+0x292,0,1))
    for a,v,n in declarations:
        assert all(a+j not in bus.memory for j in range(n));put(bus.memory,a,v,n)
    allocation=stage('01-native-new-wrapper-allocation-stop',fresh(0x85eccdc,{0:VIEW},sp=END-0x2000))
    missing(allocation,0x85ecce0,VIEW+0x28);native['new_wrapper_allocation']=allocation['frame']
    assert not any(WRAPPER<=a<WRAPPER+0x268 for a in bus.memory)
    # Writable uninitialized wrapper storage is the declared allocation-return
    # ABI. Every subsequently readable object byte is produced by target stores.
    ctor=stage('02-real-derived-base-wrapper-to-lock-service',
        fresh(0x899f36c,{0:WRAPPER,1:DRIVER,2:PROVIDER},sp=END-0x3000),(B+0x85edda0,))
    boundary(ctor,0x85edda0);native['wrapper_lock_allocator_entry']=ctor['frame']
    f=returned(B+0x85edda0,ctor,LOCK,'finite nonnull IOLockAlloc return; opaque unused lock identity, no mutex body')
    array_alloc=stage('03-real-wrapper-to-72B-array-allocation',f,(B+0x85ed560,))
    boundary(array_alloc,0x85ed560)
    assert array_alloc['frame']['x'][:2]==[B+0x7b5ea30,0x4800]
    native['wrapper_array_allocator_entry']=array_alloc['frame']
    f=returned(B+0x85ed560,array_alloc,QUEUE,'finite0x4800 writable array allocation return; original bzero produces bytes')
    array=stage('04-real-wrapper-bzero-and-all-initialization',f,(B+0x85eccdc,))
    # The implementation may yield its finite instruction budget; resume the
    # exact saved Frame rather than replaying its completed initialization.
    k=0
    while array['stop']['kind']=='instruction_budget':
        k+=1;assert k<5
        array=stage('04b-real-wrapper-initialization-continue-'+str(k),array['frame'],(B+0x85eccdc,))
    boundary(array,0x85eccdc);native['wrapper_nested_communication_allocation']=array['frame']
    assert body(bus.memory,WRAPPER+0x248,8)==DRIVER.to_bytes(8,'little')
    # Explicit reference-return service for the complete nested communication
    # factory expression. It uses the existing object without resetting it.
    f=copy.deepcopy(array['frame']);f['pc']=B+0x899f3c4;f['x'][0]=COMM
    services.append(dict(role='existing communication reference supplied as nested factory-expression result; native allocation/constructor remains pending',return_frame=f,value=COMM))
    wrapper=stage('05-real-existing-reference-publication-and-wrapper-return',f,(RETURN,))
    boundary(wrapper,RETURN);assert wrapper['frame']['x'][0]==WRAPPER
    # Supply read-only method fixups from the target format8 declarations.
    fixes=[]
    for a in (B+0x7b582f8,B+0x7b55280):
        fx=im.fixup(a);assert fx['auth']==1 and fx['key']==0 and fx['addrdiv']==1
        encoded=sign(fx['target'],blend(a,fx['diversity']),IA)
        assert all(a+j not in bus.memory for j in range(8));put(bus.memory,a,encoded,8)
        fixes.append({k:v for k,v in fx.items()if k!='page_chain'})
    # Resume the ORIGINAL pending communication constructor at its first
    # allocator-return boundary. Its caller stack/arguments are not recreated.
    inner_native=copy.deepcopy(native['communication_constructor'])
    assert inner_native['pc']==B+0x85ecce0 and inner_native['x'][0]==INNER_VIEW
    assert inner_native['x'][30]==B+0x89d910c
    assert not any(INNER<=a<INNER+sizes['inner']for a in bus.memory)
    for j in range(sizes['inner']):bus.memory[INNER+j]=0
    f=copy.deepcopy(inner_native);f['pc']=f['x'][30];f['x'][0]=INNER
    services.append(dict(role='fresh Z_ZERO inner allocation return using exact native declaration size; original constructor stack retained',return_frame=f,value=INNER,size=sizes['inner']))
    inner=stage('06-resume-real-inner-constructor-and-publication',f,(B+0x85ed560,))
    boundary(inner,0x85ed560);native['communication_constructor_after_inner']=inner['frame']
    assert body(bus.memory,COMM+0x5b0,8)==INNER.to_bytes(8,'little')
    assert body(bus.memory,INNER+0x198,8)==PROVIDER.to_bytes(8,'little')
    # New request values use the actual slot-acquisition result, with tag in
    # the native session-array range. The prior request/consumer is preserved.
    comm_before_request=body(bus.memory,COMM,0x8e0)
    acquire=stage('07-real-slot-acquisition-for-new-caller',fresh(0x895ebe0,
        {0:COMM,1:SLOT,2:HOST,3:POLICY,4:tag},sp=END-0x5000),(RETURN,))
    boundary(acquire,RETURN);assert acquire['frame']['x'][0]==0
    slot=int.from_bytes(body(bus.memory,SLOT,4),'little')
    raw,desc=request.construct_request(client=0xdec0de02,descriptor_address=DESCRIPTOR,
        tag=tag,parameter=0x124,slot=slot,context=0,flag=0,codec=1,word3=word3)
    for a,data in ((RAW,raw),(DESCRIPTOR,desc)):
        assert all(a+j not in bus.memory for j in range(len(data)))
        bus.memory.update({a+j:v for j,v in enumerate(data)})
    copied=stage('08-real-complete72B-request-load',fresh(0x8968a9c,{21:RAW},sp=COPY_SP),(B+0x8968ab4,))
    boundary(copied,0x8968ab4);assert body(bus.memory,REQUEST,72)==raw
    caller_input=fresh(0x89755dc,{0:WRAPPER,1:REQUEST},sp=END-0x6000)
    caller=stage('09-full-caller-to-explicit-modulus-input',caller_input,(B+0x895ed20,))
    boundary(caller,0x895ed20);native['caller_before_functional_modulus']=caller['frame']
    inherited_modulus=body(bus.memory,COMM+0x5b8,4)
    # This is an explicit functional parameter, NOT a native policy producer.
    # Its saved predecessor retains the known zero and incomplete constructor.
    put(bus.memory,COMM+0x5b8,modulus,4)
    services.append(dict(role='explicit software functional modulus parameter; original89d91d4 configuration writer still pending',address=COMM+0x5b8,before=inherited_modulus.hex(),value=modulus))
    producing=stage('10-same-caller-to-strict-diagnostic',caller['frame'])
    missing(producing,0x895e7f0,B+0xac86c50);native['caller_native_diagnostic']=producing['frame']
    f=copy.deepcopy(producing['frame']);f['pc']=B+0x895e828
    services.append(dict(role='finite observer return using original unwind; counter remains missing',return_frame=f))
    final=stage('11-same-caller-enqueue-kick-to-native-provider-map',f)
    missing(final,0x8919448,PROVIDER+0x10)
    packet_slot=int.from_bytes(comm_before_request[0x114:0x118],'little')
    packet=COMM+0x5d0+packet_slot*96
    abi=dict(kind='FUNCTIONAL_SOFTWARE_DRIVER_AND_ALLOCATION_RETURN_ABI',parameters=params,
        new_wrapper=WRAPPER,wrapper_size=sizes['wrapper'],driver=DRIVER,controller=PROVIDER,
        x1_source='actual89669a4 movx1,x19 AppleAVD driver;899f384 saves driver',
        x2_source='actual89669a0 loads driver+b0 CAvdWrapCtrlCatnip;899f380 saves controller',
        plus250_uses='8975c48/89762ac/89763dc load controller+8 as W2 index;896bd88/8c selects driver+d8+index*8 then virtual+48',
        software_driver_fields=[dict(address=a,value=v,width=n)for a,v,n in declarations],
        services=services,inner_size=sizes['inner'],native_hardware_configuration_known=False,
        original_constructor_complete=False,request_or_codec_bitstream_observed=False)
    checkpoint=dict(provenance='EXPLICIT_WRAPPER_CALLER_ON_EXISTING_AVD_BUS',frame=final['frame'],stop=final['stop'],
        input_abi=abi,retained_native_frames=native,parent_checkpoint=str(source),
        memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())],packet=packet,
        stages=stages,caller_input_frame=caller_input)
    save(out/'checkpoint.json',checkpoint)
    save(out/'target-bindings.json',dict(words=rows,fixups=fixes,
        upstream=im.window(0x8966994,0x89669ac),
        wrapper_view=dict(address=VIEW,size=sizes['wrapper'],name=im.read(im.fixup(VIEW+0x10)['target'],80).split(b'\0')[0].decode()),
        inner_view=dict(address=INNER_VIEW,size=sizes['inner'],name=im.read(im.fixup(INNER_VIEW+0x10)['target'],80).split(b'\0')[0].decode()),
        literals=[dict(address=a,bytes=im.read(a,n).hex())for a,n in LITERALS]))
    # Independent semantic C models consume only this NEW request and ctor ABI.
    libpath=out/'decode_wrapper.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        str(Path(__file__).with_suffix('.c')),str(Path(request.__file__).with_suffix('.c')),
        '-o',str(libpath)],check=True)
    lib=C.CDLL(str(libpath.resolve()));ptr=C.c_void_p;u64=C.c_uint64;u32=C.c_uint32
    obj=C.create_string_buffer(0x268);valid=C.create_string_buffer(0x268);queue=C.create_string_buffer(0x4800)
    lib.wrapper_model.argtypes=[ptr,ptr,ptr]+[u64]*6
    vptr=int.from_bytes(body(bus.memory,WRAPPER,8),'little')
    lib.wrapper_model(obj,valid,queue,vptr,DRIVER,PROVIDER,LOCK,QUEUE,COMM)
    for j,v in enumerate(valid.raw):
        assert (WRAPPER+j in bus.memory)==bool(v),(hex(WRAPPER+j),v)
        if v:assert bus.memory[WRAPPER+j]==obj.raw[j],hex(WRAPPER+j)
    assert queue.raw==body(bus.memory,QUEUE,0x4800)
    inner_c=C.create_string_buffer(sizes['inner']);inner_vptr=int.from_bytes(body(bus.memory,INNER,8),'little')
    lib.inner_model.argtypes=[ptr,u64,u64,u64,ptr,ptr,u64]
    ctable=C.create_string_buffer(im.read(B+0x7167840,96),96);cconst=C.create_string_buffer(im.read(B+0x71bf298,8),8)
    lib.inner_model(inner_c,sizes['inner'],inner_vptr,PROVIDER,ctable,cconst,B+0x71bf2a0)
    assert inner_c.raw==body(bus.memory,INNER,sizes['inner'])
    comm_c=C.create_string_buffer(comm_before_request,0x8e0);cs=u32();ch=u64();cp=u32()
    lib.decode_acquire.argtypes=[ptr,u32,C.POINTER(u32),C.POINTER(u64),C.POINTER(u32)]
    assert lib.decode_acquire(comm_c,tag,C.byref(cs),C.byref(ch),C.byref(cp))==0
    assert cs.value==slot
    req_c=C.create_string_buffer(72);desc_c=C.create_string_buffer(20)
    lib.decode_request_construct.argtypes=[ptr,ptr,u64,u64]+[u32]*7
    lib.decode_request_construct(req_c,desc_c,0xdec0de02,DESCRIPTOR,tag,0x124,slot,0,0,1,word3)
    assert req_c.raw==raw and desc_c.raw==desc
    prefix=C.create_string_buffer(80)
    lib.wrapper_decode_prefix.argtypes=[ptr,ptr,ptr,ptr,u32]
    assert lib.wrapper_decode_prefix(comm_c,req_c,desc_c,prefix,modulus)==0
    assert comm_c.raw==body(bus.memory,COMM,0x8e0)
    assert prefix.raw==body(bus.memory,packet,80)
    # Demonstrate the stop is reached on the original89755dc invocation stack,
    # through its real validation/producer/enqueue/kick, with no sender entry.
    pcs=[e['pc']for s in stages if s['name'].startswith(('09-','10-','11-'))
        for e in json.loads((out/(s['name']+'.json')).read_text())['trace']]
    for pc in (0x89755fc,0x89756a8,0x899f434,0x897572c,0x895ec4c,
               0x895edf4,0x895ef2c,0x899aff8,0x899b06c,0x8919440):assert B+pc in pcs,hex(pc)
    assert not any(B+0x89da288<=p<B+0x89da364 for p in pcs)
    assert final['frame']['x'][1]==int.from_bytes(body(bus.memory,INNER+0x38,4),'little')
    assert body(bus.memory,COMM+0x110,4)==comm_before_request[0x110:0x114]
    assert all(before[a]==bus.memory[a]for a in before if not COMM<=a<COMM+0x8e0)
    assert all(PROVIDER+0x10+j not in bus.memory for j in range(8))
    check=restore(kernel,out/'checkpoint.json');assert check['frame']==final['frame']and check['bus'].memory==bus.memory
    assert check['retained_native_frames']==native
    checks=dict(status='PASS',parameters=params,new_retired_instructions=sum(s['instructions']for s in stages),
        old_cases_reexecuted=0,wrapper=WRAPPER,wrapper_size=sizes['wrapper'],
        actual_wrapper_driver_writer=B+0x8974cfc,actual_wrapper_communication_writer=B+0x899f3c4,
        actual_inner_publication=B+0x89d9118,inner_size=sizes['inner'],slot=slot,
        packet=packet,header=int.from_bytes(body(bus.memory,packet,4),'little'),
        same_full_caller_reaches_native_provider=True,direct_transport_calls=0,
        wrapper_and_queue_and_inner_C_equal=True,complete_request_and_command_C_equal=True,
        explicit_software_modulus=modulus,original_communication_constructor_complete=False,
        payload24_word_copy_reached=False,hardware_reads_completed=0,hardware_writes=0,
        restore_equal=True,stop=final['stop'],stages=stages)
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','results-root','output'):p.add_argument('--'+n,type=Path,required=True)
    for n in ('tag','session-mode','modulus','word3'):p.add_argument('--'+n,type=lambda x:int(x,0),required=True)
    run(**vars(p.parse_args()))
