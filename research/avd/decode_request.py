"""Explicit complete72B DECODE request -> real target packet/transport prefix.

Restores the existing command-slot Bus. Missing native wrapper/descriptor
Frames remain saved; the new caller parameters are software inputs, not a
device bitstream, mapped DMA range, completed constructor or native queue run.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess

import command_packet as parent
from decode_request_execute import execute
from community_emulator import load_community
from community_provider import Image,B

RAW,DESCRIPTOR=0x690000,0x6a0000
STACK,END=0x7a0000,0x7b0000
COPY_SP,REQUEST=STACK+0x4000,STACK+0x4060
SLOT,HOST,POLICY=STACK+0x7000,STACK+0x7008,STACK+0x7010
RETURN=0x7fffa100
RANGES=((0x895ebe0,0x895ec4c),(0x895ec4c,0x895ee98),
        (0x895ef88,0x895ef9c),(0x8968a9c,0x8968ab4),(0x89755dc,0x89757f4))


def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')
def body(memory,a,n):return bytes(memory[a+j]for j in range(n))
def put(memory,a,value,n):
    data=value.to_bytes(n,'little');memory.update({a+j:v for j,v in enumerate(data)})


class Bus(parent.Bus):
    def write(self,pc,address,width,value):
        if STACK<=address and address+width<=END:
            put(self.memory,address,value&((1<<(width*8))-1),width)
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,
                value=value&((1<<(width*8))-1)))
        else:super().write(pc,address,width,value)


def binding(kernel):
    im,code,rows=parent.code_for(kernel)
    for lo,hi in RANGES:
        for row in im.window(lo,hi):
            code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    for page in range(STACK,END,4096):code.setdefault(page,b'')
    code.setdefault(RETURN,b'')
    return im,code,rows


def construct_request(*,client,descriptor_address,tag,parameter,slot,context,flag,codec,word3):
    """All values are explicit caller inputs; no Apple object lifecycle implied."""
    for name,x,bits in [('tag',tag,16),('parameter',parameter,32),('slot',slot,3),
                       ('context',context,32),('flag',flag,8),('codec',codec,4),('word3',word3,32)]:
        if not 0<=x<1<<bits:raise ValueError(f'{name} outside {bits}-bit caller ABI')
    r=bytearray(72);d=bytearray(20)
    struct.pack_into('<Q',r,0,client);struct.pack_into('<I',r,8,tag)
    struct.pack_into('<Q',r,0x10,descriptor_address)
    struct.pack_into('<IIII',r,0x18,parameter,slot,context,1);r[0x28]=flag
    struct.pack_into('<I',d,4,codec);struct.pack_into('<I',d,0x10,word3)
    return bytes(r),bytes(d)


def restore(kernel,checkpoint):
    saved=json.loads(Path(checkpoint).read_text())
    assert saved['provenance']=='EXPLICIT_SOFTWARE_DECODE_REQUEST_ON_RESTORED_COMMAND_BUS'
    bus=Bus();bus.memory={r['address']:r['value']for r in saved['memory']}
    _,code,_=binding(kernel)
    return dict(bus=bus,frame=copy.deepcopy(saved['frame']),code=code,
        retained_native_frames=copy.deepcopy(saved['retained_native_frames']),
        input_abi=copy.deepcopy(saved['input_abi']))


def run(kernel,results_root,output,*,tag,parameter,context,flag,codec,word3,client):
    q,out=Path(results_root),Path(output);out.mkdir(parents=True,exist_ok=True)
    values=dict(tag=tag,parameter=parameter,context=context,flag=flag,codec=codec,word3=word3,client=client)
    if (out/'checks.json').exists():
        old=json.loads((out/'checks.json').read_text());assert old['parameters']==values
        print(json.dumps(dict(old,cached=True),indent=2));return old
    save(out/'experiment.json',dict(hypothesis='explicit72B caller request is copied by actual8968a9c..8ab0; real895ebe0 produces slot/tag, actual generic DECODE builds80B and enqueues into the restored ring; actual transport reads the new packet before strict mapped-base stop',
        expected='complete request copy; target-produced generic DECODE prefix plus existing allocation tail; exact native wrapper/descriptor Frames retained',
        reject='invent native bitstream, complete pending constructor, supply mapped-base or reorder existing native consumer',
        caller_input=values,old_cases_reexecuted=0))
    previous=q/'avd-command-packet/checkpoint.json';restored=parent.restore(kernel,previous)
    bus=Bus();bus.memory=restored['bus'].memory;before=copy.deepcopy(bus.memory)
    native=copy.deepcopy(restored['retained_native_frames']);native['old_pending_provider']=restored['frame']
    native_decode=json.loads((q/'avd-community-packet/decode-producer.json').read_text())
    native['old_missing_descriptor']=native_decode['frame'] # Frame only, no other Bus RAM.
    im,code,rows=binding(kernel);stages=[];all_accesses=[]

    def fresh(pc,assign=None,sp=END-0x100):
        f=copy.deepcopy(restored['frame']);f.update(pc=B+pc,sp=sp,nzcv=0,q=[0]*32,fpcr=0,fpsr=0)
        f['x'][30]=RETURN
        for k,v in (assign or {}).items():f['x'][k]=v
        return f

    def stage(name,frame,boundaries=()):
        p=out/(name+'.json');r=None
        if p.exists():
            old=json.loads(p.read_text());written=set();valid=old['incoming_frame']==frame
            for e in old['accesses']:
                if e['op']=='write':written.update(range(e['address'],e['address']+e['width']))
                elif e['op']=='read':valid&=all(a in written or bus.memory.get(a)==v for a,v in
                    zip(range(e['address'],e['address']+e['width']),e['value'].to_bytes(e['width'],'little')))
            valid&=old['stop']['kind']!='memory' or old['stop']['first_missing']not in bus.memory
            valid&=all(code.get(t['pc'],b'').hex()==t['bytes']for t in old['trace'])
            if valid and old['stop']['kind'] not in ('unicorn_error',):
                for e in old['accesses']:
                    if e['op']=='write':put(bus.memory,e['address'],e['value'],e['width'])
                r=old
                if old['stop']['kind']=='unsupported_load_address':
                    # Continue the already saved strict preissue Frame; do not
                    # reexecute its successfully retired prefix.
                    save(out/(name+'-executor-predecessor.json'),old)
                    bus.accesses=[];delta=execute(code,old['frame'],bus,boundaries=boundaries)
                    delta.update(incoming_frame=copy.deepcopy(frame),
                        accesses=old['accesses']+copy.deepcopy(bus.accesses),
                        memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())],
                        resume_from_saved_frame=old['frame'])
                    delta['trace']=old['trace'][:-1]+delta['trace']
                    delta['retired_instructions']+=old['retired_instructions']
                    delta['architecture_events']=old['architecture_events']+delta['architecture_events']
                    r=delta;save(p,r)
        if r is None:
            bus.accesses=[];r=execute(code,frame,bus,boundaries=boundaries)
            r.update(incoming_frame=copy.deepcopy(frame),accesses=copy.deepcopy(bus.accesses),
                memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())])
            save(p,r)
        stages.append(dict(name=name,instructions=r['retired_instructions'],stop=r['stop']))
        all_accesses.extend(r['accesses']);return r

    def missing(r,pc,address):
        assert r['stop']['kind']=='memory' and r['frame']['pc']==B+pc,r['stop']
        assert r['stop']['address']==address,r['stop']

    comm_before=body(bus.memory,parent.COMM,0x8e0)
    acquire=stage('01-actual-session-slot-acquire',fresh(0x895ebe0,
        {0:parent.COMM,1:SLOT,2:HOST,3:POLICY,4:tag},sp=END-0x2000),(RETURN,))
    assert acquire['stop']==dict(kind='component_boundary',pc=RETURN),acquire['stop']
    slot=int.from_bytes(body(bus.memory,SLOT,4),'little')
    assert acquire['frame']['x'][0]==0 and 0<=slot<8
    host=int.from_bytes(body(bus.memory,HOST,8),'little')
    request,descriptor=construct_request(descriptor_address=DESCRIPTOR,slot=slot,**values)
    for a,data in [(RAW,request),(DESCRIPTOR,descriptor)]:
        assert all(a+j not in bus.memory for j in range(len(data)))
        bus.memory.update({a+j:v for j,v in enumerate(data)})
    copied=stage('02-actual-complete72B-request-copy',fresh(0x8968a9c,{21:RAW},sp=COPY_SP),(B+0x8968ab4,))
    assert copied['stop']==dict(kind='component_boundary',pc=B+0x8968ab4)
    assert body(bus.memory,REQUEST,72)==request
    fullcaller=stage('03-native-wrapper-validation-stop',fresh(0x89755dc,{0:parent.OWNER,1:REQUEST},sp=END-0x3000))
    missing(fullcaller,0x89755fc,parent.OWNER+0x248);native['wrapper_validation']=fullcaller['frame']
    # An independent exact caller-tail component still stops on its unknown
    # communication publication. No validation-return or wrapper+8 is supplied.
    tail=copy.deepcopy(fullcaller['frame']);tail['pc']=B+0x897572c
    caller=stage('04-strict-caller-argument-load',tail)
    missing(caller,0x897572c,parent.OWNER+8);native['caller_argument_load']=caller['frame']
    generic_input=fresh(0x895ec4c,{0:parent.COMM,1:DESCRIPTOR,2:parameter,
        3:slot,4:tag,5:flag},sp=END-0x5000)
    produced=stage('05-complete-generic-DECODE-to-native-diagnostic',generic_input)
    missing(produced,0x895e7f0,B+0xac86c50);native['new_native_diagnostic']=produced['frame']
    # Same finite observer-return contract as the parent, on a NEW DECODE input.
    # Real unwind returns to the producer; the native counter remains unknown.
    observer=copy.deepcopy(produced['frame']);observer['pc']=B+0x895e828
    queued=stage('06-explicit-observer-return-real-enqueue-and-DECODE-return',observer,(RETURN,))
    missing(queued,0x895ef74,B+0x7b54a60)
    native['new_null_inner_object_diagnostic']=queued['frame']
    # The actual kick sees this+5b0==0 from the retained Z_ZERO history.
    # Preserve its strict log-global Frame; a separate finite logging-return
    # ABI continues the ORIGINAL error value/epilogue, not a successful kick.
    after_log=copy.deepcopy(queued['frame']);after_log['pc']=B+0x895ef88
    queued=stage('07-explicit-log-return-real-not-ready-error-and-DECODE-return',after_log,(RETURN,))
    assert queued['stop']==dict(kind='component_boundary',pc=RETURN),queued['stop']
    assert queued['frame']['sp']==generic_input['sp'] and queued['frame']['x'][0]==host
    production_slot=int.from_bytes(comm_before[0x114:0x118],'little')
    packet=parent.COMM+0x5d0+production_slot*96
    actual_packet=body(bus.memory,packet,96)
    # An explicit transport-method ABI for the newly produced ring slot. The
    # old consumer remains paused on slot0 and is never advanced here.
    transport=stage('08-new-packet-actual-transport-to-native-map-stop',
        fresh(0x89da288,{0:parent.COMM,1:packet,2:production_slot},sp=END-0x7000))
    missing(transport,0x891941c,parent.PROVIDER+0x10)
    # Retain next real codec dependency independently: its full formatter
    # cannot yet run for this packet before old slot0 transport returns.
    input_abi=dict(kind='EXPLICIT_SOFTWARE_COMPLETE_REQUEST_AND_SPARSE_DESCRIPTOR',parameters=values,
        caller_request=RAW,internal_request=REQUEST,descriptor=DESCRIPTOR,
        descriptor_bytes=20,descriptor_runtime_fields='only software caller-owned, not native codec object',
        complete_request_bytes=72,reserved_bytes='explicit software caller zeros',
        request_copy='actual8968a9c..8ab0 from external argument x21',
        slot_and_tag='actual895ebe0 free-slot scan/write; no prefilled busy/tag',
        fresh_alloc_tail_origin=restored['allocation_abi'],
        diagnostic_return='explicit finite observer ABI895e828; actual unwind and producer return',
        kick_error_log_return='separate finite void logging-return ABI895ef88; actual MOV0xe00002c0 error and epilogue; no inner object or successful kick',
        transport='independent real89da288 method; index is actual enqueue slot, no native queue-order completion',
        generic_only='codec formatter/frame/IOVA not provided; original caller validation and communication publication remain pending',
        inherited_modulus=int.from_bytes(comm_before[0x5b8:0x5bc],'little'),
        modulus_origin='fresh allocation zero; whole constructor pending before89d91d4 writer4')
    final=dict(provenance='EXPLICIT_SOFTWARE_DECODE_REQUEST_ON_RESTORED_COMMAND_BUS',
        frame=transport['frame'],stop=transport['stop'],input_abi=input_abi,
        retained_native_frames=native,memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())],
        parent_checkpoint=str(previous),packet=packet,production_slot=production_slot,
        generic_return_frame=queued['frame'],stages=stages)
    save(out/'checkpoint.json',final) # Target first, independent C afterwards.
    save(out/'target-bindings.json',dict(words=rows,input_abi=input_abi,
        caller=im.window(0x897572c,0x8975748),
        native_wrapper_writer=im.window(0x8974cc8,0x8974d08),
        request_ingress=im.window(0x8968a90,0x8968ad0),
        descriptor_reads=im.window(0x895ec7c,0x895ec84),
        real_modulus_writer=im.window(0x89d91c0,0x89d91dc)))
    (out/'request.bin').write_bytes(request);(out/'descriptor.bin').write_bytes(descriptor)
    (out/'packet.bin').write_bytes(actual_packet)
    libpath=out/'decode_request.so'
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        str(Path(__file__).with_suffix('.c')),'-o',str(libpath)],check=True)
    lib=C.CDLL(str(libpath.resolve()));u64=C.c_uint64;u32=C.c_uint32;ptr=C.c_void_p
    lib.decode_request_construct.argtypes=[ptr,ptr,u64,u64]+[u32]*7
    cr=C.create_string_buffer(72);cd=C.create_string_buffer(20)
    lib.decode_request_construct(cr,cd,client,DESCRIPTOR,tag,parameter,slot,context,flag,codec,word3)
    assert cr.raw==request and cd.raw==descriptor
    obj=C.create_string_buffer(comm_before,0x8e0);cs=u32();ch=u64();cp=u32()
    lib.decode_acquire.argtypes=[ptr,u32,C.POINTER(u32),C.POINTER(u64),C.POINTER(u32)]
    assert lib.decode_acquire(obj,tag,C.byref(cs),C.byref(ch),C.byref(cp))==0
    assert (cs.value,ch.value,cp.value)==(slot,host,int.from_bytes(body(bus.memory,POLICY,4),'little'))
    prefix=C.create_string_buffer(80);result_host=u64();result_slot=u32()
    lib.decode_generic.argtypes=[ptr,ptr,ptr,ptr,C.POINTER(u64),C.POINTER(u32)]
    assert lib.decode_generic(obj,cr,cd,prefix,C.byref(result_host),C.byref(result_slot))==0
    assert obj.raw==body(bus.memory,parent.COMM,0x8e0)
    assert result_host.value==queued['frame']['x'][0] and result_slot.value==production_slot
    assert prefix.raw==actual_packet[:80]
    lib.decode_transport.argtypes=[u64,u32,u64,u32,C.POINTER(u64),u64,u32]
    args=(u64*3)(*transport['frame']['x'][:3]);header=int.from_bytes(actual_packet[:4],'little')
    assert lib.decode_transport(packet,production_slot,parent.PROVIDER,header,args,
        transport['frame']['x'][20],transport['frame']['x'][19])==1
    # Full request access provenance and production-counter mutation are checked
    # once for this input. The old324/182/36/reset/IRQ cases execute zero times.
    copy_writes={e['address']+j for e in copied['accesses']if e['op']=='write'for j in range(e['width'])}
    assert set(range(REQUEST,REQUEST+72))<=copy_writes
    assert [e for e in produced['accesses']if e['op']=='read' and DESCRIPTOR<=e['address']<DESCRIPTOR+20]==[
        dict(op='read',pc=B+0x895ec7c,address=DESCRIPTOR+16,width=4,value=word3),
        dict(op='read',pc=B+0x895ec80,address=DESCRIPTOR+4,width=4,value=codec)]
    assert body(bus.memory,RAW,72)==request and body(bus.memory,DESCRIPTOR,20)==descriptor
    assert body(bus.memory,parent.COMM+0x110,4)==comm_before[0x110:0x114]
    assert not any(parent.OWNER+8+j in bus.memory for j in range(8))
    assert not any(parent.OWNER+0x248+j in bus.memory for j in range(8))
    assert not any(parent.PROVIDER+0x10+j in bus.memory for j in range(8))
    assert all(bus.memory[a]==v for a,v in before.items()if not parent.COMM<=a<parent.COMM+0x8e0)
    community,receipt=load_community(q/'source-recovery/recovered-artifacts/sources'/('eiln-avd-'+__import__('community_emulator').PIN))
    community_result=dict(commit=receipt['commit'],size=community.AVD_CM3_CMD_SIZE,
        decode_opcode=community.AVD_CM3_CMD_DECODE,h264_mode=community.AVD_CM3_MODE_H264,
        actual_header_bits=community.bitrepr32(header),
        reused='original command constants/bitrepr32; codec-specific J293 frame/IOVA/SRAM templates are not target request sources')
    assert community_result['size']==96 and community_result['decode_opcode']==header&31
    save(out/'community-source.json',community_result)
    check=restore(kernel,out/'checkpoint.json')
    assert check['frame']==transport['frame'] and check['bus'].memory==bus.memory
    assert check['retained_native_frames']==native
    checks=dict(status='PASS',parameters=values,new_retired_instructions=sum(s['instructions']for s in stages),
        old_cases_reexecuted=0,actual_request_copy_bytes=72,actual_generic_packet_prefix_bytes=80,
        complete_slot_bytes=96,packet=packet,header=header,session_slot=slot,production_slot=production_slot,
        actual_slot_writer=B+0x895ec24,actual_tag_writer=B+0x895ec34,
        descriptor_origin='explicit caller-owned software descriptor, required offset binding4/10',
        generic_return_host=host,codec_frame_or_IOVA_created=False,
        full_object_and_request_C_equal=True,exact_descriptor_accesses=True,
        independent_transport_not_native_consumer_advance=True,hardware_writes=0,
        restore_equal=True,stop=transport['stop'],stages=stages)
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2));return checks


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','results-root','output'):p.add_argument('--'+name,type=Path,required=True)
    for name in ('tag','parameter','context','flag','codec','word3','client'):
        p.add_argument('--'+name,type=lambda x:int(x,0),required=True)
    run(**vars(p.parse_args()))
