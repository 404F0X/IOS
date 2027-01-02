"""Complete new-allocation physical init: public-source C versus target A64.

The native descriptor's absent allocation history remains a stopped Frame.
This functional branch declares a separate zero-allocation ABI, executes the
real constructor body and complete selected init, and authenticates getLength.
"""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess

from community_provider import B,Image
from community_packet import execute,IA
from community_irq_copy import sign
from device_memory_producer import Bus as ProducerBus

OBJECT=0x590000
SIZE=0xB0
RETURN=0x7FFF9600
STACK=0x761E00
VTABLE=B+0x7A9B580
COUNTER=B+0xABA2BF4


class Bus(ProducerBus):
    def write(self,pc,address,width,value):
        if OBJECT<=address and address+width<=OBJECT+SIZE:
            value&=(1<<(width*8))-1
            self.memory.update({address+j:v for j,v in enumerate(value.to_bytes(width,'little'))})
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:super().write(pc,address,width,value)


def blob(bus,address,size):return bytes(bus.memory[address+j]for j in range(size))


def fields(body):
    def read(offset,width):return int.from_bytes(body[offset:offset+width],'little')
    return {name:dict(offset=off,width=n,value=read(off,n))for name,off,n in (
        ('vptr',0,8),('retain_count',8,4),('flags',0x20,4),
        ('dma_references',0x34,2),('length',0x50,8),('ranges',0x60,8),
        ('ranges_count',0x68,4),('task',0x70,8),('single_address',0x78,8),
        ('single_length',0x80,8),('wire_count',0x88,4),('initialized',0x8C,1),
        ('memory_entries',0x90,8),('pages',0x98,4),('highest_page',0x9C,4),
        ('reserved_A',0xA0,4),('reserved_B',0xA4,4),('prepare_lock',0xA8,8))}


def source_model(library,body,self_address,physical_range):
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(library),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(library.resolve()));fn=lib.avd_init_physical_one
    byteptr=C.POINTER(C.c_uint8)
    fn.argtypes=[byteptr,C.c_uint64,byteptr,C.c_uint32,C.c_uint32,C.c_uint64,C.c_uint32,C.c_uint64]
    fn.restype=C.c_int
    obj=(C.c_uint8*SIZE).from_buffer_copy(body)
    source=(C.c_uint8*16).from_buffer_copy(physical_range)
    result=fn(obj,self_address,source,1,0,0,0x820,0)
    return result,bytes(obj)


def run(args):
    output=args.output;output.mkdir(parents=True,exist_ok=True)
    old=json.loads(args.previous.read_text())
    getter=json.loads(args.getter.read_text())
    assert old['frame']['pc']==B+0x86641DC
    pending=copy.deepcopy(old['frame'])
    preserved=dict(native_init_frame=pending,provider_frame=old['retained_provider_frame'],
        map_getter_frame=getter['frame'],native_init_checkpoint=str(args.previous),
        allocation_history='absent; old 570000 body and native Frame untouched')
    (output/'retained-native-frames.json').write_text(json.dumps(preserved,indent=2)+'\n')
    bus=Bus();bus.memory={r['address']:r['value']for r in old['memory']}
    original_memory=copy.deepcopy(bus.memory)
    source=pending['x'][22];physical_range=blob(bus,source,16)
    pa,length=struct.unpack('<QQ',physical_range)
    assert (pa,length)==(0x3A0000000,0x1404000)
    assert not any(OBJECT+j in bus.memory for j in range(SIZE))
    assert not any(0x761000<=a<0x762000 for a in bus.memory)
    allocation=dict(provenance='NEW_FUNCTIONAL_ZERO_ALLOCATION_ABI',object=OBJECT,size=SIZE,
        alignment=16,allocation_bytes='zero by explicit new component contract',
        target_contract=dict(zone_call=B+0x8665640,zone_flags=4,
            fallback_call=B+0x8665664,fallback_flags=0x41004,zero_flag=4),
        source_contract=['osfmk/kern/zalloc.h:381..383,447 Z_ZERO',
            'libkern/c++/OSObject.cpp:295..310 operator new uses Z_WAITOK_ZERO',
            'iokit/Kernel/IOMemoryDescriptor.cpp:2049..2053 allocation-zero guarantee'],
        native_allocation_status='still absent; no zone/cache/counter supplied',
        args=dict(buffers=source,count=1,offset=0,task=0,options=0x820,mapper=0),
        physical_range=dict(address=pa,length=length,provenance='old own factory STP at86670ac'),
        stack=STACK,return_pc=RETURN,software_pac_profile='same explicit AVD IA/IB/DA keys',
        registry_type='native parent/subrange selection remains pending')
    (output/'allocation-abi.json').write_text(json.dumps(allocation,indent=2)+'\n')
    for j in range(SIZE):bus.memory[OBJECT+j]=0
    image=Image(args.kernel);code={};rows=[]
    ranges=((0x8666D38,0x8666D78),(0x8664120,0x8664858),
        (0x7FC0A50,0x7FC0B2C),(0x865E3C0,0x865E3E4),(0x865E84C,0x865E858),
        (0x866562C,0x8665678))
    for a,z in ranges:
        for row in image.window(a,z):
            code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    code[OBJECT]=b'';code[0x761000]=b''
    (output/'target-code.json').write_text(json.dumps(rows,indent=2)+'\n')
    cases=[]
    def stage(name,pc,assign,*,abi,boundaries):
        incoming=copy.deepcopy(pending);incoming['pc']=B+pc;incoming['sp']=STACK
        incoming['x'][30]=RETURN
        for r,v in assign.items():incoming['x'][r]=v
        bus.accesses=[]
        result=execute(code,incoming,bus,boundaries=boundaries)
        result.update(incoming_frame=incoming,component_abi=abi,
            memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())],
            accesses=copy.deepcopy(bus.accesses))
        (output/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        cases.append(dict(name=name,retired_instructions=result['retired_instructions'],stop=result['stop']))
        return result
    constructor=stage('new-object-constructor-body',0x8666D38,{0:OBJECT},
        boundaries=(B+0x8666D74,),abi=dict(provenance='NEW_ZERO_ALLOCATION_CONSTRUCTOR_BODY',
            object=OBJECT,metaclass_accounting='stops before absent counter; function body continuation ABI only'))
    assert constructor['stop']==dict(kind='component_boundary',pc=B+0x8666D74)
    assert constructor['frame']['x'][10]==COUNTER
    assert not any(COUNTER+j in bus.memory for j in range(4))
    body=blob(bus,OBJECT,SIZE)
    model_result,model_body=source_model(output/'device_memory_init.so',body,OBJECT,physical_range)
    target=stage('complete-physical-init',0x8664120,
        {0:OBJECT,1:source,2:1,3:0,4:0,5:0x820,6:0},boundaries=(RETURN,),
        abi=dict(provenance='NEW_FRESH_OBJECT_FULL_PHYSICAL_ONE_RANGE_INIT',
            allocation_contract=allocation,constructor_body='produced by target prefix',
            lifecycle='metaclass counter/native allocation and registry publication remain pending'))
    assert target['stop']==dict(kind='component_boundary',pc=RETURN),target['stop']
    assert target['frame']['x'][0]==1 and model_result==1
    target_body=blob(bus,OBJECT,SIZE)
    assert target_body==model_body
    assert any(e['op']=='retab'and e['authenticated']for e in target['architecture_events'])
    (output/'target-initialized-object.bin').write_bytes(target_body)
    (output/'source-initialized-object.bin').write_bytes(model_body)
    property_result=dict(source='public initWithOptions complete physical/count-one branch',
        model_return=model_result,target_return=target['frame']['x'][0],
        compared_object_bytes=SIZE,byte_differences=[],fields=fields(target_body),
        physical_range_copied=target_body[0x78:0x88].hex(),
        input_range_stack=source,source_model='device_memory_init.c')
    (output/'source-target-result.json').write_text(json.dumps(property_result,indent=2)+'\n')
    f=image.fixup(VTABLE+0xB0)
    assert (f['target'],f['diversity'],f['auth'],f['key'],f['addrdiv'])==(B+0x865E84C,0xB392,1,0,1)
    modifier=(f['field']&((1<<48)-1))|(f['diversity']<<48)
    encoded=sign(f['target'],modifier,IA).to_bytes(8,'little')
    for j,v in enumerate(encoded):bus.memory[f['field']+j]=v
    consumed=stage('actual-virtual-length-consumer',0x865E3C0,{0:OBJECT},
        boundaries=(B+0x865E3E4,),abi=dict(provenance='NEW_POST_KERNEL_TASK_MAP_GETLENGTH_BLOCK',
            object=OBJECT,entry='actual authenticated virtual length call block; kernel_task remains absent'))
    assert consumed['stop']==dict(kind='component_boundary',pc=B+0x865E3E4)
    assert consumed['frame']['x'][0]==length
    assert any(e['pc']==B+0x865E3E0 and e['authenticated']for e in consumed['architecture_events'])
    assert all(bus.memory[a]==v for a,v in original_memory.items())
    assert not any(B+0x7AD2790+j in bus.memory for j in range(8))
    assert not any(0x510010+j in bus.memory for j in range(8))
    summary=dict(status='PASS_FULL_PHYSICAL_INIT_SOURCE_C_EQUALS_TARGET_A64',applicable_revision=0x198,
        new_retired_instructions=sum(c['retired_instructions']for c in cases),components=cases,
        new_object=OBJECT,initialized=True,source_C_target_match_bytes=SIZE,
        source_return=model_result,target_return=target['frame']['x'][0],
        actual_virtual_get_length=consumed['frame']['x'][0],fields=fields(target_body),
        native_frame_preserved=True,native_allocation_completed=False,
        native_registry_range_type='pending parent/subrange branch',
        property_published=False,mapping_va_produced=False,old_cases_executed=0,
        next_dependencies=['native allocator/zone and metaclass accounting for original570000',
            'actual registry parent/subrange selection and array/property publication',
            'kernel_task and descriptor makeMapping for mapped VA; initialized physical PA is not a VA'])
    (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    (output/'check.json').write_text(json.dumps(dict(status='PASS',
        checks=['new zero allocation ABI distinct from untouched native pause',
            'full physical init returns true under original A64 and public-source C',
            'entire176-byte target object equals C result',
            'actual PAC-authenticated virtual getLength returns produced range length',
            'all inherited own Bus bytes and runtime missing inputs preserved'],
        old_cases_executed=0,additional_guest_instructions_executed=0),indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','previous','getter','output'):p.add_argument('--'+n,type=Path,required=True)
    run(p.parse_args())
