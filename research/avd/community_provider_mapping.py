"""Strict producers for the AVD provider's missing mapped virtual base.

No existing provider/packet/reset execution is repeated. Keep their pending
Frames while executing new mapping lifecycle components on the inherited Bus.
"""
from __future__ import annotations
import argparse
import bisect
import copy
import json
from pathlib import Path
import struct

from community_provider import Image, Bus as ProviderBus, B
from community_packet import execute, IA
from community_irq_copy import sign

MAP=0x540000
SERVICE=0x550000
DESCRIPTOR=0x560000
VTABLE=B+0x7A9AA58
GETTER=B+0x865DEBC
META_COUNTER=B+0xABA2AF4
RANGES=((0x860130C,0x86013F4),(0x865E39C,0x865E410),
        (0x865D62C,0x865D6F8),(0x865DEBC,0x865DEC8),
        (0x8964720,0x8964748))


class Bus(ProviderBus):
    def write(self,pc,address,width,value):
        if MAP<=address and address+width<=MAP+0x58:
            encoded=(value&((1<<(width*8))-1)).to_bytes(width,'little')
            self.memory.update({address+j:v for j,v in enumerate(encoded)})
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:super().write(pc,address,width,value)


def function_starts(image):
    kernel=next(im for im in image.images if any(s['va']<=GETTER<s['va']+s['file_size']
                                               for s in im['segments']))
    raw=image.raw;base=kernel['header_offset'];p=base+32
    for _ in range(struct.unpack_from('<I',raw,base+16)[0]):
        cmd,n=struct.unpack_from('<II',raw,p)
        if cmd==0x26:offset,size=struct.unpack_from('<II',raw,p+8)
        p+=n
    current=next(s['va']for s in kernel['segments']if s['file_offset']==base)
    result=[];value=shift=0
    for byte in raw[offset:offset+size]:
        value|=(byte&127)<<shift
        if byte&128:shift+=7;continue
        if not value:break
        current+=value;result.append(current);value=shift=0
    return result


def bindings(image):
    fixup=image.fixup(VTABLE+0x78)
    assert (fixup['target'],fixup['diversity'],fixup['auth'],fixup['key'],fixup['addrdiv'])==(
        GETTER,0x34F6,1,0,1)
    starts=function_starts(image);index=bisect.bisect_left(starts,GETTER)
    assert starts[index:index+2]==[GETTER,GETTER+12]
    getter=image.window(0x865DEBC,0x865DEC8)
    assert [(r['mnemonic'],r['operands'])for r in getter]==[
        ('bti','c'),('ldr','x0, [x0, #0x28]'),('ret','')]
    meta=image.fixup(VTABLE+0x38)
    assert meta['target']==B+0x865E1D0
    return dict(map_class='IOMemoryMap',vtable=VTABLE,getter_fixup=fixup,
        getter_function_bounds=[GETTER,GETTER+12],complete_getter=getter,
        metaclass_fixup=meta,metaclass=B+0xABA2AD0,object_size=0x58,
        actual_vptr_writer=B+0x865D69C,actual_faddress_initializer=B+0x865D6F4,
        faddress_offset=0x28,provider_field_offset=0x10,
        source_correspondence=[
            dict(file='xnu-10063.141.1/iokit/Kernel/IOService.cpp',line=8303,
                 role='mapDeviceMemoryWithIndex gets IODeviceMemory range then calls range->map(options)'),
            dict(file='xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp',line=5103,
                 role='IOMemoryMap::init writes fAddress=toAddress'),
            dict(file='xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp',line=5532,
                 role='LP64 getVirtualAddress returns fAddress'),
            dict(file='xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp',line=5748,
                 role='createMappingInTask allocates/initializes map, then calls makeMapping')],
        lifecycle=[
            dict(pc=B+0x89646D4,role='service=[AVD driver+128]'),
            dict(pc=B+0x8964708,role='virtual slot3d0/divd52d; base IOService implementation8601284'),
            dict(pc=B+0x86012C0,role='virtual getDeviceMemoryWithIndex slot3c8/div6c99; base860130c'),
            dict(pc=B+0x8601324,role='gIODeviceMemoryKey runtime symbol ataba23d0'),
            dict(pc=B+0x86012FC,role='range virtual mape8/div3ed6; base descriptor865e39c'),
            dict(pc=B+0x865E3B8,role='kernel_task runtime global at7ad2790'),
            dict(pc=B+0x865E40C,role='createMappingInTask865d5c8: requested address0, options|1, offset0'),
            dict(pc=B+0x865D630,role='map allocation zone/cache runtime global7a9ab20'),
            dict(pc=B+0x865D69C,role='actual IOMemoryMap vptr writer'),
            dict(pc=B+0x865D6B0,role='atomic metaclass instance count ataba2af4'),
            dict(pc=B+0x865D6F4,role='initial fAddress=requested address; zero is request, not completed mapping'),
            dict(pc=B+0x865D734,role='descriptor virtual makeMapping(slot100), result still required'),
            dict(pc=B+0x896470C,role='publish returned map in driver+100'),
            dict(pc=B+0x8964740,role='actual IOMemoryMap+78 getter'),
            dict(pc=B+0x8964744,role='save returned mapped virtual base at native SP+48'),
            dict(pc=B+0x8965FF0,role='native provider constructor X1=[SP+48]'),
            dict(pc=B+0x891916C,role='constructor writes X1 to provider+10')],
        dynamic_descriptor_class='requires actual IODeviceMemory array/property and virtual dispatch; no class guessed',
        windows=[dict(start=B+a,end=B+z,instructions=image.window(a,z))for a,z in (
            (0x89646D4,0x8964754),(0x8601284,0x86013F4),
            (0x865E39C,0x865E410),(0x865D5C8,0x865D784),
            (0x865E1D0,0x865E1E0),(0x8965FEC,0x8966000),(0x8919160,0x8919170))])


def run(kernel,provider,constructor,output):
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    prior=json.loads(Path(provider).read_text())
    ctor=json.loads(Path(constructor).read_text())
    pending=copy.deepcopy(prior['frame'])
    assert pending['pc']==B+0x891941C and ctor['frame']['pc']==B+0x891916C
    image=Image(kernel);binding=bindings(image)
    (output/'target-bindings.json').write_text(json.dumps(binding,indent=2)+'\n')
    bus=Bus();bus.memory={r['address']:r['value']for r in prior['memory']}
    original_memory=copy.deepcopy(bus.memory)
    code={};rows=[]
    for a,z in RANGES:
        for row in image.window(a,z):code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    # Existing executor admits pages for its code dictionary. A zero-length
    # entry admits this new write-only object page without adding any bytes to
    # either the instruction image or the strict Bus's valid-byte dictionary.
    code[MAP]=b''
    (output/'target-code.json').write_text(json.dumps(rows,indent=2)+'\n')
    preserved=dict(provider_pending_frame=pending,constructor_pending_frame=ctor['frame'],
        constructor_unknown_argument=ctor['stop'],original_provider_checkpoint=str(provider),
        original_constructor_checkpoint=str(constructor),
        status='HELD_PENDING_REAL_MAPPED_BASE; no old provider execution repeated')
    (output/'pending-provider-frames.json').write_text(json.dumps(preserved,indent=2)+'\n')
    cases=[]
    def stage(name,pc,assign,*,sp,boundaries=(),abi):
        incoming=copy.deepcopy(pending);incoming['pc'],incoming['sp']=B+pc,sp
        incoming['x'][30]=0x7FFF9300
        for r,v in assign.items():incoming['x'][r]=v
        bus.accesses=[]
        result=execute(code,incoming,bus,boundaries=boundaries)
        result.update(incoming_frame=incoming,component_abi=abi,
            memory=[dict(address=a,value=v)for a,v in sorted(bus.memory.items())],
            accesses=copy.deepcopy(bus.accesses),retained_provider_frame=pending)
        return result
    def save(name,result):
        (output/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        cases.append(dict(name=name,retired_instructions=result['retired_instructions'],stop=result['stop']))
    property_result=stage('device-memory-property',0x860130C,{0:SERVICE,1:0},sp=0x763400,
        abi=dict(provenance='NEW_BASE_IOSERVICE_METHOD_COMPONENT',service_address=SERVICE,index=0,
            property_and_dynamic_class='absent; not a produced service or descriptor return'))
    assert property_result['stop']==dict(kind='memory',pc=B+0x8601324,
        address=B+0xABA23D0,width=8,first_missing=B+0xABA23D0)
    save('device-memory-property',property_result)
    descriptor_result=stage('descriptor-map-entry',0x865E39C,{0:DESCRIPTOR,1:0},sp=0x763400,
        abi=dict(provenance='NEW_BASE_DESCRIPTOR_MAP_METHOD_COMPONENT',descriptor_address=DESCRIPTOR,
            options=0,descriptor_return_and_dynamic_type='absent; no native range supplied'))
    assert descriptor_result['stop']==dict(kind='memory',pc=B+0x865E3B8,
        address=B+0x7AD2790,width=8,first_missing=B+0x7AD2790)
    save('descriptor-map-entry',descriptor_result)
    allocation_result=stage('map-allocation-gate',0x865D62C,{},sp=0x763400,
        abi=dict(provenance='NEW_PRE_ALLOCATION_COMPONENT_AT_REAL_MAP_FACTORY_BLOCK',
            allocation_return='absent',unconsumed_incoming_registers='local canaries from retained Frame'))
    assert allocation_result['stop']==dict(kind='memory',pc=B+0x865D630,
        address=B+0x7A9AB20,width=8,first_missing=B+0x7A9AB20)
    save('map-allocation-gate',allocation_result)
    # Actual constructor block; stop before its missing atomic read/modify/write.
    ctor_result=stage('map-constructor-prefix',0x865D67C,{25:MAP},sp=0x763400,
        boundaries=(B+0x865D6B0,),abi=dict(provenance='NEW_POST_ALLOCATION_IOMEMORYMAP_COMPONENT',
            map_object=MAP,write_backed_size=0x58,initial_body='absent',
            native_allocation_and_publication='absent; separate component precondition'))
    assert ctor_result['stop']==dict(kind='component_boundary',pc=B+0x865D6B0)
    assert ctor_result['frame']['x'][10]==META_COUNTER
    assert not any(META_COUNTER+j in bus.memory for j in range(4))
    ctor_result['stop']=dict(kind='memory',pc=B+0x865D6B0,address=META_COUNTER,
        width=4,first_missing=META_COUNTER,operation='LDADD W8,W10,[X10]',
        reason='strict pre-issue stop at missing metaclass instance counter; no atomic or zero synthesized')
    save('map-constructor-prefix',ctor_result)
    assert all(MAP+j in bus.memory for j in range(8))
    assert not any(MAP+0x28+j in bus.memory for j in range(8))
    f=binding['getter_fixup']
    modifier=(f['field']&((1<<48)-1))|(f['diversity']<<48)
    encoded=sign(GETTER,modifier,IA).to_bytes(8,'little')
    bus.memory.update({f['field']+j:v for j,v in enumerate(encoded)})
    getter_result=stage('actual-avd-map-getter',0x8964720,{0:MAP},sp=0x763500,
        abi=dict(provenance='NEW_NATIVE_AVD_GETTER_BLOCK_WITH_REAL_CONSTRUCTOR_VPTR',
            map_object=MAP,mapped_address='absent',native_map_return='not supplied',
            return_store=B+0x8964744,provider_resume='pending actual getter return'))
    assert getter_result['stop']==dict(kind='memory',pc=B+0x865DEC0,
        address=MAP+0x28,width=8,first_missing=MAP+0x28)
    assert getter_result['frame']['x'][0]==MAP
    assert any(e['pc']==B+0x8964740 and e['authenticated']for e in getter_result['architecture_events'])
    save('actual-avd-map-getter',getter_result)
    assert all(bus.memory[a]==v for a,v in original_memory.items())
    assert not any(0x510010+j in bus.memory for j in range(8))
    assert not any(MAP+0x28+j in bus.memory for j in range(8))
    assert not any(0x763548+j in bus.memory for j in range(8))
    summary=dict(status='PASS_REAL_MAP_VPTR_AND_COMPLETE_GETTER_BOUND_STRICT_STATE_STOPS',
        applicable_revision=0x198,map_class='IOMemoryMap',getter=GETTER,
        new_retired_instructions=sum(c['retired_instructions']for c in cases),components=cases,
        getter_returned=False,mapped_base_produced=False,provider_field_produced=False,
        original_provider_frame_preserved=True,old_cases_reexecuted=0,
        shared_sram_bytes_produced=0,hardware_writes=0,
        next_dependencies=['gIODeviceMemoryKey runtime symbol/property array and actual range descriptor',
            'kernel_task and native map allocation zone/cache',
            'IOMemoryMap metaclass instance-count lifecycle',
            'real VM/makeMapping result producing map.fAddress; initial requested0 is not adopted',
            'then native getter return->SP+48->provider constructor X1->provider+10'])
    (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','provider','constructor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();run(a.kernel,a.provider,a.constructor,a.output)
