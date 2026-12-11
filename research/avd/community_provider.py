"""Actual revision198 AVD provider producer, with strict native input stops.

The native typed allocation stays blocked before its runtime view flags.
An independent post-allocation constructor component writes its own PAC vptr
at the already explicit provider address, stopping before absent mapped-base
X1 is consumed. Resume the retained helper Frame on that same sparse Bus.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import struct

from community_packet import B, IA, Image as PacketImage, Bus as PacketBus, execute
from community_irq_copy import sign

PROVIDER=0x510000
VIEW=B+0x7B5BA90
VTABLE=B+0x7B55268
MISSING_MAPPED_BASE=B+0x891916C
RANGES=((0x8965FD0,0x8966004),(0x85ECCDC,0x85ECCF8),
        (0x8027108,0x8027198),(0x8919120,0x89192AC),
        (0x8919414,0x8919440),(0x89602DC,0x8960358))


class Image(PacketImage):
    def read(self,address,width):
        try:return super().read(address,width)
        except ValueError:
            # A 16KiB chained-fixup page starts in the preceding fileset image.
            # Follow only that page through the enclosing file-backed segment.
            choices=[s for s in self.outer['segments']
                     if s['va']<=address and address+width<=s['va']+s['file_size']]
            if len(choices)!=1:raise
            s=choices[0];offset=s['file_offset']+address-s['va']
            return self.raw[offset:offset+width]

    def window(self,a,z):
        return [dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
                for i in self.md.disasm(self.read(B+a,z-a),B+a)]


class Bus(PacketBus):
    def write(self,pc,address,width,value):
        if PROVIDER<=address and address+width<=PROVIDER+0x60:
            encoded=(value&((1<<(width*8))-1)).to_bytes(width,'little')
            self.memory.update({address+j:b for j,b in enumerate(encoded)})
            self.accesses.append(dict(op='write',pc=pc,address=address,width=width,value=value))
        else:super().write(pc,address,width,value)


def static_binding(image):
    fixup=image.fixup(VTABLE+0x10)
    assert (fixup['target'],fixup['auth'],fixup['key'],fixup['diversity'],fixup['addrdiv'])==(
        B+0x8919414,1,0,0x5A12,1)
    name_pointer=image.fixup(VIEW+0x10)
    name=image.read(name_pointer['target'],64).split(b'\0',1)[0].decode()
    assert name=='site.CAvdWrapCtrlCatnip'
    flags,size=struct.unpack('<II',image.read(VIEW+0x28,8))
    assert size==0x60
    return dict(revision=0x198,provider_type=name.removeprefix('site.'),
        typed_view=VIEW,typed_view_name_fixup=name_pointer,
        typed_view_image_flags=flags,typed_view_image_size=size,
        image_metadata_only='runtime flags/zone/stats are not supplied to the Bus',
        vtable=VTABLE,write_method_fixup=fixup,
        native_chain=[
            dict(pc=B+0x8965FD8,role='compare final revision with198'),
            dict(pc=B+0x8965FE8,role='typed allocator for CAvdWrapCtrlCatnip'),
            dict(pc=B+0x8965FFC,role='constructor thunk89192a4 ->8919120'),
            dict(pc=B+0x8966164,role='publish returned provider in driver+b0'),
            dict(pc=B+0x89669A0,role='load driver+b0 as wrapper constructor x2'),
            dict(pc=B+0x899F380,role='wrapper saves x2; forwards it at899f3bc'),
            dict(pc=B+0x89D90D8,role='communication constructor retains x2'),
            dict(pc=B+0x895E874,role='base constructor writes x2 into receiver+5a8'),
            dict(pc=B+0x89602C0,role='helper reads receiver+5a8'),
            dict(pc=B+0x8960304,role='virtual write, this=provider, offset=x1, word=x2'),
            dict(pc=B+0x8919438,role='STR W2,[mapped_base + unsigned32 offset]')],
        mapped_base_source=dict(call_pc=B+0x8964740,vtable_slot=0x78,
            return_save=B+0x8964744,native_stack_field=0x48,
            constructor_load=B+0x8965FF0,constructor_store=MISSING_MAPPED_BASE),
        windows=[dict(start=B+a,end=B+z,instructions=image.window(a,z)) for a,z in (
            (0x896471C,0x8964754),(0x8965FD0,0x8966004),(0x8966164,0x8966170),
            (0x8966994,0x89669AC),(0x899F36C,0x899F3D0),
            (0x89D90C4,0x89D90E4),(0x895E86C,0x895E87C),
            (0x85ECCDC,0x85ECCF8),(0x8027108,0x8027198),
            (0x8919120,0x8919184),(0x8919414,0x8919440))])


def run(kernel,previous,output,allocation_checkpoint=None):
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    previous=json.loads(Path(previous).read_text())
    retained=copy.deepcopy(previous['frame'])
    assert retained['pc']==B+0x89602DC and retained['x'][22]==PROVIDER
    image=Image(kernel);binding=static_binding(image)
    (output/'target-bindings.json').write_text(json.dumps(binding,indent=2)+'\n')
    code={};rows=[]
    for a,z in RANGES:
        for row in image.window(a,z):
            code[row['pc']]=bytes.fromhex(row['bytes']);rows.append(row)
    (output/'target-code.json').write_text(json.dumps(rows,indent=2)+'\n')
    bus=Bus();bus.memory={r['address']:r['value'] for r in previous['memory']}
    assert not any(PROVIDER<=a<PROVIDER+0x60 for a in bus.memory)
    original_bytes=copy.deepcopy(bus.memory)
    (output/'retained-original-frame.json').write_text(json.dumps(retained,indent=2)+'\n')
    cases=[]
    def save(name,incoming,result,abi):
        result.update(incoming_frame=incoming,component_abi=abi,
            memory=[dict(address=a,value=v) for a,v in sorted(bus.memory.items())],
            accesses=copy.deepcopy(bus.accesses),retained_original_frame=retained)
        (output/(name+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        cases.append(dict(name=name,retired_instructions=result['retired_instructions'],stop=result['stop']))
        return result
    # Native factory allocation, before any allocation return is available.
    allocation=copy.deepcopy(retained)
    allocation['pc'],allocation['sp']=B+0x8965FE0,0x763100
    bus.accesses=[]
    if allocation_checkpoint is None:
        allocated=execute(code,allocation,bus)
    else:
        allocated=json.loads(Path(allocation_checkpoint).read_text())
        assert allocated['incoming_frame']==allocation and allocated['retained_original_frame']==retained
        bus.memory={r['address']:r['value'] for r in allocated['memory']}
        bus.accesses=copy.deepcopy(allocated['accesses'])
    assert allocated['stop']==dict(kind='memory',pc=B+0x85ECCE0,
        address=VIEW+0x28,width=4,first_missing=VIEW+0x28)
    save('native-typed-allocation',allocation,allocated,dict(
        provenance='NEW_NATIVE_FACTORY_COMPONENT_AT_REVISION198_BRANCH',
        stack=allocation['sp'],allocation_return='absent',
        runtime_typed_view_flags='absent; image0x64 not adopted as live flags',
        runtime_typed_zone_and_stats='absent; no image zero adopted'))
    # Separate post-allocation component: the local provider address already
    # comes from the previous explicit ABI. X1 has no native getter result.
    constructor=copy.deepcopy(retained)
    constructor['pc'],constructor['sp']=B+0x8919120,0x763300
    constructor['x'][0],constructor['x'][4]=PROVIDER,0
    constructor['x'][30]=0x7FFF9200  # New component's canonical return ABI.
    # Unknown argument slots are labelled local register canaries, not data.
    for j in (1,2,3):constructor['x'][j]=0xC0DE0000+j*0x101
    bus.accesses=[]
    produced=execute(code,constructor,bus,boundaries=(MISSING_MAPPED_BASE,))
    assert produced['stop']==dict(kind='component_boundary',pc=MISSING_MAPPED_BASE)
    produced['stop']=dict(kind='native_argument',pc=MISSING_MAPPED_BASE,register='x1',
        native_producer_call=B+0x8964740,native_stack_save=B+0x8964744,
        reason='map-object virtual getter result at native SP+48 is absent; stop before STP consumes x1')
    save('provider-constructor-prefix',constructor,produced,dict(
        provenance='NEW_POST_ALLOCATION_CAVDWRAPCTRLCATNIP_COMPONENT',
        receiver=PROVIDER,w4=0,w4_source_pc=B+0x8965FF8,
        unknown_native_argument_registers=[1,2,3],
        new_component_return_address=constructor['x'][30],
        canaries={f'x{j}':constructor['x'][j] for j in (1,2,3)},
        allocation_return_and_native_publication='not supplied; independent component precondition',
        write_backed_object_size=0x60,object_initial_bytes='absent'))
    assert all(PROVIDER+j in bus.memory for j in range(13))
    assert not any(PROVIDER+0x10+j in bus.memory for j in range(8))
    # The vptr is entirely produced by target PACDA/STR. Only its referenced
    # vtable method is materialized from target image chained-fixup metadata.
    f=binding['write_method_fixup']
    modifier=(f['field']&((1<<48)-1))|(f['diversity']<<48)
    encoded=sign(f['target'],modifier,IA).to_bytes(8,'little')
    bus.memory.update({f['field']+j:b for j,b in enumerate(encoded)})
    bus.accesses=[]
    helper_input=copy.deepcopy(retained)
    continued=execute(code,helper_input,bus)
    assert continued['stop']==dict(kind='memory',pc=B+0x891941C,
        address=PROVIDER+0x10,width=8,first_missing=PROVIDER+0x10)
    assert continued['frame']['x'][0:3]==[PROVIDER,0x1092CF4,2]
    assert continued['frame']['x'][20]==retained['x'][20]
    assert continued['frame']['x'][19]==24
    assert any(e['pc']==B+0x8960304 and e['authenticated'] for e in continued['architecture_events'])
    save('resumed-helper-provider',helper_input,continued,dict(
        provenance='EXACT_RETAINED_HELPER_FRAME_RESUME; constructor prefix on same component Bus',
        first_instruction=B+0x89602DC,original_packet_word=2,
        provider_body_source='real8919120 prefix; vptr not hand-filled',
        vtable_method_source='target format8 member7b55278',
        hardware_backing='absent',mapped_base='absent'))
    assert retained==previous['frame']
    assert all(bus.memory[a]==v for a,v in original_bytes.items())
    assert not any(PROVIDER+0x10<=a<PROVIDER+0x60 for a in bus.memory)
    summary=dict(status='PASS_PROVIDER_VPTR_PRODUCED_REAL_METHOD_ENTERED',revision=0x198,
        target_provider_type=binding['provider_type'],typed_view=VIEW,provider_vtable=VTABLE,
        write_method=B+0x8919414,actual_vptr_writer=B+0x891915C,
        new_retired_instructions=sum(c['retired_instructions'] for c in cases),components=cases,
        provider_method_entries=1,provider_method_returns=0,helper_words_completed=0,
        shared_sram_bytes_produced=0,hardware_writes=0,
        retained_original_frame_preserved=True,old_cases_reexecuted=0,
        next_dependencies=['native typed view runtime flags at7b5bab8, then zone/stats and allocation lifecycle',
            'native map-object +78 getter return saved at SP+48; ctor x1 ->provider+10',
            'remaining provider constructor IOService/registry inputs and native publication',
            'backing for mapped_base+1092cf4 when the actual store8919438 is reached'])
    (output/'results.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','previous','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--allocation-checkpoint',type=Path,
        help='Reuse this already executed allocation stop while running only later new components')
    a=p.parse_args();run(a.kernel,a.previous,a.output,a.allocation_checkpoint)
