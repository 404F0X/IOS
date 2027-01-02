"""Check only the new packet execution artifacts and bind target field writers.

No retained reset/IRQ/copy or new packet execution is repeated here.
"""
import argparse
import json
from pathlib import Path
import struct
from community_packet import B, IA, IB, DA, Image, VTABLE


def allocation_context(image):
    windows=[]
    for a,z in ((0x89D91F0,0x89D9288),(0x896CBD4,0x896CC44)):
        rows=[dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
              for i in image.md.disasm(image.read(B+a,z-a),B+a)]
        windows.append(dict(start=B+a,end=B+z,instructions=rows))
    call=next(i for i in windows[0]['instructions'] if i['pc']==B+0x89D926C)
    assert call['mnemonic']=='bl' and call['operands']==f'#{B+0x896CBD4:#x}'
    return dict(record='this+130+slot*88; host pointer at record+8; IOVA at record+10',
        caller=B+0x89D926C,callee=B+0x896CBD4,size_argument=0xB88D8,type_argument=2,
        slot_count=8,next_real_callee=B+0x896CC7C,windows=windows,
        status='STATIC_NATIVE_ALLOCATION_ENTRY_BOUND; no allocator return, backing, or IOVA supplied')


def run(kernel,previous,output):
    output=Path(output)
    read=lambda name:json.loads((output/(name+'.json')).read_text())
    image=Image(kernel)
    original=json.loads(Path(previous).read_text())['frame']
    names=('decode-producer','abort-producer','subclass-vptr-writer',
           'enqueue-copy-component','native-getter-sender-helper')
    cases={name:read(name) for name in names}
    assert all(c['retained_original_helper_frame']==original for c in cases.values())
    assert read('retained-original-frame')==original
    assert all(len(c['frame']['q'])==32 for c in cases.values())
    decode=cases['decode-producer']
    assert decode['stop']['pc']==B+0x895EC7C and decode['stop']['address']==0x680010
    assert not any(0x680000<=r['address']<0x681000 for r in decode['memory'])
    abort=cases['abort-producer']
    assert abort['stop']['pc']==B+0x895E7F0
    memory={r['address']:r['value'] for r in abort['memory']}
    source=int.from_bytes(bytes(memory[abort['frame']['sp']+j]for j in range(8)),'little')
    prefix=bytes(memory[source+j]for j in range(80))
    assert prefix==(output/'abort-command-prefix.bin').read_bytes()
    assert len(prefix)==80 and struct.unpack('<20I',prefix)==(2,)+(0,)*19
    source_writes={a['address']+j for a in abort['accesses'] if a['op']=='write'
                   and B+0x895F178<=a['pc']<=B+0x895F194 for j in range(a['width'])}
    assert set(range(source,source+80))<=source_writes
    enqueue=cases['enqueue-copy-component'];sender=cases['native-getter-sender-helper']
    packet=original['x'][0]+0x5d0
    memory={r['address']:r['value'] for r in sender['memory']}
    assert bytes(memory[packet+j]for j in range(80))==prefix
    assert not any(packet+j in memory for j in range(80,96))
    assert not any(0x600000<=a<0x600060 for a in memory)
    assert sender['stop']['pc']==B+0x89602DC and sender['stop']['address']==0x510000
    assert (sender['frame']['x'][2],sender['frame']['x'][20],sender['frame']['x'][19])==(2,packet+4,24)
    packet_writes={a['address']+j for a in enqueue['accesses'] if a['op']=='write'
                   and B+0x7FC0A50<=a['pc']<B+0x7FC0B2C for j in range(a['width'])}
    assert set(range(packet,packet+80))<=packet_writes
    assert all(a.get('authenticated',True) for c in cases.values() for a in c['architecture_events'])
    assert not any(a['op']=='write' and a['address']<0x2000000 and a['address']>=0x1000000
                   for c in cases.values() for a in c['accesses'])
    # Bind target mode dispatch and each codec's inline packet writer by the
    # actual jump-table displacement, authenticated vtable entry and raw bytes.
    dispatch=[]
    targets=(0x89D951C,0x89D98EC,0x89D9B80,0x89D9E54)
    names_codec=('H265','H264','VP9','mode3 (codec name unbound)')
    offsets=struct.unpack('<4i',image.read(B+0x895F954,16))
    for mode,(name,target,relative) in enumerate(zip(names_codec,targets,offsets)):
        branch=B+0x895F77C+relative
        f=image.fixup(VTABLE+0x70+mode*8)
        assert f['target']==B+target
        window=image.read(branch,0x50)
        instructions=[dict(pc=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
                      for i in image.md.disasm(window,branch)]
        load=next(i for i in instructions if i['mnemonic']=='ldr' and i['operands'].startswith('x8, [x16,'))
        assert f'#{0x70+mode*8:#x}' in load['operands']
        dispatch.append(dict(mode=mode,name=name,jump_table_field=B+0x895F954+mode*4,
            displacement=relative,branch_block=branch,vtable_fixup=f,branch_instructions=instructions))
    fields=[
      ('opcode[4:0]=1; flag bit9; descriptor[4] low4 at10; request tag at16',0x895ECD4),
      ('slot:u16, counter:u16; H264 counter low6 plus IOVA high10',0x895ED0C),
      ('low32(frame IOVA from this+138+slot*88 +8)',0x89D9918),
      ('opaque descriptor u32 at +10',0x895ED10),
      ('frame flags +18/+19; frame u16 +1a; low5 flags from frame+3d8',0x89D9948),
      ('low16=frame.u16[1c]; upper16 inherited zero prefix',0x89D9990),
      ('inherited zero prefix',0x895ECF4),
      ('109311c + (counter & 3f)*1814',0x89D9958),
      ('low32(IOVA+3dc)',0x89D991C),
      ('word7+c',0x89D997C),
      ('low32(IOVA+5c0), target constant7187620',0x89D9928),
      ('low32(IOVA+838), target constant7187624',0x89D9928),
      ('low32(IOVA+frame.u32[20])',0x89D9938),
      ('zero from real STR WZR',0x89D9944),
      ('SRAM offset + (counter&3f)*1814, constant71cca30',0x89D9998),
      ('SRAM offset + (counter&3f)*1814, constant71cca34',0x89D9998),
      ('word7+3ac',0x89D99AC),
      ('low32(IOVA+7a4), target constant7187630',0x89D9A00),
      ('low32(IOVA+820), target constant7187634',0x89D9A00),
      ('packed IOVA high10 for word8; remaining prefix bits retained',0x89D9A20),
      ('packed IOVA high10 for words10/11/12; upper2 prior tail bits retained',0x89D9A28),
      ('prior allocation tail retained (64-bit read/modify/write at packet+54)',0x89D9A24),
      ('IOVA high10 for words17/18; upper12 prior tail bits retained',0x89D9A74),
      ('prior allocation tail; no H264 write in target writer89d98ec..89d9a94',None)]
    layout=[dict(index=n,offset=n*4,H264_target_meaning=text,
                 writer_pc=None if pc is None else B+pc,
                 writer_word=None if pc is None else image.read(B+pc,4).hex(),
                 generic_80_byte_prefix=n<20) for n,(text,pc) in enumerate(fields)]
    constants={f'{a:x}':list(struct.unpack('<2I',image.read(B+a,8)))
               for a in (0x7187620,0x7187630,0x71CCA30)}
    assert constants['7187620']==[0x5c0,0x838]
    assert constants['7187630']==[0x7a4,0x820]
    windows=[]
    for a,z in ((0x8975400,0x8975418),(0x897572C,0x8975748),
                (0x895EC4C,0x895ED3C),(0x895EE4C,0x895EE94),
                (0x895F718,0x895F788),(0x89D9A20,0x89D9A94)):
        windows.append(dict(start=B+a,end=B+z,instructions=[dict(pc=i.address,
            bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
            for i in image.md.disasm(image.read(B+a,z-a),B+a)]))
    binding=dict(codec_dispatch=dispatch,H264_words=layout,target_constants=constants,
        native_frame_allocation=allocation_context(image),
        native_argument_windows=windows,
        root_inputs=dict(decode='897572c..8975740: this=[x20+8], descriptor=[x19+10], w2/w3=[x19+18/1c], tag=[x19+8], flag=byte[x19+28]',
                         abort='897540c..8975414: this=[x19+8], session_tag=u32[x20+8]'),
        next_native_dependencies=['request object and descriptor/frame backing',
                                  'provider object/vptr and writable device backing',
                                  'allocation writer for packet tail +50..+5f'])
    (output/'field-layout.json').write_text(json.dumps(binding,indent=2)+'\n')
    context=dict(provenance='NEW_PACKET_COMPONENT_QARMA5_ABI; existing local IB/DA, new IA; no target hardware keys',
        IA=list(IA),IB=list(IB),DA=list(DA),algorithm='qarma5',version='base',
        new_abort_input={'session_tag':0,'origin':'explicit new software control request'},
        tracing_boundary='895e7f0 remains blocked; copy component starts separately at895ee4c with written source bytes',
        original_frame=original,original_source_address=0x600000,new_actual_inline_source=packet)
    (output/'component-context.json').write_text(json.dumps(context,indent=2)+'\n')
    # Correct two descriptive labels without repeating any guest execution.
    result=read('results')
    result['applicable_revision']='target T8132 21G93/21G101 AP implementation; retained source checkpoint revision 0x198'
    result['next_inputs'][0]='native descriptor at producer x1 (+10 opaque u32 command field, +4 codec mode)'
    (output/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    checked=dict(status='PASS',new_artifact_checks=12,static_field_words_bound=24,
        codec_dispatch_modes_bound=4,new_retired_instructions=result['new_retired_instructions'],
        additional_guest_instructions_executed=0,legacy_cases_executed=0,
        actual_packet_prefix_bytes=80,absent_packet_tail_bytes=16,
        actual_helper_consumed_u32=2,provider_completed_calls=0)
    (output/'check.json').write_text(json.dumps(checked,indent=2)+'\n')
    print(json.dumps(checked))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','previous','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();run(a.kernel,a.previous,a.output)
