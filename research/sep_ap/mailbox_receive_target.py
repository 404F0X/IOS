"""21G93 ASC-v6 receive binding; MMIO samples and live objects stay inputs."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from target import B,DEFAULT_KERNEL,image_binding

POP,BATCH,READY,RAW,READ32,LOCK,TRACE,TRACE_BODY=(B+a for a in(
    0x884A9C4,0x884AA38,0x884EA18,0x884ABDC,0x884B4EC,0x884B468,0x8851960,0x8851694))
CALLER0,CALLER1=B+0x9517FC4,B+0x95181E4
WINDOWS=[('ASC_v6_single_pop',POP,BATCH),('ASC_v6_batch_pop',BATCH,RAW),
    ('readiness',READY,B+0x884EA50),('read_OUTBOX_pair',RAW,B+0x884ABF8),
    ('read32',READ32,B+0x884B4FC),('receive_lock',LOCK,B+0x884B4AC),
    ('hardware_error_mask',B+0x884F0A0,B+0x884F0F0),
    ('trace_dispatch',TRACE,B+0x8851978),
    ('trace_prefix_to_first_real_atomic_call',TRACE_BODY,B+0x8851700),
    ('trace_null_epilogue',B+0x8851918,B+0x8851930),
    ('manager_first_pop_call',CALLER0,B+0x9518018),
    ('manager_next_pop_call',CALLER1,B+0x951822C)]


def build(kernel,artifacts,output):
    raw,outer,image,fixups=image_binding(kernel)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop));functions=[];cases=[]
    for name,a,z in WINDOWS:
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':R77-generic','exec'),context)
        assert not context['unsupported'],context['unsupported'];cases+=context['cases']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),word_count=len(context['words']),words=context['words']))
    classes=[]
    for name,vt in [('AppleASCWrapV6SEP',0x7B1B4B8),('AppleA7IOP',0x7B1CF38)]:
        slots=[]
        for off in(0x598,0x5B8,0x600,0x608,0x630,0x640):
            field=B+vt+off;f=fixups[field]
            assert(f['auth'],f['addrdiv'],f['key'])==(1,1,0)
            if off==0x598:assert f['diversity']==0xD1CF
            slots.append(dict(offset=hex(off),field=hex(field),**f))
        classes.append(dict(name=name,vtable=hex(B+vt),slots=slots))
    assert fixups[B+0x7B1B4B8+0x598]['target']==POP
    assert fixups[B+0x7B1B4B8+0x5B8]['target']==BATCH
    assert fixups[B+0x7B1B4B8+0x630]['target']==RAW
    assert fixups[B+0x7B1B4B8+0x640]['target']==READ32
    output.mkdir(parents=True,exist_ok=True);directory=output/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    source=dict(kernel=str(kernel),functions=functions,word_count=sum(f['word_count']for f in functions),
        class_bindings=classes,
        caller_ABI=dict(X0='transport',W1='0',X2='16-byte output',W3='0',
            call_sites=list(map(hex,(B+0x9518008,B+0x951821C))),
            pointer_authentication='IA, address-diversified slot+0x598, diversity 0xd1cf'),
        target_MMIO=dict(mapping_pointer_field='transport+0x100',
            ctrl_read=dict(offset='0x8114',width=4,site=hex(READ32+8)),
            fifo_count_bits='20..23',fatal_mask='0xc0000',
            pair_read=dict(offset='0x8830',widths=[8,8],site=hex(RAW+0x10)),
            packet_bytes=16,target_clears_packet_bytes='12..15 after trace call',
            live_mapping_and_values='required; no address or MMIO value defaults'),
        pinned_reference=dict(path=str(artifacts/'sources/m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hw/asc.py'),
            lines='6..13,32..41,55..66',role='independent register layout reference; offsets confirmed by target words'),
        native_runtime_inputs_produced=False,
        retained_boundaries=['receive lock saves/disables interrupts via +815ab30, then spin lock +8156844',
            'trace with nonnull buffer needs real atomic compare-swap +857cf9c, then real timer source',
            'live native transport/vptr, mapped registers and hardware read side effects remain external'])
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions,new_instructions=source['word_count'],unsupported=[]),indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    return source


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL)
    for key in('artifacts','output'):p.add_argument('--'+key,type=Path,required=True)
    print(json.dumps(dict(words=build(**vars(p.parse_args()))['word_count'])))
