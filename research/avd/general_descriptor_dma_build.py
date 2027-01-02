"""Build the complete authenticated DMA method, retaining all strict exits."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from general_descriptor_build import image_binding,B
from general_descriptor_dma_discover import discover


def build(kernel,artifact_root,output):
    discover(kernel,output)
    source=json.loads((output/'source.json').read_text())
    raw,outer,image,fixups=image_binding(kernel)
    a,z=int(source['entry'],16),int(source['end'],16)
    data=bytes(image.raw_byte(a+n)for n in range(z-a))
    assert len(data)==549*4
    r77=artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifact_root/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure=ast.parse(lift.read_text());ns=dict(globals())
    exec(compile(ast.Module(body=[n for n in pure.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'
        and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop))
    translate=translate.replace("if i.mnemonic in ('ldp','ldnp')", "if i.mnemonic=='movi' and i.op_str=='v0.2d, #0000000000000000':\n                    code='memset(s->q[0],0,16);'\n                elif i.mnemonic in ('ldp','ldnp')",1)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
        cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(translate,__file__+':pure-R77-loop','exec'),context)
    assert not context['unsupported'],context['unsupported']
    assert context['words']==source['words']
    destination=output/'map';destination.mkdir(parents=True,exist_ok=True)
    (destination/'lifted.inc').write_text('\n'.join(context['cases'])+'\n')
    for name in ('map.c','map.h'):(destination/name).write_bytes((r77/name).read_bytes())
    table=bytes(image.raw_byte(z+n)for n in range(24))
    slots=[dict(address=hex(z+n*4),relative=int.from_bytes(table[n*4:n*4+4],'little',signed=True),
        target=hex(B+0x8663150+int.from_bytes(table[n*4:n*4+4],'little',signed=True)))for n in range(6)]
    assert int(slots[0]['target'],16)==B+0x8663230
    receipt=dict(functions=[dict(entry=hex(a),end=hex(z),words=context['words'])],unsupported=[],
        new_instructions=549,target_kernel=str(kernel),source_kind='complete kernel LC_FUNCTION_STARTS function',
        jump_table=dict(address=hex(z),data_hex=table.hex(),slots=slots),
        unresolved_direct_destinations=[hex(v)for v in sorted(context['calls'])if not a<=v<z],
        generic_machine_source=str(r77/'map.c'),generic_Frame_bytes=800,
        public_source=source['public_source'],selector='0x1000001 = first WalkSegments request',
        first_runtime_mapper_source=dict(address=hex(B+0xAB3F2C0),name='IOMapper::gSystem',
            distinct_from_cached_gIOSystemMapper=hex(B+0xABF7E98),
            public_writers=['IOMapper.cpp:119 IOMapper::start(provider)',
                            'IOMapper.cpp:142..152 IOMapper::setMapperRequired(hasMapper)']))
    (destination/'source-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(destination/'map.so'),str(destination/'map.c')],check=True)
    print(json.dumps(dict(map_words=549,unsupported=0,first_segment_target=slots[0]['target'])))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,type=Path,required=True)
    build(**vars(p.parse_args()))
