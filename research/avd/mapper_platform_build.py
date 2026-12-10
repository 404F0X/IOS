"""Build only newly bound platform-query instructions, with exact target bytes."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from general_descriptor_build import image_binding,B


def build(kernel,artifact_root,source,output):
    found=json.loads(source.read_text());raw,outer,image,fixups=image_binding(kernel)
    r77=artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifact_root/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    tree=ast.parse(lift.read_text());ns=dict(globals())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop))
    replacements="""if i.mnemonic=='movi' and i.op_str=='v0.2d, #0000000000000000':
                    code='memset(s->q[0],0,16);'
                elif i.mnemonic in ('orr','eor') and i.op_str in ('v0.16b, v0.16b, v1.16b','v0.16b, v0.16b, v2.16b','v1.16b, v1.16b, v1.16b'):
                    dest=int(i.reg_name(i.operands[0].reg)[1:]); left=int(i.reg_name(i.operands[1].reg)[1:]); right=int(i.reg_name(i.operands[2].reg)[1:])
                    op='|' if i.mnemonic=='orr' else '^'
                    code=f'for(unsigned n=0;n<16;n++)s->q[{dest}][n]=s->q[{left}][n]{op}s->q[{right}][n];'
                elif i.mnemonic=='uminv' and i.op_str=='b1, v0.16b':
                    code='{uint8_t v=255;for(unsigned n=0;n<16;n++)if(s->q[0][n]<v)v=s->q[0][n];memset(s->q[1],0,16);s->q[1][0]=v;}'
                elif i.mnemonic=='cmhi' and i.op_str=='v0.16b, v0.16b, v1.16b':
                    code='for(unsigned n=0;n<16;n++)s->q[0][n]=s->q[0][n]>s->q[1][n]?255:0;'
                elif i.mnemonic=='fmov' and i.op_str=='w3, s1':
                    code='{uint32_t v;memcpy(&v,s->q[1],4);s->x[3]=v;}'
                elif i.mnemonic in ('ldp','ldnp')"""
    translate=translate.replace("if i.mnemonic in ('ldp','ldnp')",replacements,1)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True;cases=[];calls=set();functions=[];unsupported=[]
    for function in found['functions']:
        a,z=int(function['entry'],16),int(function['end'],16)
        # Only the actual pool prefix up to the first unbound thread register;
        # other pool branches remain explicit instruction-map boundaries.
        if a==B+0x85C0828:z=B+0x85C08F0
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':new-platform-query-loop','exec'),context)
        unsupported+=context['unsupported'];cases+=context['cases'];calls.update(context['calls'])
        assert context['words']==[w for w in function['words']if int(w[0],16)<z]
        functions.append(dict(entry=hex(a),end=hex(z),words=context['words']))
    assert not unsupported,unsupported
    output.mkdir(parents=True,exist_ok=True)
    (output/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in ('map.c','map.h'):(output/name).write_bytes((r77/name).read_bytes())
    included={int(w[0],16)for f in functions for w in f['words']}
    receipt=dict(functions=functions,new_instructions=len(included),unsupported=[],
        unresolved_direct_destinations=list(map(hex,sorted(calls-included))),
        entry_ABI='IORegistryEntry::getProperty(char const*): X0 live platform object, X1 target property C string',
        native_policy='unknown',target_kernel=str(kernel))
    (output/'source-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(output/'map.so'),str(output/'map.c')],check=True)
    print(json.dumps(dict(map_words=len(included),unsupported=0)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','source','output'):p.add_argument('--'+n,type=Path,required=True)
    build(**vars(p.parse_args()))
