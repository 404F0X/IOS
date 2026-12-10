"""Only the new 44-word policy function and its real 3-word caller conversion."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from general_descriptor_build import image_binding,B
from mapper_policy_discover import discover


def build(kernel,artifact_root,output):
    discover(kernel,output)
    source=json.loads((output/'source.json').read_text())
    function=next(f for f in source['publishers']if int(f['entry'],16)==B+0x8658950)
    functions=[function,dict(entry=hex(B+0x866E920),end=hex(B+0x866E92C),words=source['caller_policy_conversion'])]
    raw,outer,image,fixups=image_binding(kernel)
    r77=artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifact_root/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    tree=ast.parse(lift.read_text());ns=dict(globals())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    cases=[];calls=set()
    for function in functions:
        a,z=int(function['entry'],16),int(function['end'],16)
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':pure-R77-loop','exec'),context)
        assert not context['unsupported'],context['unsupported']
        assert context['words']==function['words']
        cases+=context['cases'];calls.update(context['calls'])
    destination=output/'map';destination.mkdir(parents=True,exist_ok=True)
    (destination/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in ('map.c','map.h'):(destination/name).write_bytes((r77/name).read_bytes())
    included={int(w[0],16)for f in functions for w in f['words']}
    receipt=dict(functions=functions,unsupported=[],new_instructions=len(included),
        unresolved_direct_destinations=[hex(v)for v in sorted(calls-included)],
        component_ABI='explicit IOPlatformExpert getProperty return -> real CMP/CSET/BL -> setMapperRequired',
        native_policy='unknown',target_kernel=str(kernel))
    assert len(included)==47
    (destination/'source-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(destination/'map.so'),str(destination/'map.c')],check=True)
    print(json.dumps(dict(map_words=47,unsupported=0)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,type=Path,required=True)
    build(**vars(p.parse_args()))
