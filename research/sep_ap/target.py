"""Bind/build the AppleSEPManager AP send controller's 220 original words."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import sys
import textwrap
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from general_descriptor_build import image_binding,B

ENTRY,END=B+0x951A140,B+0x951A4B0
DEBUG_GOT,STATE_FLAG=B+0x7CF7070,B+0xAD7A528
DEFAULT_KERNEL=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'


def build(kernel,artifacts,output):
    raw,outer,image,fixups=image_binding(kernel)
    data=bytes(image.raw_byte(ENTRY+n)for n in range(END-ENTRY))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    decoded=list(cs.disasm(data,ENTRY));assert len(decoded)==220
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop))
    context=dict(globals(),ns=ns,raw=data,off=0,va=ENTRY,decoded=decoded,
        cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(translate,__file__+':generic-R77-translation-loop','exec'),context)
    assert not context['unsupported'],context['unsupported']
    output.mkdir(parents=True,exist_ok=True);directory=output/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(context['cases'])+'\n')
    for name in ('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    debug=fixups[DEBUG_GOT];assert not debug['auth']
    source=dict(entry=hex(ENTRY),end=hex(END),words=context['words'],
        word_count=220,entry_bounds='provided PACIBSP/function boundary; this kext has no LC_FUNCTION_STARTS',
        component='AppleSEPManager AP-side _sendMessageGated',kernel=str(kernel),
        code_build='21G101; 21G93 executable-word equivalence accepted from parent evidence',
        debug_GOT=dict(address=hex(DEBUG_GOT),fixup=debug),state_flag=hex(STATE_FLAG),
        ABI=dict(X0='manager',X1='UInt32 * endpoint',X2='UInt64 * message',X3='unused',X4='UInt32 * flags'),
        direct_callees=list(map(hex,sorted(context['calls']))),
        crypto_body_recovered=False)
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w)for w in context['words'])+'\n')
    receipt=dict(functions=[dict(entry=hex(ENTRY),end=hex(END),words=context['words'])],
        new_instructions=220,unsupported=[],unresolved_direct_destinations=source['direct_callees'],
        debug_GOT=source['debug_GOT'],crypto_body_recovered=False)
    (directory/'source-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    print(json.dumps(dict(map_words=220,unsupported=0,debug_mask_pointer=hex(debug['target']))))
    return source


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL)
    for key in ('artifacts','output'):parser.add_argument('--'+key,type=Path,required=True)
    build(**vars(parser.parse_args()))
