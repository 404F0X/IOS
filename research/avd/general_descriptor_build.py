"""Build 184 target words using only the recovered generic R77 translator/ABI."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import sys
import textwrap
from types import SimpleNamespace
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from locate import macho
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from research.kernelcache_image import StrictImage,format8_members

B=0xFFFFFE0000000000


class NoImagePAC:
    def sign(self,*args):raise KeyError('image authentication requires explicit caller architecture')


def image_binding(kernel):
    raw=kernel.read_bytes();parsed=macho(raw)
    base=next(s['va']for s in parsed['segments']if s['file_offset']==0)
    source=SimpleNamespace(data=raw,read=lambda a,n:raw[a-base:a-base+n])
    fixups=format8_members(source,cache_base=base)
    return raw,parsed,StrictImage(raw,0,fixups,NoImagePAC()),fixups


def build(kernel,artifact_root,source,output):
    raw,parsed,image,fixups=image_binding(kernel)
    found=json.loads(source.read_text());a,z=int(found['entry'],16),int(found['end'],16)
    assert (a,z)==(B+0x8662E10,B+0x86630F0)
    data=b''.join(bytes.fromhex(w[1])for w in found['words'])
    assert bytes(image.raw_byte(a+n)for n in range(len(data)))==data
    assert len(data)==184*4
    r77=artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifact_root/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    tree=ast.parse(lift.read_text())
    ns=dict(globals())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    original=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(original))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'
        and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(original,loop))
    translate=translate.replace("if i.mnemonic in ('ldp','ldnp')", "if i.mnemonic=='movi' and i.op_str=='v0.2d, #0000000000000000':\n                    code='memset(s->q[0],0,16);'\n                elif i.mnemonic in ('ldp','ldnp')",1)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
        cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(translate,__file__+':pure-R77-translation-loop','exec'),context)
    assert not context['unsupported'],context['unsupported']
    assert context['words']==found['words']
    output.mkdir(parents=True,exist_ok=True)
    (output/'lifted.inc').write_text('\n'.join(context['cases'])+'\n')
    for name in ('map.c','map.h'):(output/name).write_bytes((r77/name).read_bytes())
    dma=fixups[B+0x7A9B610]
    assert (dma['auth'],dma['key'],dma['addrdiv'],dma['diversity'])==(1,0,1,0xA8A7)
    method=fixups[B+0x7A9B618]
    assert method==found['fixup']
    receipt=dict(functions=[dict(entry=hex(a),end=hex(z),words=context['words'])],unsupported=[],
        target_kernel=str(kernel),new_instructions=184,
        unresolved_direct_destinations=[hex(v)for v in sorted(context['calls'])if not a<=v<z],
        generic_machine_source=str(r77/'map.c'),generic_Frame_bytes=800,
        target_method_fixup=method,target_DMA_operation_fixup=dma,
        public_source='xnu10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp:3347..3473',
        live_AVD_descriptor_class_bound=False)
    (output/'source-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(output/'map.so'),str(output/'map.c')],check=True)
    print(json.dumps(dict(map_words=184,unsupported=0,DMA_target=hex(dma['target']))))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','source','output'):parser.add_argument('--'+n,type=Path,required=True)
    build(**vars(parser.parse_args()))
