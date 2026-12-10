"""Use the existing format8 membership parser and StrictImage loader for AP GOT.

Only image-backed AP GOT and read-only literals are exposed. Runtime kernel
globals, including the stackguard, remain absent unless explicitly supplied.
"""
import ast
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from locate import macho,map_va
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_worker'))
import check as worker

GOT_GUARD=0xFFFFFE0007C26E40


class RejectImagePAC:
    def sign(self,*args):
        raise KeyError('authenticated image fixup requires its own explicit loader key context')


def loader(kernel,artifact_root):
    raw=kernel.read_bytes();outer=macho(raw)
    path=artifact_root/'reconstruction/firmware-runtime/sep-ap-request-r58/fixups.py'
    node=next(n for n in ast.parse(path.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='members')
    base=next(s['va'] for s in outer['segments'] if s['file_offset']==0)
    assert base==0xFFFFFE0007004000
    scope=dict(struct=struct,source=SimpleNamespace(data=raw,read=lambda a,n:raw[a-base:a-base+n]))
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(path)+':members-only','exec'),scope)
    fixups=scope['members']()
    path=artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77/runtime.py'
    node=next(n for n in ast.parse(path.read_text()).body if isinstance(n,ast.ClassDef) and n.name=='StrictImage')
    scope=dict(struct=struct)
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(path)+':StrictImage-only','exec'),scope)
    entry=next(e for e in outer['entries'] if e['id']=='com.apple.driver.AppleH16ANEInterface')
    image=scope['StrictImage'](raw,entry['file_offset'],fixups,RejectImagePAC())
    return raw,outer,macho(raw,entry['file_offset']),image,fixups


class GOTMemory(worker.WorkerMemory):
    def __init__(self,payload,ap_image,image,extra_views=()):
        super().__init__(payload)
        self.ap_image,self.image=ap_image,image
        self.loader_reads=[]
        self.views=((ap_image,image),)+tuple(extra_views)

    def read(self,address,width):
        if not all(address+k in self.bytes for k in range(width)):
            for parsed,image in self.views:
                sections=[s for s in parsed['sections'] if
                    not s['zero_fill'] and s['va']<=address and address+width<=s['va']+s['size'] and
                    (s['name']=='__got' or s['segment'] in ('__TEXT','__TEXT_EXEC'))]
                if sections:
                    data=image.read(address,width)
                    self.accesses.append(('r',self.pc,address,width,data.hex()))
                    self.loader_reads.append(dict(pc=hex(self.pc),address=hex(address),width=width,
                        data=data.hex(),section=sections[0]['name']))
                    return data
        return super().read(address,width)


def inspect(kernel,artifact_root,output):
    from capstone import Cs,CS_ARCH_ARM64
    raw,outer,ap,image,fixups=loader(kernel,artifact_root)
    guard=fixups[GOT_GUARD]
    assert guard['auth']==0
    offset=map_va(ap,GOT_GUARD,8)
    cs=Cs(CS_ARCH_ARM64,0)
    # Existing public arm_init and its target bounds are already recovered.
    a,z=0xFFFFFE000814F68C,0xFFFFFE000814FEDC
    kernel_entry=next(e for e in outer['entries'] if e['id']=='com.apple.kernel')
    inner=macho(raw,kernel_entry['file_offset'])
    seg=next(s for s in inner['segments'] if s['va']<=a and z<=s['va']+s['file_size'])
    off=seg['file_offset']+a-seg['va']
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(raw[off:off+z-a],a)]
    report=dict(got_address=hex(GOT_GUARD),got_file_offset=hex(offset),fixup=guard,
        relocated=hex(int.from_bytes(image.read(GOT_GUARD,8),'little')),
        raw_hex=raw[offset:offset+8].hex(),arm_init_words=words,
        public_guard_source='research/xnu_bootstrap/public-arm_init.c:651-655: early_random then clear byte1')
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'arm-init.asm').write_text('\n'.join(' '.join(w) for w in words)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='arm_init_words'}))


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    inspect(**vars(p.parse_args()))
