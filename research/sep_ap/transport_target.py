"""Bind SEP transport identity/production and the real inherited postMailbox."""
import argparse
import ast
import json
from pathlib import Path
import plistlib
import subprocess
import textwrap
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from target import B,DEFAULT_KERNEL,image_binding
from locate import macho

POST,POST_END=B+0x884EC10,B+0x884EF20
NUB_CREATE,NUB_ALLOC_RETURN=B+0x884F684,B+0x884F6B4
WINDOWS=[('AppleA7IOP_postMailbox',POST,POST_END),
         ('AppleA7IOPNub_create_allocator_prefix',NUB_CREATE,NUB_ALLOC_RETURN)]


def build(kernel,artifacts,output):
    raw,outer,image,fixups=image_binding(kernel)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    def words(a,z):
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        return [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in cs.disasm(data,a)]
    def string(a):
        data=bytearray()
        for n in range(256):
            byte=image.raw_byte(a+n)
            if not byte:return data.decode('ascii')
            data.append(byte)
        raise ValueError('unterminated bound class name')
    def pointer(a):return dict(address=hex(a),**fixups[a])
    section=next(s for s in outer['sections']if s['name']=='__info')
    prelink=plistlib.loads(raw[section['file_offset']:section['file_offset']+section['size']].rstrip(b'\0'))
    personalities=[]
    for entry in prelink['_PrelinkInfoDictionary']:
        for name,properties in entry.get('IOKitPersonalities',{}).items():
            if properties.get('IOClass')in('AppleASCWrapV6SEP','AppleSEPManager'):
                personalities.append(dict(bundle=entry['CFBundleIdentifier'],name=name,properties=properties))
    # Getter, static metaclass construction, constructor vptr stores, and
    # the two actual producer blocks bind identity without treating BSS as live.
    bindings=[('ASCWrapV6SEP_meta',B+0x884B4F8,B+0x884B528),
              ('ASCWrapV6SEP_constructor',B+0x884B198,B+0x884B1CC),
              ('ASCWrapV6SEP_getMetaClass',B+0x884B238,B+0x884B248),
              ('AppleA7IOP_meta',B+0x884F37C,B+0x884F3A8),
              ('AppleA7IOPNub_meta',B+0x884F8E0,B+0x884F90C),
              ('AppleIOP_meta',B+0x8851584,B+0x88515B4),
              ('nub_provider_cast_store',B+0x884F73C,B+0x884F758),
              ('manager_provider_cast_copy',B+0x9516CDC,B+0x9516D04),
              ('manager_constructor_vptr',B+0x9516B84,B+0x9516BB0),
              ('manager_getMetaClass',B+0x9516AC8,B+0x9516AD8)]
    classes=[]
    for name,meta,vt,getter,ct,sz in [
        ('AppleASCWrapV6SEP',0xAC84580,0x7B1B4B8,0x884B238,0x70FF04C,0x1A8),
        ('AppleA7IOP',0xAC847A8,0x7B1CF38,0x884CB40,0x70FFF58,0x178)]:
        assert string(B+ct)==name
        assert fixups[B+vt+0x38]['target']==B+getter
        row=fixups[B+vt+0x590]
        assert (row['target'],row['key'],row['diversity'],row['addrdiv'],row['auth'])==(POST,0,0x11C7,1,1)
        classes.append(dict(name=name,name_address=hex(B+ct),metaclass=hex(B+meta),class_size=sz,
                            vtable=hex(B+vt),getter=pointer(B+vt+0x38),postMailbox=pointer(B+vt+0x590),
                            next_virtual_5f0=pointer(B+vt+0x5F0)))
    output.mkdir(parents=True,exist_ok=True);directory=output/'map';directory.mkdir(exist_ok=True)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop));cases=[];functions=[]
    for name,a,z in WINDOWS:
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':R77-generic','exec'),context)
        assert not context['unsupported'],context['unsupported'];cases+=context['cases']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),word_count=len(context['words']),words=context['words']))
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    source=dict(kernel=str(kernel),target_profile='21G93'if 'build-21G93'in str(kernel)else'explicit caller kernel',functions=functions,word_count=sum(f['word_count']for f in functions),
        class_bindings=classes,personality_candidates=personalities,
        producer_chain=[
            'AppleA7IOPNub::create entry +884f684 first calls typed allocation +8581240(type +7b1eb10,size 0x98)',
            'create +884f6c4 base constructor +86194c4; +884f734 authenticated virtual +250 must return true',
            '+884f74c safeMetaCast(provider,AppleIOP meta +ac84820); +884f750 stores result at nub+0x88',
            'AppleSEPManager start +9516bf0; +9516cec safeMetaCast(incoming provider,AppleA7IOPNub meta +ac847d0)',
            '+9516cf8 loads nub+0x88; +9516cfc publishes manager+0x88; null is an assertion path',
            'send +951a39c authenticates transport vtable+0x590 (IA,addrdiv1,diversity 0x11c7)'],
        constants=[pointer(B+a)for a in(0x7CF6F80,0x7B1D6A8,0x7B1E410)],
        static_evidence=[dict(name=n,entry=hex(a),end=hex(z),words=words(a,z))for n,a,z in bindings],
        boundary='class identities and matching rules are bound; a live native provider/vptr is still an input',
        native_provider_constructed=False)
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions,new_instructions=source['word_count'],unsupported=[]),indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    return source


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL)
    for key in('artifacts','output'):p.add_argument('--'+key,type=Path,required=True)
    source=build(**vars(p.parse_args()));print(json.dumps(dict(words=source['word_count'],kernel=source['kernel'])))
