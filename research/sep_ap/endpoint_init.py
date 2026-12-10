"""Continue the SEP endpoint's own paused superclass and typed allocation.

Runtime fields are not read from the cold image. Old A5 object storage remains
writable storage, not proof that C++ flags/reserved pointers were initialized.
"""
import argparse
import ast
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import textwrap

from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
import endpoint_registry as prior
import send as common
from target import B,image_binding

SUPER=B+0xa144420
VIEW=B+0x7d00758
RANGES=[
    (SUPER,B+0xa1444d4,'IOSlaveEndpoint::initWithOptions superclass'),
    (B+0x8649140,B+0x86491d0,'IOEventSource::init'),
    (B+0x8649080,B+0x86490c8,'IOEventSource::setAction'),
    (B+0x8581240,B+0x85812a4,'OSObject_typed_operator_new'),
    (B+0x8027108,B+0x8027198,'kalloc_type_impl_external'),
]


def member_for_pc(raw,pc):
    position=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,width=struct.unpack_from('<II',raw,position)
        if command==0x80000035:
            va,offset,nameoff=struct.unpack_from('<QQI',raw,position+8)
            name=raw[position+nameoff:raw.index(b'\0',position+nameoff)].decode()
            cursor=offset+32;contains=False;uuid=None
            for _ in range(struct.unpack_from('<I',raw,offset+16)[0]):
                kind,size=struct.unpack_from('<II',raw,cursor)
                if kind==0x19:
                    seg,address,length=struct.unpack_from('<16sQQ',raw,cursor+8)
                    if address<=pc<address+length:contains=True
                elif kind==0x1b:uuid=raw[cursor+8:cursor+24].hex()
                cursor+=size
            if contains:return dict(identifier=name,header_address=hex(va),LC_UUID=uuid)
        position+=width
    raise ValueError('no fileset member contains requested target PC')


def build(kernel,artifacts,source_root,output):
    raw,parsed,image,fixups=image_binding(kernel)
    source=json.loads((source_root/'source.json').read_text())
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    def read(a,n):return bytes(image.raw_byte(a+k)for k in range(n))
    decoded=[];functions=[]
    for first,last,name in RANGES:
        instructions=list(cs.disasm(read(first,last-first),first))
        assert len(instructions)*4==last-first
        decoded.extend(instructions)
        functions.append(dict(entry=hex(first),end=hex(last),name=name,
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in instructions]))
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    original=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(original))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(original,loop))
    words={i.address:bytes(i.bytes)for i in decoded}
    class CodeWords:
        def __getitem__(self,key):
            assert isinstance(key,slice)and key.stop-key.start==4 and key.step is None
            return words[key.start]
    context=dict(globals(),ns=ns,raw=CodeWords(),off=0,va=0,decoded=decoded,
                 cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(translator,__file__+':R77-target-word-translator','exec'),context)
    assert not context['unsupported'],context['unsupported']
    new_words=context['words']
    inherited_pcs={int(w[0],16)for w in source['words']}
    assert not inherited_pcs&set(words)
    source['inherited_word_count']=source['word_count']
    source['word_count']+=len(decoded)
    source['new_word_count']=len(decoded)
    source['functions']+=functions
    source['words']+=new_words
    mapped={int(w[0],16)for w in source['words']}
    targets={int(x,16)for x in source['unimplemented_direct_targets']}|context['calls']
    source['unimplemented_direct_targets']=[hex(x)for x in sorted(targets-mapped)]
    source['target_kernel']=str(kernel)
    slots=[B+0x7e97b78,prior.DISCOVERY_VTABLE+0xa0]
    slots.append(fixups[B+0x7e97b78]['target']+0x88)
    for address in slots:source['fixups'][hex(address)]=fixups[address]
    assert fixups[slots[-1]]['target']==B+0x8649140
    assert fixups[prior.DISCOVERY_VTABLE+0xa0]['target']==B+0x8649080
    size_raw=int.from_bytes(read(VIEW+0x2c,4),'little')
    assert size_raw&0xffffff==0x98
    source['typed_size_projection']=dict(address=hex(VIEW+0x2c),raw_declaration=hex(size_raw),
        valid_mask=hex(0xffffff),target_mask_sites=[hex(B+0x8581258),hex(B+0x8027170)],
        rationale='startup changes only kt_size upper8 zone index; these target paths discard it before use',
        runtime_kt_flags_or_zone_pointer_admitted=False)
    source['superclass_identity']=dict(name='IOSlaveEndpoint',entry=hex(SUPER),
        name_address=hex(B+0x76fd245),public_implementation_available=False,
        fileset_member=member_for_pc(raw,SUPER),
        public_dependency='xnu/iokit/Kernel/IOEventSource.cpp:155..181',
        reserved_pointer_offset=0x40,action_flags_offset=0x2a,
        cold_padding_is_runtime_initialization=False)
    assert read(B+0x76fd245,16)==b'IOSlaveEndpoint\0'
    output.mkdir(parents=True,exist_ok=True);directory=output/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text((source_root/'map/lifted.inc').read_text()+'\n'+'\n'.join(context['cases'])+'\n')
    for name in ('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=source['functions'],
        unsupported=[],new_instructions=len(decoded),inherited_words_run_again=False),indent=2)+'\n')
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (output/'new-target.asm').write_text('\n'.join(' '.join(w)for w in new_words)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    return source


class State(prior.State):
    def __init__(self,*args,undefined_object_bytes=(),**kwargs):
        super().__init__(*args,**kwargs)
        self.undefined_object_bytes=set(undefined_object_bytes)

    def load(self,address,width,pc):
        missing=next((address+n for n in range(width)if address+n in self.undefined_object_bytes),None)
        if missing is not None:
            raise common.NeedInput('unproduced_object_field',pc=pc,address=address,width=width,
                first_missing=missing,reason='LAB writable A5 storage has no constructor/allocation producer for this field')
        projection=self.source['typed_size_projection']
        if address==int(projection['address'],16)and width==4 and pc in(B+0x8581254,B+0x802716c):
            assert not any(address+n in self.memory for n in range(width))
            value=int(projection['raw_declaration'],16)
            self.trace.append(dict(op='load',pc=pc,address=address,width=width,value=value,
                source='explicit kt_size low24 declaration projection; unknown runtime upper8 discarded by next AND'))
            return value
        return super().load(address,width,pc)

    def store(self,address,width,value,pc):
        super().store(address,width,value,pc)
        self.undefined_object_bytes.difference_update(range(address,address+width))


class Architecture(prior.Architecture):
    def operation(self,pc,word,pointer,modifier):
        if self.sites[pc][1]=='mrs':
            assert self.sites[pc][0]==word
            if self.index==len(self.samples):
                self.required=dict(kind='architecture',pc=pc,word=word,register='TPIDR_EL1',
                    sample_index=self.index,role='typed allocation per-CPU statistics')
                raise KeyError(self.required)
        return super().operation(pc,word,pointer,modifier)


def prepare(checkpoint,source,artifacts,*,object_read_contract=False):
    saved,old,abi,frame,old_arch=prior.restore(checkpoint,source,artifacts)
    undefined=set()
    if object_read_contract:
        obj=frame.x[0]
        undefined=set(range(obj,obj+0xa98))
        # These exact fields were explicit source-ABI inputs; the remaining A5
        # bytes reserved storage. No bytes or suspended registers are changed.
        for offset,width in((0,8),(0x30,8),(0x70,8)):
            undefined.difference_update(range(obj+offset,obj+offset+width))
        for access in old.trace:
            if access['op']=='store':
                undefined.difference_update(range(access['address'],access['address']+access['width']))
    state=State(memory=old.memory,proofs=old.proofs,source=source,trace=[],undefined_object_bytes=undefined)
    arch=Architecture(source,saved['architecture_samples']);arch.index=old_arch.index;arch.events=[]
    return saved,state,abi,frame,arch


class Result(C.Structure):
    _fields_=[(name,common.U)for name in('stop_pc','call_pc','completed')]


def readable(state,source,args,*,mode,library,architecture_samples=(),architecture_sample_index=0):
    errors=[];architecture=Architecture(source,architecture_samples)
    architecture.index=architecture_sample_index
    def protect(fn,out):
        try:out[0]=fn();return 1
        except common.NeedInput as exc:errors.append(exc.detail);return 0
        except KeyError:errors.append(architecture.required);return 0
        except BaseException as exc:errors.append(exc);return 0
    @common.READ
    def read(ctx,pc,address,width,out):return protect(lambda:state.load(address,width,pc),out)
    @common.WRITE
    def write(ctx,pc,address,width,value):
        try:state.store(address,width,value,pc);return 1
        except common.NeedInput as exc:errors.append(exc.detail);return 0
        except BaseException as exc:errors.append(exc);return 0
    @common.AUTH
    def operation(ctx,pc,kind,pointer,modifier,out):
        def run():
            word,mnemonic=architecture.sites[pc]
            assert mnemonic==('autda','blraa','mrs')[kind]
            return architecture.operation(pc,word,pointer,modifier)
        return protect(run,out)
    class Env(C.Structure):
        _fields_=[('ctx',C.c_void_p),('read',common.READ),('write',common.WRITE),('arch',common.AUTH)]
    env=Env(None,read,write,operation);result=Result();lib=C.CDLL(str(library))
    function=getattr(lib,'sep_endpoint_super_init'if mode=='superclass'else'sep_endpoint_typed_new')
    n=6 if mode=='superclass'else 2
    function.argtypes=[C.POINTER(Env)]+[common.U]*n+[C.POINTER(Result)]
    status=function(C.byref(env),*args[:n],C.byref(result))
    if errors and isinstance(errors[0],BaseException):raise errors[0]
    return dict(status=status,required=errors[0]if errors else None,
                result={name:getattr(result,name)for name,_ in Result._fields_})


def save(path,frame,state,arch,extra):
    common.save(path,frame,state,dict(LAB='SEP endpoint-init own paused Frame/Bus continuation; explicit software PAC and semantic read validity',
        undefined_object_bytes=list(map(hex,sorted(state.undefined_object_bytes))),
        architecture_samples=arch.samples,architecture_sample_index=arch.index,architecture_events=arch.events,
        software_LAB_keys={key:list(map(hex,pair))for key,pair in prior.LAB_KEYS.items()},**extra))


def restore(path,source,artifacts):
    import gzip
    with gzip.open(path,'rt')as stream:saved=json.load(stream)
    if saved['LAB']!='SEP endpoint-init own paused Frame/Bus continuation; explicit software PAC and semantic read validity':
        raise ValueError('own endpoint-init checkpoint required')
    abi=common.load_abi(artifacts);frame=abi.Frame();f=saved['frame']
    frame.x[:]=[int(v,16)for v in f['x']]
    frame.sp,frame.pc,frame.nzcv=(int(f[k],16)for k in('sp','pc','nzcv'))
    frame.error,frame.detail=f['error'],int(f['detail'],16)
    C.memmove(C.addressof(frame.q),bytes.fromhex(f['q']),C.sizeof(frame.q))
    state=State(source=source,undefined_object_bytes=map(lambda x:int(x,16),saved['undefined_object_bytes']))
    for block in saved['memory']:
        address=int(block['address'],16)
        for n,byte in enumerate(bytes.fromhex(block['data_hex'])):
            if address+n in state.memory:raise ValueError('overlapping checkpoint')
            state.memory[address+n]=byte
    state.trace=saved['trace'];state.proofs=saved['proofs']
    arch=Architecture(source,saved['architecture_samples']);arch.index=saved['architecture_sample_index'];arch.events=saved['architecture_events']
    assert 0<=arch.index<=len(arch.samples)
    assert saved['software_LAB_keys']=={key:list(map(hex,pair))for key,pair in prior.LAB_KEYS.items()}
    return saved,state,abi,frame,arch


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in('kernel','artifacts','source-root','output'):parser.add_argument('--'+key,type=Path,required=True)
    build(**vars(parser.parse_args()))
