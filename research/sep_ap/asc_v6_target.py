"""Bind native ASCWrapV6 MMIO leaves and their actual format8 slots."""
import argparse,ast,json,subprocess,textwrap
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from target import B,DEFAULT_KERNEL,image_binding

VT=B+0x7B1B4B8
READ128,WRITE128,READ32=B+0x884ABDC,B+0x884ABF8,B+0x884B4EC
LOCK,UNLOCK,WORKLOOP=B+0x884B3E4,B+0x884B428,B+0x884EB14
WINDOWS=[('ASCWrapV6_write_inbox128',WRITE128,B+0x884AC14),
         ('ASCWrapV6_mailbox_lock',LOCK,UNLOCK),
         ('ASCWrapV6_mailbox_unlock',UNLOCK,B+0x884B468),
         ('AppleA7IOP_workloop_call',WORKLOOP,B+0x884EB44)]

def build(kernel,artifacts,output):
    raw,outer,image,fixups=image_binding(kernel)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    def words(a,z):return [[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
        for i in cs.disasm(bytes(image.raw_byte(a+n)for n in range(z-a)),a)]
    slots=[]
    for offset,target in ((0x630,READ128),(0x638,WRITE128),(0x640,READ32),
            (0x5f0,B+0x884B3E4),(0x5f8,B+0x884B428),
            (0x618,B+0x884EB14),(0x680,B+0x884AC14),(0x688,B+0x884AC5C)):
        record=fixups[VT+offset];assert record['target']==target
        slots.append(dict(offset=hex(offset),address=hex(VT+offset),**record))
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
        # GPR pairs are two ordered element accesses, including MMIO. Use
        # the original generic lift for LDP instead of R77's 16B batching.
        # This is local to this new map; the shared translator is unchanged.
        local_translate=translate.replace("if i.mnemonic in ('ldp','ldnp') and", "if False and i.mnemonic in ('ldp','ldnp') and",1)
        exec(compile(local_translate,__file__+':generic-R77-element-pairs','exec'),context)
        assert not context['unsupported'],context['unsupported'];cases+=context['cases']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=context['words']))
    source=dict(kernel=str(kernel),class_name='AppleASCWrapV6SEP',vtable=hex(VT),
        functions=functions,word_count=sum(len(f['words'])for f in functions),slots=slots,
        base_member=0x100,inbox_data_offset=0x8800,outbox_data_offset=0x8830,
        static_evidence=[dict(role=role,words=words(a,z))for role,a,z in (
            ('inherited getVirtualAddress return stored into object+100',B+0x884CDAC,B+0x884CE10),
            ('inbox CTRL bit0 query',B+0x884AC14,B+0x884AC5C),
            ('inbox CTRL bit17 query',B+0x884AC5C,B+0x884ACA4),
            ('outbox CTRL bit17 query and error reporter call',B+0x884AEC8,B+0x884AF30),
            ('postMailbox lock',B+0x884B3E4,B+0x884B428),
            ('postMailbox unlock/interrupt restore',B+0x884B428,B+0x884B468),
            ('postMailbox workloop virtual+b0 tailcall',B+0x884EB14,B+0x884EB44))],
        scope='explicit mapped-object/finite-register LAB ABI; native MMIO accesses, no hardware side effects assumed',
        receive_leaves_owned_elsewhere=['mailbox_receive +630','mailbox_receive +640'],
        live_mmio=False,resource_PA_not_used_as_virtual_base=True)
    output.mkdir(parents=True,exist_ok=True);directory=output/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions,new_instructions=source['word_count']),indent=2)+'\n')
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output/'asc_v6.so'),str(Path(__file__).with_name('asc_v6.c'))],check=True)
    return source

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL)
    for key in('artifacts','output'):p.add_argument('--'+key,type=Path,required=True)
    result=build(**vars(p.parse_args()));print(json.dumps(dict(words=result['word_count'])))
