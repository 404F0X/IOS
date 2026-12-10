"""Target-bound ASC device-memory lookup, mapping control and VA publication."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
import textwrap
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from target import B,DEFAULT_KERNEL,image_binding

MAP_DEVICE,GET_DEVICE,DESC_MAP,CREATE,GET_VA,PHYSICAL,INIT_FIELDS,CONSUME,PUBLISH,SYMBOL=(B+a for a in(
    0x8601284,0x860130C,0x865E39C,0x865D5C8,0x865DEBC,0x866708C,0x865D6EC,0x884CDDC,0x884CE08,0x861A574))
KEY,KERNEL_TASK,MAP_ZONE=B+0xABA23D0,B+0x7AD2790,B+0x7A9AB20
WINDOWS=[('IOService_mapDeviceMemoryWithIndex',MAP_DEVICE,GET_DEVICE),
    ('IOService_getDeviceMemoryWithIndex',GET_DEVICE,B+0x86013EC),
    ('IOMemoryDescriptor_map',DESC_MAP,B+0x865E410),
    ('createMappingInTask_prefix_to_allocator',CREATE,B+0x865D66C),
    ('IOMemoryMap_getVirtualAddress',GET_VA,B+0x865DEC8),
    ('IOMemoryDescriptor_withAddressRange',PHYSICAL,B+0x866717C),
    ('inlined_map_init_fields_then_makeMapping',INIT_FIELDS,B+0x865D738),
    ('ASC_consume_mapping_result_then_publish_VA',CONSUME,B+0x884CE10),
    ('ASC_null_map_or_null_VA_assertions',B+0x884D4BC,B+0x884D4C4),
    ('IODeviceMemory_key_symbol_producer',SYMBOL,B+0x861A588)]


def build(kernel,artifacts,output):
    raw,outer,image,fixups=image_binding(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    def words(a,z):
        return[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in cs.disasm(bytes(image.raw_byte(a+n)for n in range(z-a)),a)]
    def string(a):
        data=bytearray()
        for n in range(256):
            v=image.raw_byte(a+n)
            if not v:return data.decode('ascii')
            data.append(v)
        raise ValueError('unterminated string')
    assert string(B+0x70A368D)=='IODeviceMemory'
    bindings=[]
    for field,target,div in[(0x7B3F160,0x8601284,0xD52D),(0x7B3F158,0x860130C,0x6C99),
        (0x7A9B668,0x865E39C,0x3ED6),(0x7A9B680,0x8661A04,0xF358),(0x7A9AAD0,0x865DEBC,0x34F6)]:
        f=fixups[B+field];assert(f['target'],f['diversity'],f['auth'],f['addrdiv'],f['key'])==(B+target,div,1,1,0)
        bindings.append(dict(field=hex(B+field),**f))
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop));functions=[];cases=[]
    for name,a,z in WINDOWS:
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        ctx=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':R77-generic','exec'),ctx)
        assert not ctx['unsupported'],ctx['unsupported'];cases+=ctx['cases']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=ctx['words'],word_count=len(ctx['words'])))
    output.mkdir(parents=True,exist_ok=True);directory=output/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    source=dict(kernel=str(kernel),functions=functions,word_count=sum(f['word_count']for f in functions),
        authenticated_bindings=bindings,
        initializer=dict(entry=hex(B+0x884CBD0),end=hex(B+0x884D4D0),
            identity='AppleA7IOP start override shared by ASC-v6; vtable +0x2b0',
            words=words(B+0x884CBD0,B+0x884D4D0),
            sequence=['base AppleIOP start via class vtable +2c0','safeMetaCast provider to AppleARMIODevice; store transport+f8',
                'create mutex/spin locks and trace buffer','provider virtual +3d0(index=0,options=0)',
                'store returned IOMemoryMap at transport+160; assert if NULL',
                'IOMemoryMap virtual +78/getVirtualAddress; store result at transport+100; assert if NULL']),
        producer_chain=[
            'IODTResolveAddressing +85f4278 resolves reg/ranges via +85f3a08',
            '+85f4564 calls withAddressRange +866708c(PA,length,options=0x800,task=NULL); actual descriptor class meta +aba2bd0',
            '+85f4444 publishes array under gIODeviceMemoryKey through virtual setProperty +b8',
            'IOService key writer +861a584 receives OSSymbol::withCStringNoCopy(+70a368d) at +861a57c -> +85c17b0',
            'mapDeviceMemoryWithIndex +8601284 -> getDeviceMemoryWithIndex +860130c -> property(OSSymbol * at +aba23d0)',
            'dynamic OSArray cast (meta +aba1680) -> virtual getObject(index) +118 -> descriptor virtual map +e8',
            'IOGeneralMemoryDescriptor map implementation +865e39c reads kernel_task +7ad2790, sets atAddress=0, options|1',
            'createMappingInTask +865d5c8 allocates real IOMemoryMap from class zone +7a9ab20 or typed kalloc +8026c54',
            '+865d6f4 stores initial fAddress=atAddress at map+28; this initial zero is not an allocated virtual address',
            'real makeMapping virtual +100 at +865d734 resolves to IOGeneralMemoryDescriptor::makeMapping +8661a04 and must finish before the map can return to ASC',
            'getVirtualAddress +865debc reads map+28; ASC +884ce08 stores that exact result, never the DT PA'],
        archived_DT_inputs=dict(compatible='iop-sep,ascwrap-v6',resources=[dict(PA='0x3aa600000',length='0x88000'),dict(PA='0x3aa050000',length='0x60000')],
            provenance='parent-supplied original archived DT resolution; physical resources, no VA/live MMIO'),
        public_sources=[dict(path=str(artifacts/'sources/xnu-xnu-10063.141.1/iokit/Kernel/IOService.cpp'),lines='510;8287..8318'),
            dict(path=str(artifacts/'sources/xnu-xnu-10063.141.1/iokit/Kernel/IODeviceTreeSupport.cpp'),lines='1379..1430'),
            dict(path=str(artifacts/'sources/xnu-xnu-10063.141.1/iokit/Kernel/IODeviceMemory.cpp'),lines='45..50'),
            dict(path=str(artifacts/'sources/xnu-xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp'),lines='5103..5136;5532..5545;5720..5790')],
        native_mapping_produced=False)
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions,new_instructions=source['word_count'],unsupported=[]),indent=2)+'\n')
    (output/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    return source


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=DEFAULT_KERNEL)
    for key in('artifacts','output'):p.add_argument('--'+key,type=Path,required=True)
    print(json.dumps(dict(words=build(**vars(p.parse_args()))['word_count'])))
