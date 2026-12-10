"""Exact ASC constructor inheritance, allocator continuation and MetaClass prefix."""
import ast,json,subprocess,textwrap
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from target import B,DEFAULT_KERNEL,image_binding

CTOR,ALLOC,POST_ALLOC,STATIC,META=B+0x884B198,B+0x884B290,B+0x884B2B0,B+0x884B4FC,B+0xAC84580
WINDOWS=[('ASCWrapV6SEP_ctor',CTOR,B+0x884B1CC),('ASCWrapV6_ctor',B+0x8849F70,B+0x8849FB8),
    ('AppleA7IOP_ctor',B+0x884CAF0,B+0x884CB28),('AppleIOP_ctor',B+0x8851310,B+0x885134C),
    ('IOSlaveProcessor_ctor',B+0xA143AD0,B+0xA143B04),('IOService_ctor',B+0x86194C4,B+0x86194F0),
    ('ASCWrapV6SEP_MetaClass_alloc',ALLOC,B+0x884B2F8),
    ('ASCWrapV6SEP_static_constructor',STATIC,B+0x884B54C),
    ('OSMetaClass_constructor_real_prefix',B+0x857D86C,B+0x857D8C0),
    ('OSMetaClass_instanceConstructed',B+0x857EE2C,B+0x857EE4C)]

def build(kernel,artifacts,q):
    out=q/'sep-asc-constructor';out.mkdir(parents=True,exist_ok=True)
    _,_,image,fixups=image_binding(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body
        if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old_translate=ns['translate']
    def translate_instruction(i):
        if i.mnemonic=='pacda':
            return ns['target'](i.reg_name(i.operands[0].reg),
                f'archop(s,{int.from_bytes(i.bytes,"little")}ULL,{ns["val"](i,i.operands[0])},{ns["val"](i,i.operands[1])})')
        return old_translate(i)
    ns['translate']=translate_instruction
    original=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(original))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(original,loop)).replace(
        "if i.mnemonic in ('ldp','ldnp') and","if False and i.mnemonic in ('ldp','ldnp') and",1)
    cases=[];functions=[]
    for name,a,z in WINDOWS:
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':generic-R77','exec'),context)
        assert not context['unsupported'],context['unsupported'];cases+=context['cases']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=context['words']))
    assert bytes(image.raw_byte(META+j)for j in range(0x28))==bytes(0x28)
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    source=dict(kernel=str(kernel),functions=functions,bound_words=sum(len(f['words'])for f in functions),
        instance_size=0x1a8,metaclass=hex(META),metaclass_cold_bytes='00'*0x28,
        vtable=hex(B+0x7b1b4b8),super_metaclass=hex(B+0xac84558),
        actual_static_entry=hex(STATIC),preceding_884b4f8_is_previous_read_register_RET=True,
        allocator_request=dict(target=hex(B+0x8581240),type=hex(B+0x7b1bc68),size=0x1a8),
        missing_metaclass_instance_count=hex(META+0x24),missing_type_view_flags=hex(B+0x7ae47c8),
        public_sources=['libkern/c++/OSMetaClass.cpp','libkern/c++/OSObject.cpp','iokit/Kernel/IOService.cpp'],
        provider_start_and_mapping_executed=False)
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions,new_instructions=source['bound_words']),indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'constructor.so'),
        str(Path(__file__).with_name('constructor.c'))],check=True)
    return out,source
