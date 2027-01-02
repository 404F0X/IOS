"""Target fixed-view producers on a fresh, explicitly pre-startup ABI Bus.

Never patches a saved SEP/ANE allocator. Declaration flags are accepted only
before startup has ingested a view; KT_PROCESSED and size-class indices are
produced by target stores. Zone/statistics storage remains absent.
"""
import argparse,ast,ctypes as C,json,subprocess,sys,textwrap
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'sep_ap'))
import send as s
from target import B,DEFAULT_KERNEL,image_binding
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *

DLUT=B+0xAC14B9C
SEED=B+0xAC14B18
BUFFER=B+0xAC14B10
CAPACITY=B+0xAC14B20
COUNT,SCRATCH=0x460000,0x470000
DLUT_ENTRY,DLUT_END=B+0x872F090,B+0x872F0E0
COPY=B+0x872EE28
ASSIGN=B+0x80269CC
VIEWS=[(B+0x7AE47A0,'OSMetaClass::ExpansionData',0x64,0x18),
       (B+0x7AE6120,'IOEventSource::ExpansionData',0xE4,8),
       (B+0x7D00758,'SEP endpoint nub',0x61,0x98),
       (B+0x7B1BC68,'ASCWrapV6SEP instance',0x61,0x1A8)]
ASSOCIATED_VIEW=(B+0x7D013D8,'AppleSEPPanicBuffer instance',0x61,0x28)
RANGES=[('fixed_init_after_early_random',DLUT_ENTRY,DLUT_END),
        ('kalloc_type_view_copy',COPY,B+0x872F05C),
        ('kalloc_type_assign_zone_fixed',ASSIGN,B+0x8026BF4)]
KEYS={'IB':(0xA4376E91D50BC82F,0x5D09C7B3E1268AF4)}
STACK,SP,RETURN=0x720000,0x727F00,0x7FFF8900

def put(state,a,n,v):state.memory.update((a+j,b)for j,b in enumerate(v.to_bytes(n,'little')))

def build(kernel,artifacts,out):
    out.mkdir(parents=True,exist_ok=True)
    _,_,image,fixups=image_binding(kernel)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old_val=ns['val']
    def operand_value(i,o):
        if o.type==ARM64_OP_REG and o.ext==ARM64_EXT_UXTH:
            assert not o.shift.value
            return '(uint64_t)(uint16_t)('+ns['reg'](i.reg_name(o.reg))+')'
        return old_val(i,o)
    ns['val']=operand_value
    original=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(original))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)
              and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(original,loop))
    functions=[];cases=[]
    for name,a,z in RANGES:
        data=bytes(image.raw_byte(a+j)for j in range(z-a))
        context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
                     cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':R77','exec'),context)
        assert not context['unsupported'],context['unsupported']
        cases+=context['cases'];functions.append(dict(name=name,entry=hex(a),end=hex(z),words=context['words']))
    declarations=[]
    for a,name,flags,size in VIEWS:
        actual=bytes(image.raw_byte(a+0x28+j)for j in range(8))
        assert actual==flags.to_bytes(4,'little')+size.to_bytes(4,'little')
        assert not flags&0xFFFFC000
        declarations.append(dict(address=hex(a),name=name,flags=flags,size=size,
            scope='fresh pre-ingestion declaration, not a saved live view or zone'))
    cfg=bytes(image.raw_byte(B+0x7014838+j)for j in range(58))
    extra,name,flags,size=ASSOCIATED_VIEW
    extra_raw=bytes(image.raw_byte(extra+0x28+j)for j in range(8))
    assert extra_raw==flags.to_bytes(4,'little')+size.to_bytes(4,'little')
    source=dict(kernel=str(kernel),functions=functions,declarations=declarations,
        associated_declarations=[dict(address=hex(extra),name=name,flags=flags,size=size,
            raw_fields=extra_raw.hex(),scope='static association only; not an executed fifth parser input')],
        config_address=hex(B+0x7014838),config_bytes=cfg.hex(),
        public_sources=['osfmk/kern/kalloc.c:523-615','osfmk/kern/kalloc.c:870-951',
                        'osfmk/kern/kalloc.c:1778-1822','osfmk/kern/kalloc.h:267-282'],
        fresh_component_ABI=True,whole_startup_completed=False,
        assignment_writer=dict(zone='8026a78',stats_shared='8026b0c',stats_private='8026ae8',
            zone_views='8026a64',kt_zshared_and_zsig='8026b28',requires='actual zone/zone-security/kt_options/percpu allocation lifecycle'))
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    # Building all 2048 lookup entries takes more than the generic 100k
    # software budget; this changes only our runner limit, not target code.
    runner=(directory/'map.c').read_text().replace('step==100000','step==1000000')
    (directory/'map.c').write_text(runner)
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions),indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'sep_views.so'),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return source

def fresh(source):
    state=s.State(source=source)
    state.memory.update((STACK+j,0xCC)for j in range(0x8000))
    # Writable output storage is distinct from valid values/produced state.
    state.memory.update((DLUT+j,0xCC)for j in range(0x800))
    put(state,SEED,4,0xCCCCCCCC)
    cfg=bytes.fromhex(source['config_bytes']);base=int(source['config_address'],16)
    state.memory.update((base+j,b)for j,b in enumerate(cfg))
    put(state,COUNT,8,0);put(state,BUFFER,8,SCRATCH);put(state,CAPACITY,8,8)
    state.memory.update((SCRATCH+j,0xCC)for j in range(64))
    for a,name,flags,size in VIEWS:
        # Only compiler declaration fields used by this parser. No zone,
        # stats or processed flag is installed into this or any old Bus.
        put(state,a+0x28,4,flags);put(state,a+0x2C,4,size)
    return state

class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',s.READ),('write',s.WRITE)]

def readable(state,mode,args,library):
    errors=[];exceptions=[]
    def protect(fn,out=None):
        try:
            value=fn()
            if out is not None:out[0]=value
            return 1
        except s.NeedInput as exc:errors.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @s.WRITE
    def write(ctx,pc,a,n,v):return protect(lambda:state.store(a,n,v,pc))
    lib=C.CDLL(str(library));lib.sep_views.argtypes=[C.POINTER(Environment),C.c_uint,C.POINTER(s.U)]
    argv=(s.U*6)(*args);env=Environment(None,read,write)
    rc=lib.sep_views(C.byref(env),mode,argv)
    if exceptions:raise exceptions[0]
    return dict(status=rc,required=errors[0]if errors else None)
