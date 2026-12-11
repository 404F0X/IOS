"""Own full-parser Bus -> real kalloc_init/data-heap constructor prefix.

First retain strict missing guard. A second explicitly software-canary ABI
continues the existing Frame; no zone ID, zone state or thread is supplied.
"""
import argparse,ast,copy,ctypes as C,gzip,json,re,subprocess,textwrap,types
from pathlib import Path
import sep_views as v
import sep_views_check as check
import policy_startup as policy
from locate import macho
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc
s,B=v.s,v.B
ENTRY,GUARD,MRS=B+0x872d778,B+0xab4d000,B+0x8085170
ZSTART,ZSIZES=B+0x7ad5e76,B+0xac14ab8
STACK,SP,RETURN=0x7e0000,0x7e7f00,0x7fff8e00
CANARY=0xD4A71369B2058CEF
RANGES=[('kalloc_init',ENTRY,B+0x872d8d8),
 ('kalloc_zone_init',B+0x872f704,B+0x872f8a8),
 ('heap_zone_creation_callback_real_kh_zstart_writer',B+0x80268e8,B+0x80269cc),
 ('zone_create_ext_through_thread_input',B+0x808a2f8,B+0x808a350),
 ('zalloc_permanent_through_thread_input',B+0x8085140,B+0x8085174)]
FORMAT=[('scnprintf',B+0x8497b1c,B+0x8497bb4),
 ('doprnt',B+0x8036178,B+0x8036f18),('snprintf_putc',B+0x84979f8,B+0x8497a28)]

class ImageConstants(s.State):
    # Shared immutable provider is deliberately not part of mutable Bus state.
    image=None;readonly=()
    def load(self,address,width,pc):
        if any(address+j not in self.memory for j in range(width)):
            if any(lo<=address and address+width<=hi for lo,hi in self.readonly):
                for j in range(width):
                    self.memory.setdefault(address+j,self.image.raw_byte(address+j))
        return super().load(address,width,pc)

def ConstantPagesUc(*args,**kwargs):
    """Map immutable image address space; all bytes still use the strict Bus."""
    engine=Uc(*args,**kwargs);mapped=set();native_map=engine.mem_map;ready=False
    def map_pages(address,size,*args,**kwargs):
        nonlocal ready
        if not ready:
            ready=True
            for lo,hi in ImageConstants.readonly:
                map_pages(lo&~0xfff,((hi+4095)&~0xfff)-(lo&~0xfff))
        for page in range(address,address+size,4096):
            if page not in mapped:
                native_map(page,4096,*args,**kwargs);mapped.add(page)
    engine.mem_map=map_pages
    return engine

# Reuse the parent's complete raw-word checker unchanged, adding virtual pages
# for demand-loaded immutable constants. Bus callbacks still resolve all reads.
original=types.FunctionType(policy.original.__code__,dict(policy.original.__globals__,Uc=ConstantPagesUc))

def build(kernel,artifacts,out):
    raw,outer,image,fixups=v.image_binding(kernel)
    kernel_member=next(e for e in outer['entries']if e['id']=='com.apple.kernel')
    km=macho(raw,kernel_member['file_offset'])
    ImageConstants.image=image
    ImageConstants.readonly=tuple((x['va'],x['va']+x['size'])for x in km['sections']
        if(x['segment']=='__TEXT'and x['name']in('__const','__cstring'))
        or(x['segment']=='__TEXT_EXEC'and x['name']=='__text'))
    # Existing complete formatter instruction map is reused as code, never RAM.
    frozen=artifacts/'runs/vfs-work-buffer'
    old=json.loads((frozen/'source-receipt.json').read_text())
    oldwords={int(w[0],16):w for f in old['functions']for w in f['words']}
    lines={int(m[1],16):line for line in(frozen/'lifted.inc').read_text().splitlines()
        if(m:=re.match(r'case (0x[0-9a-f]+)ULL:',line))}
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    script=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(script))
        if isinstance(n,ast.For)and isinstance(n.target,ast.Name)and n.target.id=='i'
        and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop))
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True;functions=[];cases=[]
    for name,a,end in RANGES:
        data=bytes(image.raw_byte(a+j)for j in range(end-a))
        ctx=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),ctx)
        assert not ctx['unsupported'],ctx['unsupported']
        cases+=ctx['cases'];functions.append(dict(name=name,entry=hex(a),end=hex(end),words=ctx['words']))
    for name,a,end in FORMAT:
        words=[oldwords[pc]for pc in range(a,end,4)];cases.extend(lines[pc]for pc in range(a,end,4))
        functions.append(dict(name=name,entry=hex(a),end=hex(end),words=words,
            code_reused_from=str(frozen),RAM_reused=False))
    callback=fixups[B+0xac6fe60]
    assert callback['target']==ENTRY and callback['auth']
    # Image declarations are admitted only for fields consumed before any
    # native startup on this Bus: heap ID plus formatter C S_ZEROFILL scalar.
    heapid=image.raw_byte(B+0x7ad5e70);assert heapid==2
    common=next(x for x in km['sections']if x['va']<=B+0xab51e58<x['va']+x['size'])
    assert common['zero_fill']and common['name']=='__common'
    source=dict(functions=functions,startup_record=dict(address=hex(B+0xac6fe58),
        subsystem=7,rank=2,callback=callback),heap_id=dict(address=hex(B+0x7ad5e70),value=heapid),
        static_formatter_scalar=dict(address=hex(B+0xab51e58),size=4,value=0,
            source='target kernel __DATA,__common S_ZEROFILL; first formatter lifecycle on this Bus'),
        readonly_ranges=[dict(address=hex(a),end=hex(z))for a,z in ImageConstants.readonly],
        native_writer=dict(pc=hex(B+0x8026980),block_argument_offset=0x20,
            condition='callback i at +0x2c equals zero',zone_index='(zone-zone_array)/0xc0',
            caller='kalloc_zone_init -> zone_create_ext -> authenticated creation callback'),
        public_sources=['osfmk/kern/kalloc.c:349-418','osfmk/kern/kalloc.c:1965-2017',
            'osfmk/kern/zalloc.c:9213-9306'],whole_heap_or_startup_complete=False)
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'reference.so'),
        str(Path(__file__).with_suffix('.c'))],check=True)
    return source

def filtered(st):return{a:x for a,x in st.memory.items()if not STACK<=a<STACK+0x8000}
def access(st):return[r for r in st.trace if not STACK<=r['address']<STACK+0x8000]

def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'typed-data-heap-init';out.mkdir(exist_ok=True)
    assert not(out/'checks.json').exists(),'completed upstream input already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';source=build(kernel,artifacts,out)
    abi=s.load_abi(artifacts)
    saved,restored,pending=policy.restore(q/'bootkc-typed-views/checkpoint.json.gz',source,abi)
    pending_stack=bytes(restored.memory[v.STACK+j]for j in range(0x8000))
    state=ImageConstants(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()}
    assert ZSTART not in state.memory and GUARD not in state.memory
    assert not any(STACK+j in state.memory for j in range(0x8000))
    state.memory.update((STACK+j,0xcc)for j in range(0x8000))
    state.memory.update((ZSIZES+j,0xcc)for j in range(88))
    v.put(state,B+0x7ad5e70,1,source['heap_id']['value'])
    # Startup's full body is a distinct real callback ABI. Original parser's
    # registers/stack remain saved; its continuation is blocked until kh_zstart.
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.x[30]=RETURN;frame.pc=ENTRY;frame.sp=SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xbc,C.sizeof(frame.q))
    words=[w for f in source['functions']for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words
        if w[2]in('pacibsp','retab','pacia','blraa','pacda','mrs')}
    def execute(name):
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)))
        bus=s.Bus(state);arch=policy.Architecture(state,sites,keys)
        machine=abi.Native(bus,arch,frame,out/'map/map.so');machine.run(RETURN)
        raw_initial=(copy.deepcopy(initial[0]),abi.Frame.from_buffer_copy(bytes(initial[1])))
        count=original(raw_initial,code,sites,frame,state,keys)
        row=dict(status='PASS',new_original_instructions=count,entry=hex(initial[1].pc),
            stop=hex(frame.pc),required=bus.required or arch.required,
            whole_Frame_RAM_ordered_byte_accesses_equal=True,
            kh_zstart_produced=False,zone_created=False,old_inputs_reexecuted=False)
        return initial,row
    lib=C.CDLL(str(out/'reference.so'))
    if(out/'guard-checks.json').exists():
        guard,restored,frame=policy.restore(out/'guard-checkpoint.json.gz',source,abi)
        assert guard['check']['status']=='PASS'
        state=ImageConstants(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
    else:
        initial,row=execute('guard')
        assert frame.error==1 and frame.pc==B+0x872f744
        reference=copy.deepcopy(initial[0]);failures=[]
        @s.READ
        def read(ctx,pc,a,n,result):
            try:result[0]=reference.load(a,n,pc);return 1
            except s.NeedInput as exc:failures.append(exc.detail);return 0
        @s.WRITE
        def write(ctx,pc,a,n,value):reference.store(a,n,value,pc);return 1
        lib.data_heap_guard_prefix.argtypes=[C.POINTER(v.Environment)]
        env=v.Environment(None,read,write);assert lib.data_heap_guard_prefix(C.byref(env))==0
        assert failures==[row['required']]
        assert filtered(reference)==filtered(state),'independent C persistent RAM'
        assert check.ordered_bytes(access(reference))==check.ordered_bytes(access(state)),'independent C ordered persistent bytes'
        row['independent_C_persistent_RAM_ordered_accesses_equal']=True
        s.save(out/'guard-checkpoint.json.gz',frame,state,dict(check=row,paused_full_parser_frame=s.snapshot(pending),
            software_LAB_keys=saved['software_LAB_keys'],LAB='same full-parser Bus; upstream kalloc_init callback with separate stack'))
        (out/'guard-checks.json').write_text(json.dumps(row,indent=2)+'\n')
    # New, explicit software-only canary input; original strict stop retained.
    keys['IA']=(0x926AB30871DF4CE5,0x2E65C914A7B038DF)
    v.put(state,GUARD,8,CANARY);v.put(state,B+0xab51e58,4,0)
    frame.error=0;frame.detail=0
    initial,row=execute('first-zone-name')
    s.save(out/'name-prefix-checkpoint.json.gz',frame,state,dict(check=row,
        paused_full_parser_frame=s.snapshot(pending),software_LAB_keys={k:list(map(hex,p))for k,p in keys.items()},
        LAB='same Bus explicit software canary name-generation prefix; raw-word comparison passed'))
    (out/'name-prefix-checks.json').write_text(json.dumps(row,indent=2)+'\n')
    assert frame.error==3 and frame.pc==MRS,(s.snapshot(frame),row)
    lib.data_heap_first_request.argtypes=[C.POINTER(C.c_uint32),C.c_char_p,C.POINTER(s.U)]
    sizes=(C.c_uint32*22)();name=C.create_string_buffer(32);request=(s.U*3)()
    length=lib.data_heap_first_request(sizes,name,request)
    assert list(sizes)==[int.from_bytes(bytes(state.memory[ZSIZES+4*j+k]for k in range(4)),'little')for j in range(22)]
    assert [frame.x[20],frame.x[1],frame.x[21]]==list(request)
    name_buffer=SP-0x40-0xf0+0x50
    actual=bytes(state.memory[name_buffer+j]for j in range(32))
    assert actual==name.raw and length==9 and name.value==b'kalloc.16'
    assert not any(ZSTART+j in state.memory for j in range(2))
    assert bytes(state.memory[v.STACK+j]for j in range(0x8000))==pending_stack
    row.update(independent_C_22_sizes_name_and_allocation_request_equal=True,
        name=name.value.decode(),name_buffer=hex(name_buffer),permanent_request=list(map(hex,request)),
        explicit_software_canary=dict(address=hex(GUARD),value=hex(CANARY),device_observation=False),
        parser_frame_and_stack_preserved=True,next_dependency='same-Bus TPIDR_EL1/thread and permanent-zone lifecycle')
    s.save(out/'checkpoint.json.gz',frame,state,dict(check=row,paused_full_parser_frame=s.snapshot(pending),
        software_LAB_keys={k:list(map(hex,p))for k,p in keys.items()},
        LAB='same Bus; continued upstream callback with explicit software canary and first-lifecycle formatter static initializer'))
    (out/'checks.json').write_text(json.dumps(row,indent=2)+'\n');print(json.dumps(row,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
