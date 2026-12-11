"""Own typed-view Bus: actual size selector and zone-creation allocator prefix.

The zone count is an explicit create_zone_for_size function-entry argument;
the full BootKC sort/frequency/budget policy remains pending, never fabricated.
"""
import argparse,ast,copy,ctypes as C,gzip,json,subprocess,textwrap
from pathlib import Path
import sep_views as v
import sep_views_check as checks
import constructor as ctor
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
s=v.s;B=v.B
SELECT,SELECT_END,CREATE,PERMANENT=B+0x872E140,B+0x872E14C,B+0x872DEB4,B+0x8085140
MRS=B+0x8085170
STACK,SP,RETURN,OUTPUT=0x760000,0x767F00,0x7FFF8A00,0x480000
RANGES=[('fixed_create_size_selector',SELECT,SELECT_END),
        ('kalloc_type_create_zone_for_size',CREATE,B+0x872E034),
        ('zalloc_permanent_before_thread',PERMANENT,B+0x8085174)]

class Architecture(ctor.Architecture):
    def operation(self,pc,word,pointer,modifier):
        if self.sites[pc][1]=='mrs':
            assert word==0xD538D099
            self.required=dict(kind='architecture_input',pc=pc,name='tpidr_el1')
            raise KeyError(self.required)
        return super().operation(pc,word,pointer,modifier)

def build(q,kernel,artifacts):
    out=q/'sep-typed-zones';out.mkdir(exist_ok=True)
    _,_,image,_=v.image_binding(kernel)
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    script=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)
              and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop));cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    functions=[];cases=[]
    for name,a,z in RANGES:
        data=bytes(image.raw_byte(a+j)for j in range(z-a))
        context=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
                     cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),context)
        assert not context['unsupported'],context['unsupported']
        cases+=context['cases'];functions.append(dict(name=name,entry=hex(a),end=hex(z),words=context['words']))
    source=dict(functions=functions,new_bound_words=sum(len(f['words'])for f in functions),kernel=str(kernel),
        parent_checkpoint='sep-typed-views-meta/fifth-checkpoint.json.gz',
        public_sources=['osfmk/kern/kalloc.c:1496-1542','osfmk/kern/kalloc.c:1693-1774',
                        'osfmk/kern/kalloc.c:1778-1822','osfmk/kern/zalloc.c:zalloc_permanent'],
        true_call_chain=['872e034 create_zones_fixed','872deb4 create_zone_for_size',
            '8085140 zalloc_permanent(name32,align0)','8497994 snprintf','808a2f8 zone_create_ext',
            '80269cc assign_zone_fixed'],
        zone_creation_sites=dict(create='872df3c',next='872df44',array='872df48',shared='872e010'),
        policy_or_zone_success_injected=False,policy_execution='not yet entered; count1 is explicit helper ABI')
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'zones.so'),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return out,source

ARCH=C.CFUNCTYPE(C.c_int,C.c_void_p,s.U,C.c_uint32,C.POINTER(s.U))
class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',s.READ),('write',s.WRITE),('arch',ARCH)]
class Result(C.Structure):_fields_=[('size',s.U),('zone',s.U),('name_bytes',s.U),('alignment',s.U)]

def readable(state,mode,index,size,library):
    failures=[];exceptions=[]
    def protect(fn,out=None):
        try:
            result=fn()
            if out is not None:out[0]=result
            return 1
        except s.NeedInput as exc:failures.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,out):return protect(lambda:state.load(a,n,pc),out)
    @s.WRITE
    def write(ctx,pc,a,n,x):return protect(lambda:state.store(a,n,x,pc))
    @ARCH
    def arch(ctx,pc,word,out):
        assert pc==MRS and word==0xD538D099
        failures.append(dict(kind='architecture_input',pc=pc,name='tpidr_el1'));return 0
    lib=C.CDLL(str(library));lib.sep_zones.argtypes=[C.POINTER(Environment),C.c_uint,s.U,s.U,C.POINTER(Result)]
    env=Environment(None,read,write,arch);result=Result()
    rc=lib.sep_zones(C.byref(env),mode,index,size,C.byref(result))
    if exceptions:raise exceptions[0]
    return dict(status=rc,required=failures[0]if failures else None,result={n:getattr(result,n)for n,_ in Result._fields_})

def original(initial,code,sites,expected,state,keys):
    other,frame=initial;bus=ctor.Bus(other);arch=Architecture(other,sites,keys)
    uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM);uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    for page in{a&~0xFFF for a in code}|{a&~0xFFF for a in other.memory}|{expected.pc&~0xFFF}:uc.mem_map(page,4096)
    for pc,data in code.items():uc.mem_write(pc,data)
    regs=list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count=0
    def instruction(u,pc,n,user):
        nonlocal count
        if pc==expected.pc:u.emu_stop();return
        count+=1
        if pc not in sites:return
        word,op=sites[pc];value=arch.operation(pc,word,u.reg_read(regs[30]),u.reg_read(A.UC_ARM64_REG_SP))
        assert op=='pacibsp';u.reg_write(regs[30],value);u.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(u,kind,a,n,value,user):bus.pc=u.reg_read(A.UC_ARM64_REG_PC);u.mem_write(a,bus.read(a,n))
    def write(u,kind,a,n,value,user):bus.pc=u.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(8*n))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    for reg,x in zip(regs,frame.x):uc.reg_write(reg,x)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for j in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(frame.q[j]),'little'))
    uc.emu_start(frame.pc,0,count=10000)
    assert[uc.reg_read(r)for r in regs]==list(expected.x)
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc and uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32))==bytes(expected.q)
    assert other.memory==state.memory and checks.ordered_bytes(other.trace)==checks.ordered_bytes(state.trace)
    if expected.error:assert expected.error==3 and expected.pc==MRS and int.from_bytes(code[MRS],'little')==0xD538D099
    return count

def run(q,kernel=v.DEFAULT_KERNEL):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';abi=s.load_abi(artifacts)
    out=q/'sep-typed-zones'
    if(out/'source.json').exists():source=json.loads((out/'source.json').read_text())
    else:out,source=build(q,kernel,artifacts)
    with gzip.open(q/'sep-typed-views-meta/fifth-checkpoint.json.gz','rt')as f:saved=json.load(f)
    assert saved['check']['status']=='PASS'
    state=s.State(source=source,trace=saved['trace'])
    for b in saved['memory']:
        a=int(b['address'],16);state.memory.update((a+j,x)for j,x in enumerate(bytes.fromhex(b['data_hex'])))
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()}
    assert not any(STACK+j in state.memory for j in range(0x8000))
    state.memory.update((STACK+j,0xCC)for j in range(0x8000));state.memory.update((OUTPUT+j,0xCC)for j in range(32*8))
    old_ram={a:x for a,x in state.memory.items()if not STACK<=a<STACK+0x8000 and not OUTPUT<=a<OUTPUT+256}
    words=[w for f in source['functions']for w in f['words']];code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','retab','mrs')}
    rows=[]
    def phase(name,entry,mode,index,size,stop):
        nonlocal state
        checkpoint=out/(name+'.json.gz')
        if checkpoint.exists():
            with gzip.open(checkpoint,'rt')as f:old=json.load(f)
            assert old['check']['status']=='PASS'
            state=s.State(source=source,trace=old['trace'])
            for b in old['memory']:
                a=int(b['address'],16);state.memory.update((a+j,x)for j,x in enumerate(bytes.fromhex(b['data_hex'])))
            rows.append(old['check']);return old['check']
        frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
        frame.x[0],frame.x[1],frame.x[2]=OUTPUT,1,size
        frame.x[27]=index;frame.pc=entry;frame.sp=SP;frame.x[30]=RETURN;frame.nzcv=9
        C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
        bus=ctor.Bus(state);arch=Architecture(state,sites,keys)
        machine=abi.Native(bus,arch,frame,out/'map/map.so');machine.run(stop)
        assert frame.error==(0 if mode==0 else 3)
        count=original(initial,code,sites,frame,state,keys)
        result=readable(reference,mode,index,size,out/'zones.so')
        assert result['status']==(1 if mode==0 else 0)
        assert result['required']==(None if mode==0 else arch.required)
        def persistent(st):return{a:x for a,x in st.memory.items()if not STACK<=a<STACK+0x8000}
        def access(st):return[r for r in st.trace if not STACK<=r['address']<STACK+0x8000]
        assert persistent(reference)==persistent(state)and access(reference)==access(state)
        assert all(state.memory[a]==x for a,x in old_ram.items())
        if mode==0:assert frame.x[2]==result['result']['size']==32
        else:assert result['result']==dict(size=32,zone=B+0xAB61000,name_bytes=32,alignment=0)
        row=dict(status='PASS',name=name,new_original_instructions=count,required=result['required'],
            stop=hex(frame.pc),selected_size=32,whole_Frame_RAM_ordered_accesses_equal=True,
            independent_C_persistent_RAM_ordered_accesses_equal=True,prior_RAM_and_pending_meta_stack_unchanged=True,
            function_ABI='size selector uses actual view index' if mode==0 else 'create_zone_for_size(output, count1, selected_size32); full policy remains pending')
        rows.append(row)
        s.save(checkpoint,frame,state,dict(check=row,initial_frame=s.snapshot(initial[1]),
            LAB='same typed-view Bus; explicit size-selector and zone-helper entry ABIs',
            paused_metaclass_frame=saved['paused_metaclass_frame'],software_LAB_keys=saved['software_LAB_keys']))
        (out/'checks.json').write_text(json.dumps(dict(status='RUNNING',paths=rows),indent=2)+'\n')
        return row
    view=B+0x7AE47A0
    index=int.from_bytes(bytes(state.memory[view+0x2C+j]for j in range(4)),'little')>>24
    assert index==1
    phase('target-size-selector',SELECT,0,index,0,SELECT_END)
    phase('zone-name-allocation-needs-thread',CREATE,1,index,32,RETURN)
    report=dict(status='PASS',paths=rows,new_bound_words=source['new_bound_words'],
        new_original_instructions=sum(r['new_original_instructions']for r in rows),
        actual_zone_create_or_assignment_completed=False,old_inputs_reexecuted=False,
        next='own thread/preemption/permanent-zone lifecycle, then real name allocation and zone_create_ext; full population sort/policy remains pending')
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
