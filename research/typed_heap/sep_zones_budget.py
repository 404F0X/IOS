"""New create_zones method ABI with explicit software canary, strict policy."""
import argparse,ast,copy,ctypes as C,gzip,json,subprocess,textwrap
from pathlib import Path
import sep_views as v
import sep_views_check as compare
import sep_zones_sort as prior
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
s=v.s;B=v.B
ENTRY,END,GUARD,POLICY=B+0x872E034,B+0x872E098,B+0xAB4D000,B+0x79D1A22
STACK,SP,RETURN=0x7A0000,0x7A7F00,0x7FFF8C00
CANARY=0xA17C84E69B2035D8

def build(q,kernel,artifacts):
    out=q/'sep-typed-zones-budget';out.mkdir(exist_ok=True)
    _,_,image,fixups=v.image_binding(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    data=bytes(image.raw_byte(ENTRY+j)for j in range(END-ENTRY))
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77';script=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)
        and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    context=dict(vars(v),ns=ns,raw=data,off=0,va=ENTRY,decoded=list(cs.disasm(data,ENTRY)),
        cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(textwrap.dedent(ast.get_source_segment(script,loop)),__file__+':R77','exec'),context)
    assert not context['unsupported'],context['unsupported']
    records=[]
    for var,name in[(POLICY,'kt_fixed_zones'),(B+0x79D1A18,'kt')]:
        varslots=[a for a,f in fixups.items()if f['target']==var];assert len(varslots)==1
        spec=varslots[0]-8;nameptr=fixups[spec]['target']
        text=bytearray();offset=0
        while image.raw_byte(nameptr+offset):text.append(image.raw_byte(nameptr+offset));offset+=1
        assert text.decode()==name
        length=int.from_bytes(bytes(image.raw_byte(spec+16+j)for j in range(4)),'little')
        flags=bytes(image.raw_byte(spec+20+j)for j in range(4))
        argslots=[a for a,f in fixups.items()if f['target']==spec];assert len(argslots)==1
        entry=argslots[0]-16
        subsystem=int.from_bytes(bytes(image.raw_byte(entry+j)for j in range(4)),'little')
        rank=int.from_bytes(bytes(image.raw_byte(entry+4+j)for j in range(4)),'little')
        callback=fixups[entry+8]
        assert subsystem==1 and rank==0 and callback['auth']
        records.append(dict(name=name,var=hex(var),spec=hex(spec),name_pointer=hex(nameptr),length=length,
            bool_and_string_flags=flags.hex(),startup_entry=hex(entry),subsystem='TUNABLES=1',rank='FIRST=0',
            callback_slot=hex(entry+8),callback=callback,arg_fixup=fixups[entry+16],
            var_fixup=fixups[spec+8],name_fixup=fixups[spec],
            lifecycle='TUNABLE declaration default plus kernel_startup_tunable_init -> PE_parse_boot_argn; no runtime value admitted'))
    source=dict(kernel=str(kernel),words=context['words'],new_bound_words=len(context['words']),policy_records=records,
        explicit_software_canary=dict(address=hex(GUARD),value=hex(CANARY),native_observation=False,
            scope='new method-entry ABI only; native canary producer not executed'),
        policy_or_zone_values_admitted=False,source_checkpoint='sep-typed-zones-sort/actual-iterator-frequency.json.gz',
        public_sources=['osfmk/kern/kalloc.c:447-451','osfmk/kern/kalloc.c:1693-1711',
                        'osfmk/kern/startup.h:701-712','osfmk/kern/startup.h:766-780','osfmk/kern/startup.c:288-300'])
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(context['cases'])+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=[dict(entry=hex(ENTRY),end=hex(END),words=context['words'])]),indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for w in context['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'budget.so'),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return out,source

def raw(initial,code,sites,expected,state,keys):
    other,frame=initial;bus=s.Bus(other);arch=prior.Architecture(other,sites,keys)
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
        word,op=sites[pc];assert op=='pacibsp'
        value=arch.operation(pc,word,u.reg_read(regs[30]),u.reg_read(A.UC_ARM64_REG_SP))
        u.reg_write(regs[30],value);u.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(u,kind,a,n,value,user):bus.pc=u.reg_read(A.UC_ARM64_REG_PC);u.mem_write(a,bus.read(a,n))
    def write(u,kind,a,n,value,user):bus.pc=u.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(8*n))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    for reg,x in zip(regs,frame.x):uc.reg_write(reg,x)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for j in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(frame.q[j]),'little'))
    uc.emu_start(frame.pc,0,count=1000)
    assert[uc.reg_read(r)for r in regs]==list(expected.x)
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc and uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32))==bytes(expected.q)
    assert other.memory==state.memory and compare.ordered_bytes(other.trace)==compare.ordered_bytes(state.trace)
    assert expected.error==1 and expected.pc==B+0x872E094
    word=int.from_bytes(code[expected.pc],'little');assert uc.reg_read(regs[word>>5&31])+((word>>10&4095)*2)==expected.detail==POLICY
    return count

def readable(state,library):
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
    env=prior.Environment(None,read,write);lib=C.CDLL(str(library));lib.sep_zones_budget.argtypes=[C.POINTER(prior.Environment)]
    result=lib.sep_zones_budget(C.byref(env))
    if exceptions:raise exceptions[0]
    return dict(status=result,required=failures[0]if failures else None)

def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'sep-typed-zones-budget';assert not(out/'checks.json').exists(),'new ABI already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';out,source=build(q,kernel,artifacts)
    with gzip.open(q/'sep-typed-zones-sort/actual-iterator-frequency.json.gz','rt')as f:saved=json.load(f)
    assert saved['check']['status']=='PASS'
    state=s.State(source=source,trace=saved['trace'])
    for b in saved['memory']:
        a=int(b['address'],16);state.memory.update((a+j,x)for j,x in enumerate(bytes.fromhex(b['data_hex'])))
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()}
    assert not any(STACK+j in state.memory for j in range(0x8000))
    assert not any(GUARD+j in state.memory for j in range(8))
    assert not any(POLICY+j in state.memory for j in range(2))
    old=dict(state.memory)
    state.memory.update((STACK+j,0xCC)for j in range(0x8000));v.put(state,GUARD,8,CANARY)
    abi=s.load_abi(artifacts);frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.x[0],frame.x[1],frame.x[30]=prior.SKIP,int(saved['frame']['x'][0],16),RETURN
    assert frame.x[1]==prior.SKIP+12
    frame.sp,frame.pc,frame.nzcv=SP,ENTRY,9;C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
    code={int(w[0],16):bytes.fromhex(w[1])for w in source['words']}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in source['words']if w[2]=='pacibsp'}
    bus=s.Bus(state);arch=prior.Architecture(state,sites,keys)
    machine=abi.Native(bus,arch,frame,out/'map/map.so');machine.run(RETURN)
    assert frame.error==1 and frame.pc==B+0x872E094 and bus.required['address']==POLICY
    count=raw(initial,code,sites,frame,state,keys)
    result=readable(reference,out/'budget.so');assert result==dict(status=0,required=bus.required)
    def persist(st):return{a:x for a,x in st.memory.items()if not STACK<=a<STACK+0x8000}
    def access(st):return[r for r in st.trace if not STACK<=r['address']<STACK+0x8000]
    assert persist(state)==persist(reference)and access(state)==access(reference)
    assert all(state.memory[a]==x for a,x in old.items())
    report=dict(status='PASS',new_original_instructions=count,new_bound_words=source['new_bound_words'],stop=hex(frame.pc),
        required=bus.required,explicit_software_canary=source['explicit_software_canary'],
        whole_Frame_RAM_ordered_accesses_equal=True,independent_C_persistent_RAM_ordered_accesses_equal=True,
        all_prior_RAM_and_stacks_unchanged=True,policy_records=source['policy_records'],
        native_guard_or_policy_produced=False,budget_or_zone_creation_completed=False,old_inputs_reexecuted=False)
    s.save(out/'checkpoint.json.gz',frame,state,dict(check=report,initial_frame=s.snapshot(initial[1]),
        LAB='new create_zones method ABI with explicit software-only canary; runtime policy remains missing',
        software_LAB_keys=saved['software_LAB_keys'],paused_metaclass_frame=saved['paused_metaclass_frame'],
        paused_zone_helper_frame=saved['paused_zone_helper_frame']))
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:x for k,x in report.items()if k!='policy_records'},indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
