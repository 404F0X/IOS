"""Actual fixed-type sort and iterators over the own parser's five-view set."""
import argparse,ast,copy,ctypes as C,gzip,json,subprocess,textwrap
from pathlib import Path
import sep_views as v
import sep_views_check as prior
import sep_zones as z
import constructor as ctor
import interrupt_lock as irq
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
s=v.s;B=v.B
PREFIX,AFTER_SORT,ITER,CREATE=B+0x872F0E8,B+0x872F118,B+0x872DC50,B+0x872E034
STACK,SP,RETURN,SKIP=0x780000,0x787F00,0x7FFF8B00,0x490000
FREQ,TOTAL=B+0xAC14B28,B+0xAC14B62
RANGES=[('fixed_init_after_parse',PREFIX,AFTER_SORT),
 ('qsort_small_insertion',B+0x84E57B0,B+0x84E59D4),('qsort_return',B+0x84E6E5C,B+0x84E6E7C),
 ('fixed_comparator',B+0x872DB48,B+0x872DBB4),('fixed_iterators',ITER,B+0x872DDE0),
 ('fixed_create_zones_to_guard',CREATE,B+0x872E070)]

class Architecture(irq.Architecture):
    def operation(self,pc,word,pointer,modifier):
        op=self.sites[pc][1]
        if op=='pacia':
            assert self.sites[pc][0]==word
            return s.qarma.sign_canonical48(pointer,modifier,*self.keys['IA'],algorithm='qarma5',version='base')
        if op=='blraa':
            assert self.sites[pc][0]==word
            result,ok=s.authenticate48(pointer,modifier,*self.keys['IA'],algorithm='qarma5',version='base')
            if not ok:raise KeyError('actual qsort comparator IA authentication failed')
            return result
        return super().operation(pc,word,pointer,modifier)

def build(q,kernel,artifacts):
    out=q/'sep-typed-zones-sort';out.mkdir(exist_ok=True)
    _,_,image,fixups=v.image_binding(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    script=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)
        and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop));cases=[];functions=[]
    for name,a,end in RANGES:
        data=bytes(image.raw_byte(a+j)for j in range(end-a))
        context=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),context)
        assert not context['unsupported'],context['unsupported']
        cases+=context['cases'];functions.append(dict(name=name,entry=hex(a),end=hex(end),words=context['words']))
    declarations=[]
    for view,*_ in v.VIEWS+[v.ASSOCIATED_VIEW]:
        for off in(0x10,0x20):
            field=view+off;f=fixups[field];assert not f['auth']
            declarations.append(dict(address=hex(field),value=hex(f['target']),format8=f,
                kind='immutable compiler view name/signature declaration'))
    for addr in(FREQ,TOTAL):assert bytes(image.raw_byte(addr+j)for j in range(58))==bytes(58)
    source=dict(functions=functions,new_bound_words=sum(len(f['words'])for f in functions),kernel=str(kernel),
        declarations=declarations,frequency_initial_BSS=[dict(address=hex(a),size=58)for a in(FREQ,TOTAL)],
        population='exact finite five-view set produced by own parser; not complete BootKC enumeration',
        explicit_new_IA_key=dict(IA=list(map(hex,(0x3C051E7A9264BFD8,0x71F2B4680D9E53AC)))),
        no_zone_stats_or_policy_result_injected=True)
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'sort.so'),
                    str(Path(__file__).with_suffix('.c'))],check=True)
    return out,source

class Environment(C.Structure):_fields_=[('ctx',C.c_void_p),('read',s.READ),('write',s.WRITE)]
def readable(state,mode,count,library):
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
    env=Environment(None,read,write);lib=C.CDLL(str(library));value=s.U()
    lib.sep_zones_sort.argtypes=[C.POINTER(Environment),C.c_uint,s.U,s.U,C.POINTER(s.U)]
    rc=lib.sep_zones_sort(C.byref(env),mode,count,SKIP,C.byref(value))
    if exceptions:raise exceptions[0]
    return dict(status=rc,required=failures[0]if failures else None,x0=value.value)

def original(initial,code,sites,expected,state,keys):
    other,frame=initial;bus=s.Bus(other);arch=Architecture(other,sites,keys)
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
        word,op=sites[pc]
        if op=='blraa':pointer,modifier=u.reg_read(regs[word>>5&31]),u.reg_read(regs[word&31])
        elif op=='pacia':pointer,modifier=u.reg_read(regs[word&31]),u.reg_read(regs[word>>5&31])
        else:pointer,modifier=u.reg_read(regs[30]),u.reg_read(A.UC_ARM64_REG_SP)
        value=arch.operation(pc,word,pointer,modifier)
        if op=='blraa':u.reg_write(regs[30],pc+4);u.reg_write(A.UC_ARM64_REG_PC,value)
        elif op=='retab':u.reg_write(A.UC_ARM64_REG_PC,value)
        else:u.reg_write(regs[word&31]if op=='pacia'else regs[30],value);u.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(u,kind,a,n,value,user):bus.pc=u.reg_read(A.UC_ARM64_REG_PC);u.mem_write(a,bus.read(a,n))
    def write(u,kind,a,n,value,user):bus.pc=u.reg_read(A.UC_ARM64_REG_PC);bus.write(a,(value&((1<<(8*n))-1)).to_bytes(n,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction);uc.hook_add(UC_HOOK_MEM_READ,read);uc.hook_add(UC_HOOK_MEM_WRITE,write)
    for reg,x in zip(regs,frame.x):uc.reg_write(reg,x)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp);uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for j in range(32):uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(frame.q[j]),'little'))
    uc.emu_start(frame.pc,0,count=100000)
    assert[uc.reg_read(r)for r in regs]==list(expected.x),[(j,hex(uc.reg_read(r)),hex(expected.x[j]))for j,r in enumerate(regs)if uc.reg_read(r)!=expected.x[j]]
    assert uc.reg_read(A.UC_ARM64_REG_PC)==expected.pc and uc.reg_read(A.UC_ARM64_REG_SP)==expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15==expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little')for j in range(32))==bytes(expected.q)
    assert other.memory==state.memory and prior.ordered_bytes(other.trace)==prior.ordered_bytes(state.trace)
    if expected.error:
        assert expected.error==1 and expected.pc==B+0x872E06C and expected.detail==B+0xAB4D000
        assert int.from_bytes(code[expected.pc],'little')==0xF9400108
    return count

def run(q,kernel=v.DEFAULT_KERNEL):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';abi=s.load_abi(artifacts)
    out=q/'sep-typed-zones-sort'
    if(out/'source.json').exists():source=json.loads((out/'source.json').read_text())
    else:out,source=build(q,kernel,artifacts)
    with gzip.open(q/'sep-typed-zones/zone-name-allocation-needs-thread.json.gz','rt')as f:saved=json.load(f)
    assert saved['check']['status']=='PASS'
    state=s.State(source=source,trace=saved['trace'])
    for b in saved['memory']:
        a=int(b['address'],16);state.memory.update((a+j,x)for j,x in enumerate(bytes.fromhex(b['data_hex'])))
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()}
    keys['IA']=tuple(int(x,16)for x in source['explicit_new_IA_key']['IA'])
    assert not any(STACK+j in state.memory for j in range(0x8000))
    state.memory.update((STACK+j,0xCC)for j in range(0x8000));state.memory.update((SKIP+j,0xCC)for j in range(64))
    for d in source['declarations']:
        a=int(d['address'],16);assert not any(a+j in state.memory for j in range(8))
        v.put(state,a,8,int(d['value'],16))
    for a in(FREQ,TOTAL):
        assert not any(a+j in state.memory for j in range(58))
        state.memory.update((a+j,0)for j in range(58))
    unchanged={a:x for a,x in state.memory.items()if not STACK<=a<STACK+0x8000 and not v.SCRATCH<=a<v.SCRATCH+40
               and not FREQ<=a<TOTAL+58 and not v.CAPACITY<=a<v.CAPACITY+8 and not SKIP<=a<SKIP+64}
    count=int.from_bytes(bytes(state.memory[v.COUNT+j]for j in range(8)),'little');assert count==5
    words=[w for f in source['functions']for w in f['words']];code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','pacia','autibsp','retab','blraa')}
    rows=[]
    def phase(name,mode,entry,stop):
        nonlocal state
        checkpoint=out/(name+'.json.gz')
        if checkpoint.exists():
            with gzip.open(checkpoint,'rt')as f:old=json.load(f)
            assert old['check']['status']=='PASS'
            state=s.State(source=source,trace=old['trace'])
            for b in old['memory']:
                a=int(b['address'],16);state.memory.update((a+j,x)for j,x in enumerate(bytes.fromhex(b['data_hex'])))
            rows.append(old['check']);return
        frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
        frame.pc=entry;frame.sp=SP;frame.x[30]=RETURN;frame.nzcv=9
        frame.x[0]=count if mode==0 else SKIP
        frame.x[1]=SKIP+12 if mode==2 else count
        C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
        bus=s.Bus(state);arch=Architecture(state,sites,keys)
        machine=abi.Native(bus,arch,frame,out/'map/map.so');machine.run(stop)
        assert frame.error==(1 if mode==2 else 0),s.snapshot(frame)
        n=original(initial,code,sites,frame,state,keys)
        result=readable(reference,mode,count,out/'sort.so')
        assert result['status']==(0 if mode==2 else 1)
        assert result['required']==(bus.required if frame.error else None)
        def persist(st):return{a:x for a,x in st.memory.items()if not STACK<=a<STACK+0x8000}
        def accesses(st):return[r for r in st.trace if not STACK<=r['address']<STACK+0x8000]
        assert persist(reference)==persist(state),'C RAM'
        assert accesses(reference)==accesses(state),('C ordered',next(((a,b)for a,b in zip(accesses(reference),accesses(state))if a!=b),None))
        assert all(state.memory[a]==x for a,x in unchanged.items()),'prior pending RAM'
        if mode==1:assert frame.x[0]==result['x0']==SKIP+12
        row=dict(status='PASS',name=name,new_original_instructions=n,stop=hex(frame.pc),required=bus.required,
            whole_Frame_RAM_ordered_accesses_equal=True,independent_C_persistent_RAM_ordered_accesses_equal=True,
            previous_pending_RAM_unchanged=True)
        rows.append(row)
        s.save(checkpoint,frame,state,dict(check=row,initial_frame=s.snapshot(initial[1]),
            LAB='own five-view finite population; separate fixed sort/iterator function ABIs',
            paused_metaclass_frame=saved['paused_metaclass_frame'],paused_zone_helper_frame=saved['frame'],
            software_LAB_keys={k:list(map(hex,p))for k,p in keys.items()}))
        (out/'checks.json').write_text(json.dumps(dict(status='RUNNING',paths=rows),indent=2)+'\n')
    phase('actual-sort-five-views',0,PREFIX,AFTER_SORT)
    phase('actual-iterator-frequency',1,ITER,RETURN)
    phase('create-zones-iterator-bounds-needs-guard',2,CREATE,RETURN)
    def val(a,n):return int.from_bytes(bytes(state.memory[a+j]for j in range(n)),'little')
    report=dict(status='PASS',paths=rows,new_bound_words=source['new_bound_words'],new_original_instructions=sum(x['new_original_instructions']for x in rows),
        sorted_views=[hex(val(v.SCRATCH+8*j,8))for j in range(5)],skip_list=[val(SKIP+2*j,2)for j in range(6)],
        frequency=[dict(index=j,unique=val(FREQ+2*j,2),extra_types=val(TOTAL+2*j,2))for j in range(29)if val(FREQ+2*j,2)],
        full_BootKC_population=False,old_inputs_reexecuted=False,zone_budget_or_creation_completed=False)
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
