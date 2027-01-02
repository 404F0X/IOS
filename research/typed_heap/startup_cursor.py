"""Complete target startup record sort and real initial cursor consumption.

The initial cursor is the target's real format8 C pointer declaration. The
bootstrap contains no initial cursor STR; dispatcher8730cf8 advances it only
after a callback returns. Record order is always produced by target qsort.
"""
import argparse,ast,collections,copy,ctypes as C,gzip,json,re,struct,subprocess,textwrap,types
from pathlib import Path
import permanent_zone_init as prior
import thread_inventory as thread
import policy_startup as policy
from locate import macho
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc
v,s,B=prior.v,prior.s,prior.B
PARENT='typed-thread-inventory/thread-publication.json.gz'
ENTRY,DISPATCH=B+0x8730bb0,B+0x8730c94
TABLE,LIMIT,CURSOR=B+0xac6f258,B+0xac7f728,B+0xac15b18
PHASE,LOGGED=B+0x7a92e04,B+0xabc8120
STACK,SP,RETURN=0x840000,0x847f00,0x7fff9000

class State(prior.State):
    def load(self,address,width,pc):
        if(address,width,pc)==(CURSOR,8,B+0x8730cb4)and not any(address+j in self.memory for j in range(8)):
            decl=self.source['cursor_declaration'];fixup=decl['format8']
            assert not fixup['auth']and fixup['target']==TABLE
            # Loader interpretation of this real static pointer declaration,
            # not a substitute store or a supplied runtime dispatch cursor.
            value=fixup['target'];self.memory.update((address+j,x)for j,x in enumerate(value.to_bytes(8,'little')))
            self.trace.append(dict(op='load',pc=pc,address=address,width=8,value=value,
                source='actual first-bootstrap C pointer declaration, unauthenticated format8 initializer'))
            return value
        return super().load(address,width,pc)

def oracle_engine(*args,**kwargs):
    engine=Uc(*args,**kwargs);native_map=engine.mem_map;mapped=set()
    def pages(address,size,*args,**kwargs):
        for page in set(range(address,address+size,4096))|{PHASE&~4095}:
            if page not in mapped:native_map(page,4096,*args,**kwargs);mapped.add(page)
    engine.mem_map=pages;return engine

def build(q,kernel,artifacts,out):
    raw,outer,image,fixups=v.image_binding(kernel)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    script=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(script))
        if isinstance(n,ast.For)and isinstance(n.target,ast.Name)and n.target.id=='i'
        and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop))
    # Reuse research/xnu_bootstrap/build.py's already established exact ROR.
    translator=translator.replace("if i.mnemonic in ('ldp','ldnp')",
        "if i.mnemonic=='ror':\n                    assert i.op_str=='x10, x10, #3'\n                    code='a=s->x[10];s->x[10]=(a>>3)|(a<<61);'\n                elif i.mnemonic in ('ldp','ldnp')",1)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    functions=[];cases=[]
    for name,a,z in[('kernel_startup_bootstrap',ENTRY,DISPATCH),
        ('kernel_startup_initialize_upto',DISPATCH,B+0x8730d20),
        ('startup_entry_cmp',B+0x8730f10,B+0x8730f4c),
        ('kernel_startup_log',*thread.function_bounds(raw,outer,B+0x805340c))]:
        data=bytes(image.raw_byte(a+j)for j in range(z-a))
        ctx=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),ctx);assert not ctx['unsupported'],ctx['unsupported']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=ctx['words']));cases+=ctx['cases']
    shared=q/'typed-policy-startup/map';old=json.loads((shared/'source-receipt.json').read_text())
    qsort=next(f for f in old['functions']if f.get('name')=='qsort_complete')
    wanted={int(w[0],16)for w in qsort['words']}
    for line in(shared/'lifted.inc').read_text().splitlines():
        m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
        if m and int(m[1],16)in wanted:cases.append(line)
    functions.append(qsort)
    cursor=fixups[CURSOR];assert not cursor['auth']and cursor['target']==TABLE
    ke=next(e for e in outer['entries']if e['id']=='com.apple.kernel');km=macho(raw,ke['file_offset'])
    logsec=next(x for x in km['sections']if x['va']<=LOGGED<LOGGED+4<=x['va']+x['size'])
    assert logsec['zero_fill']and bytes(image.raw_byte(LOGGED+j)for j in range(4))==bytes(4)
    source=dict(parent=PARENT,functions=functions,table=dict(address=hex(TABLE),end=hex(LIMIT),count=(LIMIT-TABLE)//24,width=24),
        cursor_declaration=dict(address=hex(CURSOR),raw=bytes(image.raw_byte(CURSOR+j)for j in range(8)).hex(),format8=cursor,
            public_source='startup.c:213 startup_entry_cur = startup_entries',native_advance_writer=hex(B+0x8730cf8)),
        logged_initializer=dict(address=hex(LOGGED),value=0,section=logsec['name'],source='startup.c kernel_startup_log first-log C static initializer'),
        component_ABI='new complete-table cold bootstrap function call on own thread-publication ancestor',
        qsort_code_reused=str(shared),other_Bus_RAM_imported=False,public_sources=['osfmk/kern/startup.c:213-215','osfmk/kern/startup.c:245-286','osfmk/kern/startup.c:348-419'])
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    (directory/'map.h').write_bytes((r77/'map.h').read_bytes())
    (directory/'map.c').write_text((r77/'map.c').read_text().replace('step==100000','step==5000000'))
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'reference.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    # Known old205 checks saved summaries, not a serialized Bus/architecture.
    candidates=[Path(__file__).parents[2]/'runs/xnu-sk-bootstrap',artifacts/'runs/xnu-sk-bootstrap',
        Path(__file__).parents[2]/'runs/xnu-tunable-tail',artifacts/'runs/xnu-tunable-tail']
    prior_files=[str(p)for d in candidates if d.exists()for p in d.iterdir()if p.is_file()]
    (out/'prior-checkpoint-search.json').write_text(json.dumps(dict(known_old_inputs=prior_files,
        old205_source='research/xnu_sk_bootstrap/check.py writes checks.json summary only; no serialized RAM/architecture',
        reusable_full_startup_checkpoint_found=False,new_input=PARENT),indent=2)+'\n')
    return source,image,fixups

def persistent(st):return{a:x for a,x in st.memory.items()if not STACK<=a<STACK+0x8000}
def accesses(st):return policy.check.ordered_bytes(r for r in st.trace if not STACK<=r['address']<STACK+0x8000)

def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'typed-startup-cursor';out.mkdir(exist_ok=True)
    assert not(out/'checks.json').exists(),'new full startup input already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';source,image,fixups=build(q,kernel,artifacts,out)
    abi=s.load_abi(artifacts);saved,restored,ancestor=policy.restore(q/PARENT,source,abi)
    state=State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
    State.output_extents=((PHASE,PHASE+4),)
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()}
    registers={k:int(x,16)for k,x in saved['registers'].items()}
    assert int.from_bytes(bytes(state.memory[thread.THREAD+0x1a8+j]for j in range(4)),'little')==0
    assert not any(TABLE+j in state.memory for j in range(LIMIT-TABLE))
    assert not any(CURSOR+j in state.memory for j in range(8))
    assert not any(LOGGED+j in state.memory for j in range(4))
    assert not any(STACK+j in state.memory for j in range(0x8000))
    state.memory.update((STACK+j,0xcc)for j in range(0x8000))
    # Target compiler declarations + actual format8 rebases/software IA for
    # this recipient Bus. No already-sorted order or cursor value is installed.
    data=bytearray(image.raw_byte(TABLE+j)for j in range(LIMIT-TABLE));relocations=[]
    for field in sorted(a for a in fixups if TABLE<=a<LIMIT):
        f=fixups[field];value=f['target']
        if f['auth']:
            assert(f['key'],f['addrdiv'],f['diversity'])==(0,0,0x2abe)
            value=s.qarma.sign_canonical48(value,f['diversity'],*keys['IA'],algorithm='qarma5',version='base')
        data[field-TABLE:field-TABLE+8]=value.to_bytes(8,'little')
        relocations.append(dict(field=hex(field),format8=f,materialized=hex(value)))
    state.memory.update((TABLE+j,x)for j,x in enumerate(data))
    (out/'input-table.bin').write_bytes(data)
    with gzip.open(out/'table-format8.json.gz','wt')as stream:json.dump(relocations,stream,separators=(',',':'))
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.pc=ENTRY;frame.sp=SP;frame.x[30]=RETURN;frame.nzcv=9;C.memset(C.addressof(frame.q),0xbc,C.sizeof(frame.q))
    words=[w for f in source['functions']for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words
        if w[2]in('pacibsp','retab','autibsp','pacia','blraa','mrs','wfe')}
    rawscope=dict(policy.original.__globals__,s=types.SimpleNamespace(Bus=prior.SerialBus),Uc=oracle_engine,
        Architecture=lambda st,si,ke:prior.Architecture(st,si,ke,registers))
    # This complete population requires only a larger software execution cap.
    import inspect
    rawsource=inspect.getsource(policy.original).replace('count=1000000','count=5000000')
    exec(compile(rawsource,__file__+':raw-word-checker','exec'),rawscope);rawcheck=rawscope['original']
    def phase(name,boundary):
        nonlocal state,frame
        checkpoint=out/(name+'.json.gz')
        if checkpoint.exists():
            result,restored,frame=policy.restore(checkpoint,source,abi);assert result['check']['status']=='PASS'
            state=State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source);return result['check']
        frame.error=frame.detail=0
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)))
        arch=prior.Architecture(state,sites,keys,registers)
        target_checkpoint=out/(name+'-target.json.gz')
        if target_checkpoint.exists():
            executed,restored,frame=policy.restore(target_checkpoint,source,abi)
            assert executed['check']['status']=='TARGET_EXECUTED'
            state=State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
            bus=prior.SerialBus(state);bus.required=executed['required']
        else:
            bus=prior.SerialBus(state)
            abi.Native(bus,arch,frame,out/'map/map.so').run(boundary)
            s.save(target_checkpoint,frame,state,dict(check=dict(status='TARGET_EXECUTED'),required=bus.required or arch.required,
                initial_frame=s.snapshot(initial[1]),software_LAB_keys=saved['software_LAB_keys'],registers=saved['registers']))
        n=rawcheck(initial,code,sites,frame,state,keys)
        result=dict(name=name,status='PASS',new_original_instructions=n,stop=hex(frame.pc),error=int(frame.error),required=bus.required or arch.required,
            full_Frame_RAM_ordered_byte_accesses_equal=True,old_inputs_reexecuted=False)
        s.save(checkpoint,frame,state,dict(check=result,software_LAB_keys=saved['software_LAB_keys'],registers=saved['registers'],
            publications=saved['publications'],paused_policy_frame=saved['paused_policy_frame'],output_extents=[dict(address=hex(PHASE),end=hex(PHASE+4))],
            LAB=source['component_ABI']))
        (out/(name+'-checks.json')).write_text(json.dumps(result,indent=2)+'\n');return result
    sorted_check=phase('complete-sort',DISPATCH)
    assert frame.error==0 and frame.pc==DISPATCH and frame.x[0]==3
    actual=bytes(state.memory[TABLE+j]for j in range(LIMIT-TABLE))
    lib=C.CDLL(str(out/'reference.so'));lib.startup_reference_sort.argtypes=[C.c_void_p,s.U]
    reference=C.create_string_buffer(bytes(data));lib.startup_reference_sort(reference,source['table']['count'])
    expected=reference.raw[:len(data)]
    records=lambda b:[b[j:j+24]for j in range(0,len(b),24)]
    assert[struct.unpack_from('<II',r)for r in records(actual)]==[struct.unpack_from('<II',r)for r in records(expected)]
    assert collections.Counter(records(actual))==collections.Counter(records(bytes(data)))
    (out/'sorted-table.bin').write_bytes(actual)
    sort_report=dict(status='PASS',records=len(actual)//24,independent_public_C_all_sorted_keys_equal=True,
        complete_24byte_record_multiset_preserved=True,equal_key_order='unspecified by public comparator; raw-word oracle compares actual order exactly',
        subsystem_counts=dict(collections.Counter(str(struct.unpack_from('<I',r)[0])for r in records(actual))),
        initial_cursor_source=source['cursor_declaration'],native_cursor_advance_executed=False)
    (out/'inventory.json').write_text(json.dumps(sort_report,indent=2)+'\n')
    # Leave first-log runtime declaration for root's startup_log_runtime API.
    before=copy.deepcopy(state)
    dispatch_check=phase('first-dispatch',RETURN)
    assert frame.error==1 and frame.pc==B+0x8053434,(s.snapshot(frame),dispatch_check)
    failures=[];exceptions=[]
    @s.READ
    def read(ctx,pc,a,n,result):
        try:result[0]=before.load(a,n,pc);return 1
        except s.NeedInput as ex:failures.append(ex.detail);return 0
        except BaseException as ex:exceptions.append(ex);return 0
    @s.WRITE
    def write(ctx,pc,a,n,value):
        try:before.store(a,n,value,pc);return 1
        except BaseException as ex:exceptions.append(ex);return 0
    lib.startup_dispatch_first_log.argtypes=[C.POINTER(v.Environment),s.U]
    env=v.Environment(None,read,write);assert lib.startup_dispatch_first_log(C.byref(env),3)==0
    if exceptions:raise exceptions[0]
    assert failures==[dispatch_check['required']]
    assert persistent(before)==persistent(state)and accesses(before)==accesses(state)
    report=dict(status='PASS',phases=[sorted_check,dispatch_check],new_original_instructions=sum(x['new_original_instructions']for x in(sorted_check,dispatch_check)),
        complete_records_sorted=sort_report['records'],actual_cursor_loaded=hex(frame.x[22]),native_cursor_advance_executed=False,
        independent_C_sort_and_dispatch_equal=True,stop=hex(frame.pc),required=dispatch_check['required'],
        first_callback_invoked=False,old205_or_628_or_thread_inputs_reexecuted=False,other_Bus_RAM_imported=False,
        bootstrap_initial_cursor_source='actual loader format8 C declaration; bootstrap performs no initial cursor STR')
    s.save(out/'checkpoint.json.gz',frame,state,dict(check=report,software_LAB_keys=saved['software_LAB_keys'],registers=saved['registers'],
        publications=saved['publications'],paused_policy_frame=saved['paused_policy_frame'],output_extents=[dict(address=hex(PHASE),end=hex(PHASE+4))],
        startup_cursor=dict(table=source['table'],declaration=source['cursor_declaration'],
            actual_loaded=hex(frame.x[22]),native_advance_executed=False,
            first_log_lifecycle='COLD_STARTUP_BEFORE_FIRST_KERNEL_STARTUP_LOG'),
        LAB=source['component_ABI']))
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
