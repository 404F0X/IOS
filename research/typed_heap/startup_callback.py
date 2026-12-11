"""Natural first startup callbacks after the existing, completed first log."""
import argparse,ast,copy,ctypes as C,json,re,struct,subprocess,textwrap,types
from pathlib import Path
import permanent_zone_init as prior
import policy_startup as policy
import startup_log_runtime as log
import thread_inventory as thread
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from unicorn import Uc
v,s,B=prior.v,prior.s,prior.B
PARENT='typed-startup-log-runtime/explicit-software-timer-log-return.json.gz'
ENTRY,ADVANCED=B+0x8730ce8,B+0x8730cfc
CURSOR,TABLE=B+0xac15b18,B+0xac6f258
STACK,STACK_END=0x840000,0x848000

def public_reference(q,artifacts,out):
    root=artifacts/'sources/xnu-xnu-10063.141.1'
    startup=(root/'osfmk/kern/startup.c').read_text()
    text='''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#undef __x86_64__
#define __arm64__ 1
static char *command_line;
char *PE_boot_args(void){return command_line;}
int IODTGetDefault(const char*k,void*p,unsigned n){(void)k;(void)p;(void)n;abort();}
#include "BOOTARGS"
struct startup_tunable_spec {const char *name;void *var_addr;uint32_t var_len;bool var_is_bool,var_is_str;};
CALLBACK
int public_empty_callback(const char *name,unsigned length,int is_bool,int is_str){
 unsigned char value[64],before[64];memset(value,0xa5,sizeof(value));memcpy(before,value,sizeof(value));
 assert(length<=sizeof(value));
 struct startup_tunable_spec spec={name,value,length,is_bool,is_str};
 command_line="";kernel_startup_tunable_init(&spec);
 return memcmp(value,before,sizeof(value))==0;
}
'''.replace('BOOTARGS',str(root/'pexpert/gen/bootargs.c')).replace('CALLBACK',policy.function_text(startup,'kernel_startup_tunable_init'))
    (out/'public-reference.c').write_text(startup[:startup.index('*/')+2]+'\n'+text)
    subprocess.run(['cc','-shared','-fPIC','-O1','-Wall','-Wextra','-I'+str(q/'typed-policy-startup/include'),
        '-o',str(out/'public-reference.so'),str(out/'public-reference.c')],check=True)

def build(q,kernel,artifacts,out):
    raw,outer,image,fixups=v.image_binding(kernel)
    shared=q/'typed-policy-startup/map';receipt=json.loads((shared/'source-receipt.json').read_text())
    names={'kernel_startup_tunable_init','PE_parse_boot_argn_internal'}
    functions=[f for f in receipt['functions']if f['name']in names]
    assert len(functions)==2
    # Reuse code bindings only; all RAM comes from this exact parent checkpoint.
    base=q/'typed-startup-log-runtime/combined-map'
    inherited=json.loads((base/'source-receipt.json').read_text())['functions']
    functions+=inherited
    lines={}
    wanted={int(w[0],16)for f in functions for w in f['words']}
    for directory in [base,shared]:
        for line in(directory/'lifted.inc').read_text().splitlines():
            m=re.match(r'case (0x[0-9a-f]+)ULL:',line)
            if m and int(m[1],16)in wanted:lines[int(m[1],16)]=line
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',"elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    ns=dict(vars(v));exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    script=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop));cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    for name,address in [('kernel_startup_tunable_dt_init',B+0x8730d20),('SecureDTLookupEntry',B+0x8700a50)]:
        a,z=thread.function_bounds(raw,outer,address);data=bytes(image.raw_byte(a+j)for j in range(z-a))
        ctx=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),ctx);assert not ctx['unsupported'],ctx['unsupported']
        for line in ctx['cases']:lines[int(re.match(r'case (0x[0-9a-f]+)ULL:',line)[1],16)]=line
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=ctx['words']))
    table=(q/'typed-startup-cursor/sorted-table.bin').read_bytes();constants=[];specs=[]
    for index in range(len(table)//24):
        subsystem,rank,func,spec=struct.unpack_from('<IIQQ',table,index*24)
        canonical=(func&((1<<48)-1))|0xffff000000000000
        if canonical not in (B+0x8730e98,B+0x8730d20):continue
        width=24 if canonical==B+0x8730e98 else 48
        data=bytearray(image.raw_byte(spec+j)for j in range(width));relocations=[]
        for address in sorted(a for a in fixups if spec<=a<spec+width):
            f=fixups[address];assert not f['auth']
            data[address-spec:address-spec+8]=f['target'].to_bytes(8,'little')
            relocations.append(dict(field=hex(address),format8=f))
        constants.append(dict(address=hex(spec),data=data.hex(),role='actual target compiler startup spec with format8 rebases'))
        specs.append(dict(index=index,subsystem=subsystem,rank=rank,callback=hex(canonical),spec=hex(spec),width=width,relocations=relocations))
    firstspec=struct.unpack_from('<Q',table,16)[0];first=next(row for row in constants if int(row['address'],16)==firstspec)
    data=bytes.fromhex(first['data']);nameptr,varptr=struct.unpack_from('<QQ',data)
    name=bytearray();j=0
    while image.raw_byte(nameptr+j):name.append(image.raw_byte(nameptr+j));j+=1
    constants.append(dict(address=hex(nameptr),data=(name+b'\0').hex(),role='actual first spec name'))
    source=dict(parent=PARENT,functions=functions,constant_ranges=constants,specs=specs,
        first=dict(record=hex(TABLE),spec=hex(firstspec),name=name.decode(),variable=hex(varptr),width=struct.unpack_from('<I',data,16)[0],is_bool=data[20],is_str=data[21]),
        public_sources=['osfmk/kern/startup.c:288-345','pexpert/gen/bootargs.c','pexpert/gen/device_tree.c'],
        runtime_variable_initializers_admitted=False,other_Bus_RAM_imported=False)
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(lines[pc]for pc in sorted(lines))+'\n')
    for name in ('map.h','map.c'):(directory/name).write_bytes((r77/name).read_bytes())
    (directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n');(out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'readable.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    public_reference(q,artifacts,out)
    return source

def persistent(state):return {a:x for a,x in state.memory.items()if not STACK<=a<STACK_END}
def accesses(state):return policy.check.ordered_bytes(r for r in state.trace if not STACK<=r['address']<STACK_END)

def restore_checkpoint(q,path=None):
    """Restore this same Bus, compiler-only provider and untouched pending frames."""
    out=q/'typed-startup-callback'
    source=json.loads((out/'source.json').read_text())
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    abi=s.load_abi(artifacts);saved,restored,frame=policy.restore(path or out/'checkpoint.json.gz',source,abi)
    state=log.State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source)
    state.output_extents=tuple((int(r['address'],16),int(r['end'],16))for r in saved['output_extents'])
    return saved,state,frame,abi

def readable(before,method,args,out):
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
    env=v.Environment(None,read,write);lib=C.CDLL(str(out/'readable.so'));fn=getattr(lib,method)
    fn.argtypes=[C.POINTER(v.Environment)]+[s.U]*len(args);status=fn(C.byref(env),*args)
    if exceptions:raise exceptions[0]
    return status,failures

def run(q,checkpoint=None,kernel=v.DEFAULT_KERNEL):
    out=q/'typed-startup-callback';out.mkdir(exist_ok=True)
    assert not(out/'checks.json').exists(),'new callback input already saved'
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';source=build(q,kernel,artifacts,out)
    parent=checkpoint or q/PARENT;abi=s.load_abi(artifacts)
    saved,restored,frame=policy.restore(parent,source,abi);assert frame.pc==ENTRY and frame.error==0 and frame.x[19]==3
    inherited_source=json.loads((q/'typed-startup-log-runtime/source.json').read_text())
    source['constant_ranges']+=inherited_source['constant_ranges']
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    state=log.State(memory=restored.memory,proofs=restored.proofs,trace=[],source=source)
    state.output_extents=tuple((int(r['address'],16),int(r['end'],16))for r in saved['output_extents'])
    keys={k:tuple(int(x,16)for x in p)for k,p in saved['software_LAB_keys'].items()};registers={k:int(x,16)for k,x in saved['registers'].items()}
    words=[w for f in source['functions']for w in f['words']];code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','retab','autibsp','pacia','blraa','mrs','wfe')}
    def oracle_engine(*args,**kwargs):
        engine=Uc(*args,**kwargs);native_map=engine.mem_map;mapped=set()
        constants={page for row in source['constant_ranges']for page in range(int(row['address'],16)&~4095,
            (int(row['address'],16)+len(bytes.fromhex(row['data']))+4095)&~4095,4096)}
        def pages(address,size,*args,**kwargs):
            for page in set(range(address,address+size,4096))|constants:
                if page not in mapped:native_map(page,4096,*args,**kwargs);mapped.add(page)
        engine.mem_map=pages;return engine
    scope=dict(policy.original.__globals__,s=types.SimpleNamespace(Bus=prior.SerialBus),Uc=oracle_engine,
        Architecture=lambda st,si,ke:log.Architecture(st,si,ke,registers))
    rawcheck=types.FunctionType(policy.original.__code__,scope)
    inherited={k:x for k,x in saved.items()if k not in('frame','memory','proofs','trace','check','initial_frame','parent_checkpoint','parent_trace_records')}
    inherited['software_timer_ancestry']=dict(parent=str(parent),counter_reads=saved['check']['counter_reads'],hardware_counter_native=False)
    inherited['parent_checkpoint']=str(parent);inherited['parent_trace_records']=len(saved['trace'])
    rows=[]
    def phase(name,boundary,c_method,c_args):
        nonlocal frame,state
        complete=out/(name+'.json.gz')
        if complete.exists():
            result,restored,frame=policy.restore(complete,source,abi);assert result['check']['status']=='PASS'
            extents=state.output_extents
            state=log.State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source);state.output_extents=extents
            rows.append(result['check']);return result['check']
        initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
        frame.error=frame.detail=0;bus=prior.SerialBus(state);arch=log.Architecture(state,sites,keys,registers)
        path=out/(name+'-target.json.gz')
        if path.exists():
            target,restored,frame=policy.restore(path,source,abi)
            state=log.State(memory=restored.memory,proofs=restored.proofs,trace=restored.trace,source=source);state.output_extents=initial[0].output_extents
            required=target['check']['required']
        else:
            abi.Native(bus,arch,frame,out/'map/map.so').run(boundary);required=bus.required or arch.required
            s.save(path,frame,state,dict(inherited,check=dict(status='TARGET_EXECUTED',required=required),initial_frame=s.snapshot(initial[1])))
        count=rawcheck(initial,code,sites,frame,state,keys)
        status,failures=readable(reference,c_method,c_args,out)
        assert failures==([]if required is None else[required]),(status,failures,required)
        assert status==(1 if required is None else 0),(status,required)
        assert persistent(reference)==persistent(state)
        assert accesses(reference)==accesses(state)
        report=dict(name=name,status='PASS',new_original_instructions=count,stop=hex(frame.pc),error=int(frame.error),required=required,
            full_Frame_RAM_ordered_byte_accesses_equal=True,independent_readable_C_persistent_RAM_accesses_equal=True)
        s.save(out/(name+'.json.gz'),frame,state,dict(inherited,check=report));rows.append(report)
        return report
    record=frame.x[22]
    first=phase('first-callback-and-real-advance',ADVANCED,'startup_first_callback',[record])
    assert not frame.error and frame.pc==ADVANCED and frame.x[22]==record+24
    assert int.from_bytes(bytes(state.memory[CURSOR+j]for j in range(8)),'little')==record+24
    ref=C.CDLL(str(out/'public-reference.so'));ref.public_empty_callback.argtypes=[C.c_char_p,C.c_uint,C.c_int,C.c_int]
    f=source['first'];assert ref.public_empty_callback(f['name'].encode(),f['width'],f['is_bool'],f['is_str'])==1
    phase('natural-following-callbacks',0x7fff9000,'startup_following_callbacks',[frame.x[22],frame.x[19]])
    cursor=int.from_bytes(bytes(state.memory[CURSOR+j]for j in range(8)),'little')
    report=dict(status='PASS',phases=rows,new_original_instructions=sum(r['new_original_instructions']for r in rows),
        callback_returns=(cursor-TABLE)//24,actual_cursor=hex(cursor),actual_phase=int.from_bytes(bytes(state.memory[B+0x7a92e04+j]for j in range(4)),'little'),
        upto=3,first_callback=f,stop=hex(frame.pc),required=rows[-1]['required'],public_original_callback_and_bootargs_empty_result_equal=True,
        runtime_variable_initializers_admitted=False,other_Bus_RAM_imported=False,old_sort_or_log_inputs_reexecuted=False,
        software_timer_ancestry=inherited['software_timer_ancestry'])
    inherited['startup_cursor']=dict(saved['startup_cursor'],native_advance_executed=True,actual_loaded=hex(cursor),completed_callbacks=report['callback_returns'])
    s.save(out/'checkpoint.json.gz',frame,state,dict(inherited,check=report))
    (out/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path);parser.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL)
    run(**vars(parser.parse_args()))
