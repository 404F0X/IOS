"""New 9A97C function ABIs: original words/serial CAS, then independent C."""
from __future__ import annotations
import argparse,ast,ctypes as C,inspect,json,subprocess,textwrap
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as A
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus
import resource_pool as pool

BASE=0x600000;STACK=0x700000;SP=STACK+0xf00;RETURN=0x800000
RANGES=((0x9a97c,0x9aa10),(0xa57b0,0xa57c4),(0xa5368,0xa5380))
FIELDS='value stop missing width object observed desired reads writes cas_attempts daif'.split()
class Result(C.Structure):
    _fields_=[(name,U)for name in FIELDS]+[(name,C.c_uint)for name in('status','returned','observed_valid','cas_stored')]


def serial_cas(bus):
    """Reuse resource_pool.oracle's actual shared single-PE CAS hook body."""
    strings=[node.value for node in ast.walk(ast.parse(inspect.getsource(pool.oracle)))
             if isinstance(node,ast.Constant)and isinstance(node.value,str)
             and 'if pc in cas_words:'in node.value]
    assert len(strings)==1
    parsed=ast.parse(textwrap.dedent(strings[0]))
    block=next(node for node in parsed.body if isinstance(node,ast.If)
               and isinstance(node.test,ast.Compare)and isinstance(node.test.comparators[0],ast.Name)
               and node.test.comparators[0].id=='cas_words')
    function=ast.FunctionDef(name='execute',args=ast.arguments(posonlyargs=[],args=[ast.arg(arg='machine'),ast.arg(arg='pc')],
        kwonlyargs=[],kw_defaults=[],defaults=[]),body=block.body,decorator_list=[])
    tree=ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[]))
    namespace=dict(bus=bus,A=A,cas_words={0x9a99c:0xc8a87c09})
    exec(compile(tree,__file__+':existing-serial-CAS','exec'),namespace)
    return namespace['execute']


def produce(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'original-targets.json').exists(),'saved targets exist; use --cached'
    raw=args.payload.read_bytes();image=pool.macho(raw)
    words={pc:pool.read_va(raw,image['segments'],pc,4)for a,b in RANGES for pc in range(a,b,4)}
    assert words[0x9a99c].hex()=='097ca8c8'
    fixtures=[dict(name='state-'+str(value),old=value,read=True,write=True)for value in(0,1,2,3,4,0x123400)]
    fixtures += [dict(name='missing-CAS-read',old=0,read=False,write=True),
                 dict(name='missing-CAS-write',old=0,read=True,write=False)]
    pool.write(args.output/'experiment.json',dict(
        hypothesis='9A97C performs real CAS(0,1), returns20001 for old0..3 and reaches scheduler-lock call for pointer-bearing old states',
        function_ABI='explicit serialized single PE, software object/stack, no concurrent writes; current DAIF explicit3c0',
        parent_guest_instructions=0,old_inputs_replayed=0,fixtures=fixtures,
        words=[[hex(pc),word.hex()]for pc,word in words.items()],
        CAS_semantics='actual shared resource_pool.oracle serial CAS body, not a return-value service'))
    targets=[]
    for fixture in fixtures:
        machine=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        machine.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        for page in sorted({pc&~0xfff for pc in words}|{BASE,STACK}):machine.mem_map(page,0x1000)
        for pc,word in words.items():machine.mem_write(pc,word)
        machine.mem_write(BASE,fixture['old'].to_bytes(8,'little'))
        initial=[0x1000+reg for reg in range(31)];initial[0]=BASE;initial[30]=RETURN
        for reg,value in enumerate(initial):machine.reg_write(getattr(A,'UC_ARM64_REG_X'+str(reg)),value)
        machine.reg_write(A.UC_ARM64_REG_PSTATE,0x3c4);machine.reg_write(A.UC_ARM64_REG_SP,SP)
        events=[];pcs=[];missing={}
        class Memory:
            pc=0
            def read(self,address,width):
                if not fixture['read']:raise KeyError(('r',address,width))
                data=bytes(machine.mem_read(address,width));events.append(['r',self.pc,address,width,int.from_bytes(data,'little')]);return data
            def write(self,address,data):
                if not fixture['write']:raise KeyError(('w',address,len(data)))
                events.append(['w',self.pc,address,len(data),int.from_bytes(data,'little')])
        execute_cas=serial_cas(Memory())
        def instruction(uc,pc,size,_):
            if pc==0x9a9bc:uc.emu_stop();return
            pcs.append(pc)
            if pc==0x9a99c:
                try:execute_cas(uc,pc)
                except KeyError as exc:
                    operation,address,width=exc.args[0]
                    missing.update(operation=operation,address=address,width=width);uc.emu_stop()
        machine.hook_add(UC_HOOK_CODE,instruction)
        machine.emu_start(0x9a97c,RETURN,count=100)
        pc=machine.reg_read(A.UC_ARM64_REG_PC)
        registers=[machine.reg_read(getattr(A,'UC_ARM64_REG_X'+str(reg)))for reg in range(31)]
        returned=pc==RETURN
        if returned:
            assert registers[19:30]==initial[19:30]
            assert machine.reg_read(A.UC_ARM64_REG_SP)==SP
        targets.append(dict(fixture=fixture,pc=pc,returned=returned,registers=registers,
            SP=machine.reg_read(A.UC_ARM64_REG_SP),DAIF=machine.reg_read(A.UC_ARM64_REG_PSTATE)&0x3c0,
            events=events,pcs=pcs,missing=missing,object=bytes(machine.mem_read(BASE,8)).hex()))
    pool.write(args.output/'original-targets.json',targets)


def compare(args):
    targets=pool.read(args.output/'original-targets.json')
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_sync.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    library=C.CDLL(str((args.output/'reference.so').resolve()))
    library.runtime_sync_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
    outputs=[]
    for target in targets:
        fixture=target['fixture'];data=bytearray(fixture['old'].to_bytes(8,'little'));events=[];errors=[]
        @Read
        def read(_,pc,address,width,value):
            if not fixture['read']:return 0
            if(address,width)!=(BASE,8):errors.append(['r',pc,address,width]);return 0
            value[0]=int.from_bytes(data,'little');events.append(['r',pc,address,width,value[0]]);return 1
        @Write
        def write(_,pc,address,width,value):
            if not fixture['write']:return 0
            if(address,width)!=(BASE,8):errors.append(['w',pc,address,width]);return 0
            data[:]=value.to_bytes(8,'little');events.append(['w',pc,address,width,value]);return 1
        @Action
        def action(*parameters):errors.append('unexpected architecture action');return 0
        bus=Bus(None,read,read,write,action);result=Result()
        status=library.runtime_sync_reference(C.byref(bus),BASE,RETURN,0x3c0,1,C.byref(result))
        output={name:getattr(result,name)for name,_ in Result._fields_}
        outputs.append(dict(name=fixture['name'],status=status,result=output,events=events,object=data.hex()))
        pool.write(args.output/('C-'+fixture['name']+'.json'),outputs[-1])
        assert not errors and result.stop==target['pc']and events==target['events']and data.hex()==target['object'],fixture['name']
        assert result.returned==target['returned']and result.daif==target['DAIF']
        if result.returned:assert result.value==target['registers'][0]==0x20001
        if target['missing']:
            assert result.missing==target['missing']['address']and result.width==target['missing']['width']
            assert status=={'r':1,'w':2}[target['missing']['operation']]
        elif not result.returned:assert status==4 and result.stop==0x9a9bc
    report=dict(status='PASS_NEW_SYNC_FAST_PATH_AND_STRICT_BOUNDARIES',cases=len(targets),
        new_original_instructions=sum(len(target['pcs'])for target in targets),
        complete_function_fast_cases=4,contended_strict_cases=2,missing_access_cases=2,
        CAS_read_and_conditional_store_equal=True,callee_saved_GPRs_and_stack_restored=True,
        ordered_nonstack_accesses_and_object_equal=True,architecture_actions=0,
        original_targets_saved_before_C=True,parent_guest_instructions=0,old_inputs_replayed=0)
    pool.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


def same_reset(args):
    """Compare only the newly saved original function prefix; guest count0."""
    from mmu_runtime_callbacks_check import Memory,load,fetch
    from mmu_runtime_device_mapper_check import snapshot
    target=load(args.same_reset);source=load(args.same_reset.parent/'source.json')
    start=target['initial_frame'];assert int(start['pc'],16)==0x9a97c
    receiver=int(start['x'][0],16);ret=int(start['x'][30],16)
    end=next(i for i,row in enumerate(target['accesses'])if fetch(row)and row[1]==ret)
    raw=args.payload.read_bytes();memory=Memory(target,source,raw);expected=Memory(target,source,raw)
    rows=[row for row in target['accesses'][:end]if not fetch(row)and not memory.stack(row[2])]
    assert all(row[1]==0x9a99c and row[2:4]==[receiver,8]for row in rows)
    for row in rows:
        if row[0]=='w':expected.write(row[2],bytes.fromhex(row[4]))
    observed=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            observed.append(['r',pc,address,width,data.hex()]);return 1
        except Exception as exc:errors.append(['read',str(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');memory.write(address,data)
            observed.append(['w',pc,address,width,data.hex()]);return 1
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(*unused):errors.append('unexpected architecture action');return 0
    library=C.CDLL(str((args.output/'reference.so').resolve()))
    library.runtime_sync_reference.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,C.POINTER(Result)]
    bank=target['initial_architecture'];daif=bank['values'].get('daif',bank['inputs'].get('daif'))
    assert type(daif)is int
    bus=Bus(None,read,read,write,action);result=Result()
    status=library.runtime_sync_reference(C.byref(bus),receiver,ret,daif,1,C.byref(result))
    output=dict(status=status,result={name:getattr(result,name)for name,_ in Result._fields_},
        errors=errors,accesses=observed,ram=snapshot(memory),parent_guest_instructions=0,
        original_target=str(args.same_reset),return_boundary=hex(ret),new_guest_instructions=0)
    pool.write(args.output/'same-reset-C.json.gz',output)
    assert not errors and status==0 and result.returned and result.stop==ret
    assert observed==rows,('actual CAS access sequence',observed,rows)
    assert [(a,bytes(b))for a,b in memory.blocks]==[(a,bytes(b))for a,b in expected.blocks]
    report=dict(status='PASS_CACHED_SAME_RESET_SYNC_CAS',receiver=hex(receiver),return_pc=hex(ret),
        C_return_value=hex(result.value),observed_state=result.observed,stored_state=result.cas_stored,
        complete_nonstack_RAM_equal=True,RAM_backing_bytes=sum(len(b)for _,b in memory.blocks),ordered_nonstack_accesses_equal=True,
        original_target=str(args.same_reset),new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,
        scope='actual9A97C entry through observed98238 return fetch; stack/CPU checked by root original oracle')
    pool.write(args.output/'same-reset-checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--output',type=Path,default=Path('../../ane-mmu-runtime-sync'))
    parser.add_argument('--cached',action='store_true',help='compare saved new function targets without original-word replay')
    parser.add_argument('--same-reset',type=Path,help='consume saved target beginning9A97C; use the compiled C and no guest')
    arguments=parser.parse_args()
    if arguments.same_reset:same_reset(arguments)
    else:
        if not arguments.cached:produce(arguments)
        compare(arguments)
