"""Independent C mapper versus cached original writes; no guest execution."""
from __future__ import annotations
import argparse,copy,ctypes as C,gzip,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_at import translate_s1e1r
from mmu_tlbi import Domain

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,C.POINTER(U))
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_uint,U)
Action=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint,U,U,C.POINTER(U))
class Bus(C.Structure):_fields_=[('opaque',C.c_void_p),('read',Read),('physical',Read),('write',Write),('action',Action)]
class Result(C.Structure):_fields_=[(n,U)for n in ('value','stop','address','width','reads','writes','allocated','reused','pages','tlbi','daif')]+[('status',C.c_uint)]
def compressed(path,value):
    with gzip.open(path,'wt')as f:json.dump(value,f)
def snapshot(memory):return[dict(address=hex(base),data=bytes(block).hex())for base,block in memory.blocks]
def split_writes(rows):
    out=[]
    for kind,pc,address,width,data in rows:
        raw=bytes.fromhex(data)
        for j in range(0,width,8):out.append(['w',pc,address+j,min(8,width-j),raw[j:j+8].hex()])
    return out

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    definitions=[('first','96ba8','9ce0c'),('reuse','99d70','95fb0')]
    save(args.output/'experiment.json',dict(hypothesis='9CD24 reuses or reserves native interval descriptors, then the established recursive C mapper produces PTEs from same-Bus page inventory;96BE0 publishes the returned VA',
        scope='96BA8 mapping branch through96BE0; second cached dispatcher prefix has no other nonstack writes',
        ABIs=['same cached initial RAM/file image/TTBR/DAIF/AT profile and translation domain','serialized mutex and IRQ-masked VM spinlock paths','software architecture actions use existing same-Bus AT/TLBI/DSB/ISB implementations'],
        strict=['9D468 empty descriptor inventory stops at9F4A0(size28)','unmasked IRQ hook/contended mutex','requests crossing a leaf-table interval'],
        target_stages=definitions,new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0))
    cases=[]
    for name,start,tail in definitions:
        initial=load(args.targets/f'actual-config-wrapper-before-thread-factory-code-{start}.json.gz')
        target=load(args.targets/f'actual-config-wrapper-before-thread-factory-code-{tail}.json.gz')
        end=next(i for i,r in enumerate(target['accesses'])if fetch(r)and r[1]==0x96be4)
        rows=initial['accesses']+target['accesses'][:end]
        mem=Memory(initial,source,raw)
        expected=[r for r in rows if r[0]=='w'and not mem.stack(r[2])]
        receiver=int(initial['initial_frame']['x'][0],16)
        result_write=next(r for r in expected if r[1]==0x96be0)
        entry=dict(name=name,cached_initial=start,cached_tail=tail,receiver=hex(receiver),initial_frame=initial['initial_frame'],
            initial_architecture=initial['initial_architecture'],original_nonstack_writes=expected,
            original_return=int.from_bytes(bytes.fromhex(result_write[4]),'little'),stop_before='0x96be4',
            cached_original_instructions=sum(fetch(r)for r in rows))
        compressed(args.output/f'{name}-input-target.json.gz',dict(**entry,initial_ram=initial['initial_ram']))
        cases.append((name,initial,target,expected,receiver,entry))
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('mmu_runtime_device_mapper.c')),'-o',str(args.output/'mapper.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'mapper.so').resolve()));lib.runtime_device_map_object.argtypes=[C.POINTER(Bus),U,U,U,C.POINTER(Result)]
    reports=[]
    for name,initial,target,expected,receiver,entry in cases:
        mem=Memory(initial,source,raw);expected_mem=Memory(initial,source,raw)
        mem.arch.inputs=copy.deepcopy(initial['initial_architecture']['inputs'])
        domain=Domain.restore(initial['initial_architecture']['translation_domain']);writes=[];actions=[];errors=[]
        @Read
        def read(_,pc,address,width,out):
            try:out[0]=int.from_bytes(mem.read(address,width),'little');return 1
            except Exception as exc:errors.append(['read',hex(pc),hex(address),str(exc)]);return 0
        @Read
        def physical(_,pc,address,width,out):
            try:out[0]=int.from_bytes(mem.physical(address,width),'little');return 1
            except Exception as exc:errors.append(['physical',hex(address),str(exc)]);return 0
        @Write
        def write(_,pc,address,width,value):
            try:
                data=int(value).to_bytes(width,'little');mem.write(address,data);writes.append(['w',pc,address,width,data.hex()]);return 1
            except Exception as exc:errors.append(['write',hex(pc),hex(address),str(exc)]);return 0
        @Action
        def action(_,kind,pc,operand,out):
            try:
                value=0
                if kind==1:mem.arch.values['daif']|=operand<<6
                elif kind==2:mem.arch.values['daif']&=~(operand<<6)
                elif kind==3:domain.dsb('sy')
                elif kind==4:domain.isb()
                elif kind==5:value=translate_s1e1r(mem,mem.arch,operand);mem.arch.values['par_el1']=value
                elif kind==6:domain.vmalle1is(pc)
                elif kind==7:domain.vaale1is(operand,pc)
                else:raise AssertionError(('unknown action',kind))
                actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
            except Exception as exc:errors.append(['action',kind,hex(pc),str(exc)]);return 0
        bus=Bus(None,read,physical,write,action);result=Result();bank=mem.arch.values
        status=lib.runtime_device_map_object(C.byref(bus),receiver,bank['ttbr0_el1'],bank['daif'],C.byref(result))
        observed=dict(status=status,result={n:int(getattr(result,n))for n,_ in Result._fields_},writes=writes,actions=actions,errors=errors,
            final_ram=snapshot(mem),architecture_values=mem.arch.values,translation_domain=domain.state())
        compressed(args.output/f'{name}-C-observed.json.gz',observed) # persist before comparisons
        assert not errors,errors
        assert status==0 and result.stop==0x96be4 and result.value==entry['original_return'],observed['result']
        assert writes==split_writes(expected),('ordered nonstack writes',next(((i,a,b)for i,(a,b)in enumerate(zip(writes,split_writes(expected)))if a!=b),None),len(writes),len(split_writes(expected)))
        for r in expected:expected_mem.write(r[2],bytes.fromhex(r[4]))
        compared=0
        for (base,block),(other,expected_block)in zip(mem.blocks,expected_mem.blocks,strict=True):
            assert base==other
            if any(a<=base and base+len(block)<=b for a,b,_ in mem.stacks):continue
            assert block==expected_block,('complete nonstack RAM',hex(base));compared+=len(block)
        assert domain.state()==target['architecture']['translation_domain'],('domain',name)
        assert mem.arch.values['daif']==target['architecture']['values']['daif']
        assert mem.arch.values.get('par_el1')==target['architecture']['values'].get('par_el1')
        # Compare architecture operation order independently of instruction receipts.
        wanted=[]
        for e in target['architecture']['events'][len(initial['initial_architecture']['events']):]:
            pc=int(e['pc'],16)
            kinds={0x94670:1,0x967d0:3,0x967d4:4,0x967e8:5,0x967ec:4,0x96320:6,0x96324:3,0x96328:4,0x96640:7,0x966b8:3,0x966bc:4}
            if pc in kinds:wanted.append((kinds[pc],hex(pc)))
        assert[(e['kind'],e['pc'])for e in actions]==wanted,('architecture order',name)
        reports.append(dict(case=name,status='PASS',return_VA=hex(result.value),allocated_region_descriptors=result.allocated,reused=result.reused,
            pages=result.pages,TLBI=result.tlbi,ordered_nonstack_writes=len(expected),canonical_C_writes=len(writes),
            complete_nonstack_RAM_bytes=compared,architecture_actions=len(actions),domain_complete=all(r['status']=='complete'for r in domain.requests),
            cached_original_instructions=entry['cached_original_instructions']))
    report=dict(status='PASS_CACHED_DEVICE_MAPPER_FIRST_AND_REUSE',cases=reports,
        callee_write_replay=0,allocation_return_services=0,alias_return_services=0,new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0)
    save(args.output/'checks.json',report);print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    p.add_argument('--targets',type=Path,default=q/'ane-mmu-runtime-configuration')
    p.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    p.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-device-mapper')
    check(p.parse_args())
