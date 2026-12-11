"""Independent C command1/allocator/mapper; use cached original targets only."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,Result as MapperResult,compressed,snapshot,split_writes
from mmu_runtime_device_chain_check import plain
from mmu_at import translate_s1e1r
from mmu_tlbi import Domain
from mmu_runtime_peripherals import FiniteASC
import mmu_runtime_io as io

class HeapResult(C.Structure):
    _fields_=[(n,U)for n in ('heap','extent_base','extent_size','sentinel','allocation','allocation_size','stop','missing','missing_size')]
class Result(C.Structure):
    _fields_=[('mapper',MapperResult),('heap',HeapResult)]+[(n,U)for n in ('value','stop','missing','width','daif','reads','writes','allocation_count')]+[
        ('requests',U*4),('allocations',U*4),('status',C.c_uint),('returned',C.c_uint)]

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    names=['actual-finite-device-caller-2-code-9739c','actual-finite-device-caller-3-code-97b04']
    targets=[load(args.targets/(name+'.json.gz'))for name in names]
    initial,target=targets[0],targets[-1]
    rows=[r for t in targets for r in t['accesses']]
    memory=Memory(initial,source,raw);expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    inputs=dict(hypothesis='actual9739C command1 maps its current object, allocates130/4/1/40 through the real C allocator and mutex, initializes its descriptors/masks and reaches the exhausted Device sink at97B0C',
        stages=names,initial_frame=initial['initial_frame'],initial_architecture=initial['initial_architecture'],initial_device_io=initial['initial_device_io'],
        native_strict_frame=target['frame'],native_error=target['error'],native_detail=target['detail'],
        allocator_ABI='generic boundary-tag C allocate/take_lock/drop_lock against this initial Bus runtime heap; no returned-address or callee-effect receipt',
        scope='9739C command1 ->96BA8/9CD18 ->9F4A0 four times ->935B4(ff,40) ->97B04 ->strict97B0C',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'experiment.json',inputs)
    compressed(args.output/'input-target.json.gz',dict(**inputs,initial_ram=initial['initial_ram'],original_accesses=rows,original_nonstack_writes=expected,
        target_ram=target['ram_overlay'],target_architecture=target['architecture'],target_device_io=target['device_io']))
    cdir=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in ('mmu_runtime_irq_controller.c','mmu_runtime_device_mapper.c')]+['-o',str(args.output/'controller.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'controller.so').resolve()));lib.runtime_irq_controller.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,C.POINTER(Result)]
    memory.arch.inputs=copy.deepcopy(initial['initial_architecture']['inputs']);memory.arch.domain=domain=Domain.restore(initial['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,initial['initial_device_io'],FiniteASC)
    writes=[];actions=[];strict=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        memory.pc=pc
        try:out[0]=int.from_bytes(memory.read(address,width),'little');return 1
        except KeyError as exc:strict.append(dict(kind='read',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['read',str(exc)]);return 0
    @Read
    def physical(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.physical(address,width),'little');return 1
        except KeyError as exc:strict.append(dict(kind='physical',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['physical',str(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
        memory.pc=pc
        try:
            data=int(value).to_bytes(width,'little');memory.write(address,data);writes.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as exc:strict.append(dict(kind='write',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            value=0
            if kind==1:memory.arch.values['daif']|=operand<<6
            elif kind==2:memory.arch.values['daif']&=~(operand<<6)
            elif kind==3:domain.dsb('sy')
            elif kind==4:domain.isb()
            elif kind==5:value=translate_s1e1r(memory,memory.arch,operand);memory.arch.values['par_el1']=value
            elif kind==6:domain.vmalle1is(pc)
            elif kind==7:domain.vaale1is(operand,pc)
            else:raise KeyError(('unknown action',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=0,reason=str(exc)));return 0
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    bus=Bus(None,read,physical,write,action);result=Result();bank=memory.arch.values
    registers=(U*31)(*(int(x,16)for x in initial['initial_frame']['x']))
    status=lib.runtime_irq_controller(C.byref(bus),registers,bank['ttbr0_el1'],bank['daif'],0,C.byref(result))
    observed=dict(status=status,result=plain(result),writes=writes,architecture_actions=actions,strict=strict,errors=errors,
        final_ram=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
        Device_accesses=memory.accesses,Device_writes=memory.mmio_writes)
    compressed(args.output/'C-observed.json.gz',observed)
    assert not errors,errors
    assert(status,result.status,result.stop,result.missing,result.width,result.returned)==(2,2,0x97b0c,0x2e0000c88,4,0),plain(result)
    assert result.allocation_count==4 and list(result.requests)==[0x130,4,1,0x40]
    assert result.mapper.status==0 and result.mapper.reused==1 and result.mapper.allocated==0
    canonical=split_writes(expected)
    assert len(writes)==len(canonical),(len(writes),len(canonical))
    heap_sites={0x9baf8,0x9b97c,0x9a2b0,0x9a2dc,0x9a2e4,0x9a480,0x9a490,0x9a214,0x9a224,0x9a234,0x9a244,0x9a380,0x9a384,0x9a3a0}
    for i,(actual,wanted)in enumerate(zip(writes,canonical,strict=True)):
        assert actual[2:]==wanted[2:],('ordered store',i,actual,wanted)
        assert actual[1]==wanted[1]or actual[1]==0 and wanted[1]in heap_sites,('store PC',i,actual,wanted)
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete final nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464,compared
    assert memory.arch.values==target['architecture']['values']
    assert domain.state()==target['architecture']['translation_domain']
    assert memory.device_io.state()==target['device_io']
    assert actions==[dict(kind=1,pc='0x94670',operand='0x2',result='0x0')]
    assert len(strict)==1 and strict[0]['pc']=='0x97b0c'and'finite ASC transaction input exhausted'in strict[0]['reason']
    assert not memory.mmio_writes
    request=memory.device_io.request(result.missing,4,'w');assert(request['PA'],request['MAIR'])==(0x501600c88,0)
    receiver=int(registers[0]);descriptors,m4,m1,masks=list(result.allocations)
    assert memory.read(descriptors,0x130)==b''.join(bytes(8)+(descriptors+offset).to_bytes(8,'little')for offset in range(0,0x130,16))
    assert memory.read(m4,4)==bytes.fromhex('ffffffff')and memory.read(masks,0x40)==bytes([255])*64
    report=dict(status='PASS_CACHED_IRQ_CONTROLLER_REAL_HEAP_MAPPER',entry='0x9739c',receiver=hex(receiver),command=1,
        allocation_requests=list(result.requests),allocation_results=[hex(x)for x in result.allocations],heap=hex(result.heap.heap),
        descriptors=19,mapper_reused=1,mapper_return=hex(result.mapper.value),ordered_nonstack_stores=len(expected),canonical_C_stores=len(writes),
        complete_nonstack_RAM_bytes=compared,full_architecture_bank=True,full_translation_domain=True,full_Device_state=True,
        stop='0x97b0c',missing_VA=hex(result.missing),missing_PA=hex(request['PA']),Device_reads_supplied=0,Device_writes=0,
        cached_original_instructions=sum(fetch(r)for r in rows),new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,
        allocation_return_services=0,alias_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',report);print(json.dumps(report))

def check_programming(args):
    """Only the new admitted97B0C successor; do not repeat construction."""
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    name='actual-finite-device-caller-4-irq-writes-97b0c'
    target=load(args.targets/(name+'.json.gz'));memory=Memory(target,source,raw)
    f=target['initial_frame'];sp=int(f['sp'],16)
    return_pc=int.from_bytes(memory.read(sp+24,8),'little')
    end=next(i for i,r in enumerate(target['accesses'])if fetch(r)and r[1]==return_pc)
    rows=target['accesses'][:end]
    expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    inputs=dict(hypothesis='actual97B0C retained operands and initialized software masks drive37 explicit Device writes, then the controller returns through its actual saved caller LR',
        stage=name,entry_frame=f,initial_architecture=target['initial_architecture'],initial_device_io=target['initial_device_io'],
        scope_end_before=hex(return_pc),return_address_source=hex(sp+24),
        Device_admission='root CLI --accept-irq-programming: this initial port extra_writes; no new read input',
        constructor_replay=0,new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0)
    save(args.output/'programming-experiment.json',inputs)
    compressed(args.output/'programming-input-target.json.gz',dict(**inputs,initial_ram=target['initial_ram'],original_accesses=rows,
        original_nonstack_writes=expected,later_native_strict_frame=target['frame'],later_native_error=target['error'],later_native_detail=target['detail']))
    cdir=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in ('mmu_runtime_irq_controller.c','mmu_runtime_device_mapper.c')]+['-o',str(args.output/'programming.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'programming-build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'programming.so').resolve()));lib.runtime_irq_controller_resume97b0c.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.POINTER(Result)]
    memory.arch.inputs=copy.deepcopy(target['initial_architecture']['inputs']);memory.arch.domain=domain=Domain.restore(target['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,target['initial_device_io'],FiniteASC)
    writes=[];errors=[];strict=[]
    @Read
    def read(_,pc,address,width,out):
        memory.pc=pc
        try:out[0]=int.from_bytes(memory.read(address,width),'little');return 1
        except KeyError as exc:strict.append(['read',hex(pc),hex(address),width,str(exc)]);return 0
        except Exception as exc:errors.append(['read',str(exc)]);return 0
    @Read
    def physical(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.physical(address,width),'little');return 1
        except Exception as exc:errors.append(['physical',str(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
        memory.pc=pc
        try:
            data=int(value).to_bytes(width,'little');memory.write(address,data);writes.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as exc:strict.append(['write',hex(pc),hex(address),width,str(exc)]);return 0
        except Exception as exc:errors.append(['write',str(exc)]);return 0
    @Action
    def action(_,kind,pc,operand,out):strict.append(['unexpected architecture action',kind,hex(pc)]);return 0
    bus=Bus(None,read,physical,write,action);result=Result()
    registers=(U*31)(*(int(x,16)for x in f['x']))
    status=lib.runtime_irq_controller_resume97b0c(C.byref(bus),registers,sp,C.byref(result))
    observed=dict(status=status,result=plain(result),writes=writes,errors=errors,strict=strict,
        final_ram=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
        Device_accesses=memory.accesses,Device_writes=memory.mmio_writes)
    compressed(args.output/'programming-C-observed.json.gz',observed)
    assert not errors and not strict,(errors,strict)
    assert(status,result.status,result.returned,result.value,result.stop)==(0,0,1,0,return_pc),plain(result)
    assert result.allocation_count==0 and result.mapper.pages==0
    assert writes==expected and len(writes)==37,('complete Device store order',writes,expected)
    assert memory.device_io.state()==target['device_io']
    assert memory.device_io.port.state()['position']==47
    old_mmio=target['initial_architecture']['mmio_writes']
    assert memory.mmio_writes==target['mmio_writes'][len(old_mmio):]
    assert len(memory.mmio_writes)==37
    # The later caller's frequency trap makes no further nonstack store, MMU
    # or architectural bank change; only then is its final RAM a valid oracle.
    assert not[r for r in target['accesses'][end:]if r[0]=='w'and not memory.stack(r[2])]
    assert not target['architecture']['events'][len(target['initial_architecture']['events']):]
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464
    assert memory.arch.values==target['architecture']['values']
    assert domain.state()==target['architecture']['translation_domain']
    assert not[r for r in memory.accesses if r[0]=='r']
    report=dict(status='PASS_CACHED_IRQ_CONTROLLER_PROGRAMMING_RETURN',entry='0x97b0c',receiver=hex(registers[0]),
        controller_return=hex(result.stop),controller_W0=result.value,Device_writes=37,Device_reads=0,complete_Device_transactions=47,
        complete_nonstack_RAM_bytes=compared,full_architecture_bank=True,full_translation_domain=True,
        subsequent_native_strict_PC=target['frame']['pc'],subsequent_native_dependency='CNTFRQ_EL0',
        cached_original_scope_fetches=sum(fetch(r)for r in rows),constructor_replay=0,new_guest_instructions=0,Unicorn_runs=0,
        parent_guest_replay=0,new_RAM_inputs=0,allocation_return_services=0,callee_write_replay=0)
    save(args.output/'programming-checks.json',report)
    completed=load(args.output/'checks.json')
    save(args.output/'combined-checks.json',dict(status='PASS_IRQ_CONTROLLER_CONSTRUCTION_AND_PROGRAMMING',construction=completed,programming=report))
    print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    p.add_argument('--targets',type=Path,default=q/'ane-mmu-runtime-peripherals')
    p.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    p.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-irq-controller')
    p.add_argument('--programming-only',action='store_true',help='only the new admitted37-write successor')
    args=p.parse_args();(check_programming if args.programming_only else check)(args)
