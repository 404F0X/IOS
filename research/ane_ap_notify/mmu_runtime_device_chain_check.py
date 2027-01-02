"""One new C composition, consuming the saved reset99D70..99E68 target."""
from __future__ import annotations
import argparse,copy,ctypes as C,gzip,json,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,Result as MapperResult,compressed,snapshot,split_writes
from mmu_at import translate_s1e1r
from mmu_tlbi import Domain
import mmu_runtime_io as io

class DispatchResult(C.Structure):
    _fields_=[(n,U)for n in ('value','stop','missing','missing_size','reads','writes','invokes')]+[('status',C.c_uint)]
class Result(C.Structure):
    _fields_=[('dispatch',DispatchResult),('mapper',MapperResult),('mapper_calls',U),('call_pc',U),('arguments',U*4)]+[(n,U)for n in ('ttbr','daif','stop','missing','missing_size')]+[('status',C.c_uint)]
def plain(structure):
    return{n:plain(getattr(structure,n))if isinstance(getattr(structure,n),C.Structure)else list(getattr(structure,n))if isinstance(getattr(structure,n),C.Array)else int(getattr(structure,n))for n,_ in structure._fields_}

def check(args):
    args.output.mkdir(parents=True,exist_ok=True)
    source=load(args.targets/'source.json');raw=args.payload.read_bytes()
    names=['actual-config-wrapper-before-thread-factory-code-'+s for s in ('99d70','95fb0')]
    initial,target=[load(args.targets/(name+'.json.gz'))for name in names]
    # The current95FB0 target already includes99E68's strict Device read.
    # Older artifacts may have the code-boundary stop before a third stage.
    targets=[initial,target]
    if target['error']==2 and int(target['frame']['pc'],16)==0x99e68:
        name='actual-config-wrapper-before-thread-factory-code-99e68'
        target=load(args.targets/(name+'.json.gz'));targets.append(target);names.append(name)
    rows=[r for saved in targets for r in saved['accesses']]
    memory=Memory(initial,source,raw)
    expected=[r for r in rows if r[0]=='w'and not memory.stack(r[2])]
    inputs=dict(hypothesis='command1 invokes the real same-Bus9CD18 C mapper, publishes its derived VA and initialized flag, then stops on the first unknown Device read',
        stages=names,scope='99D70 complete command1 ->96BA8 ->9CD18/9CD24 reuse ->96BE0/96BEC ->99E60 ->strict99E68',
        initial_frame=initial['initial_frame'],initial_architecture=initial['initial_architecture'],
        native_strict_frame=target['frame'],native_error=target['error'],native_detail=target['detail'],
        memory_ABI='same saved initial RAM/file backing; existing mmu_runtime_io with port=None; Device attributes checked by own page-table walk',
        new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,alias_return_services=0)
    save(args.output/'experiment.json',inputs)
    compressed(args.output/'input-target.json.gz',dict(**inputs,initial_ram=initial['initial_ram'],original_accesses=rows,original_nonstack_writes=expected,
        target_ram=target['ram_overlay'],target_architecture=target['architecture']))
    cdir=Path(__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(cdir/n)for n in
        ('mmu_runtime_device_chain.c','mmu_runtime_device_mapper.c','mmu_runtime_device_dispatch.c','mmu_runtime_device.c')]+['-o',str(args.output/'chain.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'chain.so').resolve()));lib.runtime_device_chain.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.POINTER(Result)]
    memory.arch.inputs=copy.deepcopy(initial['initial_architecture']['inputs'])
    memory.arch.domain=domain=Domain.restore(initial['initial_architecture']['translation_domain'])
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.install(memory,port=None)
    writes=[];actions=[];strict=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        memory.pc=pc
        try:out[0]=int.from_bytes(memory.read(address,width),'little');return 1
        except KeyError as exc:
            strict.append(dict(kind='read',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['read',hex(pc),hex(address),str(exc)]);return 0
    @Read
    def physical(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.physical(address,width),'little');return 1
        except KeyError as exc:strict.append(dict(kind='physical',pc=hex(pc),address=hex(address),width=width,reason=str(exc)));return 0
        except Exception as exc:errors.append(['physical',str(exc)]);return 0
    @Write
    def write(_,pc,address,width,value):
        memory.pc=pc
        try:
            data=int(value).to_bytes(width,'little');memory.write(address,data)
            writes.append(['w',pc,address,width,data.hex()]);return 1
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
            else:raise KeyError(('unknown architecture action',kind))
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(value)));out[0]=value;return 1
        except KeyError as exc:strict.append(dict(kind='action',pc=hex(pc),address=hex(operand),width=0,reason=str(exc)));return 0
        except Exception as exc:errors.append(['action',str(exc)]);return 0
    bus=Bus(None,read,physical,write,action);result=Result();bank=memory.arch.values
    registers=(U*31)(*(int(x,16)for x in initial['initial_frame']['x']))
    status=lib.runtime_device_chain(C.byref(bus),registers,bank['ttbr0_el1'],bank['daif'],C.byref(result))
    observed=dict(status=status,result=plain(result),writes=writes,architecture_actions=actions,strict=strict,errors=errors,
        final_ram=snapshot(memory),architecture_values=memory.arch.values,translation_domain=domain.state(),device_io=memory.device_io.state(),
        Device_accesses=memory.accesses,Device_writes=memory.mmio_writes)
    compressed(args.output/'C-observed.json.gz',observed) # save before assertions
    assert not errors,errors
    assert status==1 and result.status==1 and result.stop==0x99e68 and result.missing==0x2e0000040 and result.missing_size==4,plain(result)
    assert result.dispatch.status==1 and result.dispatch.stop==0x99e68 and result.dispatch.missing==result.missing
    assert result.mapper_calls==1 and result.call_pc==0x96bd4 and result.mapper.status==0 and result.mapper.reused==1
    assert list(result.arguments)[:2]==[0x501600000,0x88000]
    publication=next(r for r in expected if r[1]==0x96be0)
    assert result.mapper.value==int.from_bytes(bytes.fromhex(publication[4]),'little')
    assert writes==split_writes(expected),('complete ordered stores',writes,expected)
    finals={int(r['address'],16):bytes.fromhex(r['data'])for r in target['ram_overlay']};compared=0
    for base,block in memory.blocks:
        if any(a<=base and base+len(block)<=b for a,b,_ in memory.stacks):continue
        assert bytes(block)==finals[base],('complete final nonstack RAM',hex(base));compared+=len(block)
    assert compared==6348464,compared
    assert domain.state()==target['architecture']['translation_domain']
    assert memory.arch.values==target['architecture']['values'],('full architecture values',memory.arch.values,target['architecture']['values'])
    expected_actions=[e for e in target['architecture']['events'][len(initial['initial_architecture']['events']):]if e['mnemonic']!='mrs']
    assert[(e['kind'],e['pc'],e['operand'])for e in actions]==[(1,e['pc'],e['value'])for e in expected_actions]
    assert len(strict)==1 and strict[0]['pc']=='0x99e68'and'missing Device port'in strict[0]['reason']
    assert memory.device_io.port is None and not memory.mmio_writes
    request=memory.device_io.request(result.missing,result.missing_size,'r')
    assert request['PA']==0x501600040 and request['MAIR']==0
    assert target['error']==1 and target['frame']['pc']=='0x99e68'and int(target['detail'],16)==result.missing
    report=dict(status='PASS_CACHED_DEVICE_DISPATCH_REAL_MAPPER_CHAIN',entry='0x99d70',command=int(registers[1]),receiver=hex(registers[0]),
        mapper_calls=result.mapper_calls,mapper_return=hex(result.mapper.value),mapper_reused=result.mapper.reused,mapper_allocated=result.mapper.allocated,
        dispatcher_stop=hex(result.stop),missing_VA=hex(result.missing),missing_PA=hex(request['PA']),MAIR=request['MAIR'],missing_width=result.missing_size,
        ordered_nonstack_stores=len(writes),complete_nonstack_RAM_bytes=compared,architecture_actions=len(actions),complete_architecture_bank=True,
        complete_translation_domain=True,Device_port=None,Device_reads_supplied=0,Device_writes=0,
        cached_original_instructions=sum(fetch(r)for r in rows),new_guest_instructions=0,Unicorn_runs=0,parent_guest_replay=0,new_RAM_inputs=0,
        alias_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',report);print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser();q=Path(__file__).resolve().parents[4]
    p.add_argument('--targets',type=Path,default=q/'ane-mmu-runtime-configuration')
    p.add_argument('--payload',type=Path,default=Path(__file__).resolve().parents[3]/'recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload')
    p.add_argument('--output',type=Path,default=q/'ane-mmu-runtime-device-chain')
    check(p.parse_args())
