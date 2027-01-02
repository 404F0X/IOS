"""Scheduler init/priority C versus saved same-reset stages; no guest runner."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_cache_controller_check import Invoke,HeapResult
from mmu_runtime_device_chain_check import plain

class Result(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads writes actions calls'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

class PriorityResult(C.Structure):
    _fields_=[('core',Result)]+[(n,U)for n in 'thread old_priority new_priority effective_priority daif'.split()]

class PoolResult(C.Structure):
    _fields_=[('scheduler',PriorityResult),('heap',HeapResult)]+[(n,U)for n in
        'requested allocations initial_available final_available'.split()]

def priority_check(args):
    from mmu_runtime_peripherals import Architecture
    pool=args.pool_reserve
    output=args.output/('record-pool'if pool else'priority');output.mkdir(parents=True,exist_ok=True)
    target=load(args.targets/(args.stage+'.json.gz'));source=load(args.targets/'source.json')
    first=target['initial_frame'];entry=0x9b0e8 if pool else 0x9c150
    assert int(first['pc'],16)==entry
    return_pc=int(first['x'][30],16)
    end=next(i for i,row in enumerate(target['accesses'])if fetch(row)and row[1]==return_pc)
    scoped=target['accesses'][:end]
    save(output/'experiment.json',dict(
        hypothesis=('9B0E8 reserves the requested number of32-byte scheduler records using only its own initial available count, actual malloc256 and scheduler lock'if pool else
          '9C150 changes base/effective priority on this Bus, removes and reinserts its real ready node, then executes the actual current4 reschedule return'),
        source_stage=args.stage,entry=first,scope=[hex(entry),hex(return_pc)],
        constructor_or_old_scheduler_RAM_imported=False,new_RAM_inputs=0,
        original_guest_runs=0,Unicorn_runs=0,
        comparison=('complete nonstack RAM, exact ordered writes including PC, architecture events/bank/domain, unchanged Device; existing serialized allocator/mutex algorithms read current Bus'if pool else
          'complete nonstack RAM, ordered reads/writes, architecture events/bank/domain, unchanged Device')))
    compressed(output/'input-target.json.gz',dict(initial_ram=target['initial_ram'],
        initial_architecture=target['initial_architecture'],initial_device_io=target['initial_device_io'],
        initial_frame=first,scoped_original_accesses=scoped))
    raw=args.payload.read_bytes();memory=Memory(target,source,raw);expected=Memory(target,source,raw)
    memory.arch=Architecture(source['words']);memory.arch.restore(target['initial_architecture']);memory.arch.bus=memory
    wanted=[];wanted_reads=[]
    for row in scoped:
        if fetch(row)or memory.stack(row[2]):continue
        if row[0]=='w':wanted.append(row);expected.write(row[2],bytes.fromhex(row[4]))
        else:wanted_reads.append(row)
    library=output/'reference.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_scheduler_init.c')),'-o',str(library)]
    built=subprocess.run(command,text=True,capture_output=True)
    (output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library.resolve()))
    function=lib.runtime_scheduler_pool_reserve if pool else lib.runtime_scheduler_priority
    result_type=PoolResult if pool else PriorityResult
    function.argtypes=[C.POINTER(Bus),U,U,U,U,Invoke,C.c_void_p,C.POINTER(result_type)]
    accesses=[];errors=[];strict=[];actions=[];calls=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError:strict.append(['read',pc,address,width]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError:strict.append(['write',pc,address,width]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=operand if kind==8 else memory.arch.sites[pc][0]
            if kind not in (1,2,8):raise KeyError(('unsupported action',kind))
            out[0]=memory.arch.operation(pc,word,0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),result=hex(out[0])));return 1
        except KeyError:strict.append(['action',kind,pc,operand]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Invoke
    def invoke(_,call,out):calls.append([call[0].pc,call[0].target]);return 0
    bus=Bus(None,read,read,write,action);result=result_type()
    status=function(C.byref(bus),int(first['x'][0],16),int(first['x'][1],16),
        return_pc,target['initial_architecture']['values']['daif'],invoke,None,C.byref(result))
    observed=dict(status=status,result=plain(result),
        accesses=accesses,actions=actions,calls=calls,strict=strict,errors=errors,
        architecture=memory.arch.state(),final_ram=snapshot(memory))
    compressed(output/'C-observed.json.gz',observed)
    assert not errors and not strict and not calls,(errors,strict,calls)
    r=result.scheduler if pool else result
    assert status==r.core.status==0 and r.core.returned==1 and r.core.stop==return_pc
    # Normalize pair/scalar grouping while preserving kind/PC/width/value.
    def ordered(rows):
        return [[kind,pc,address+j,min(8,width-j),data[j*2:min(j+8,width)*2]]
                for kind,pc,address,width,data in rows for j in range(0,width,8)]
    if pool:
        assert ordered([row for row in accesses if row[0]=='w'])==ordered(wanted),'ordered pool/allocator writes'
    else:assert ordered(accesses)==ordered([row for row in scoped if not fetch(row)and not memory.stack(row[2])]),'ordered accesses with kinds'
    def nonstack(blocks):
        return {base+j:value for base,block in blocks for j,value in enumerate(block)if not memory.stack(base+j)}
    assert nonstack(memory.blocks)==nonstack(expected.blocks),'complete nonstack RAM'
    if pool:
        # stage44 continues beyond8594. Only the scoped native architecture
        # prefix belongs to this component; later DC ZVA and caller RAM do not.
        sys_pcs=[row[1]for row in scoped if fetch(row)and row[1]in memory.arch.sites]
        prefix=target['architecture']['events'][len(target['initial_architecture']['events']):][:len(sys_pcs)]
        assert [int(e['pc'],16)for e in prefix]==sys_pcs,'native architecture scope order'
        bank=copy.deepcopy(target['initial_architecture']['values'])
        for event in prefix:
            if event['mnemonic']=='mrs':continue
            assert event['mnemonic']=='msr'
            name=event['operands'].split(',')[0].strip();value=int(event['value'],16)
            assert name in ('daifset','daifclr')
            bank[name]=value;bank['daif']=bank['daif']|(value<<6)if name=='daifset'else bank['daif']&~(value<<6)
        expected_arch=dict(values=bank,inputs=target['initial_architecture']['inputs'],
            events=target['initial_architecture']['events']+prefix,
            translation_domain=target['initial_architecture']['translation_domain'])
    else:expected_arch=target['architecture']
    assert memory.arch.state()==expected_arch,'architecture events/bank/domain'
    assert r.daif==expected_arch['values']['daif']
    assert target['initial_architecture']['translation_domain']==expected_arch['translation_domain']
    assert target['initial_device_io']==target['device_io']
    assert target['initial_architecture']['mmio_writes']==target['mmio_writes']
    checks=dict(status='PASS_SCHEDULER_RECORD_POOL_SAME_RESET'if pool else'PASS_SCHEDULER_PRIORITY_SAME_RESET',stage=args.stage,
        scope=[hex(entry),hex(return_pc)],
        nonstack_writes=len(wanted),nonstack_write_bytes=sum(row[3]for row in wanted),
        nonstack_reads=len(wanted_reads),full_nonstack_RAM_bytes=len(nonstack(memory.blocks)),
        architecture_events=len(memory.arch.events)-len(target['initial_architecture']['events']),
        domain_Device_unchanged=True,original_instructions=sum(fetch(row)for row in scoped),
        new_guest_instructions=0,Unicorn_runs=0)
    if pool:
        checks.update(requested=result.requested,initial_available=result.initial_available,
            final_available=result.final_available,actual_malloc256_calls=result.allocations,
            normalized_nonstack_writes=len(ordered(wanted)),result=plain(result))
    else:checks.update(thread=hex(result.thread),old_priority=result.old_priority,
        new_priority=result.new_priority,effective_priority=result.effective_priority)
    save(output/'checks.json',checks);print(checks)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name,value in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),
        ('targets','../../ane-mmu-runtime-peripherals'),('output','../../ane-mmu-runtime-scheduler-init')]:
        parser.add_argument('--'+name,type=Path,default=Path(value))
    parser.add_argument('--stage',required=True,help='saved stage starting at9C3FC; omit .json.gz')
    parser.add_argument('--priority',action='store_true',help='only new9C150 priority stage; do not rerun9C3FC')
    parser.add_argument('--pool-reserve',action='store_true',help='only new9B0E8 scheduler record-pool reserve stage')
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    if args.priority or args.pool_reserve:priority_check(args);return
    target=load(args.targets/(args.stage+'.json.gz'));source=load(args.targets/'source.json')
    first=target['initial_frame'];assert int(first['pc'],16)==0x9c3fc
    return_pc=int(first['x'][30],16)
    end=next(i for i,row in enumerate(target['accesses'])if fetch(row)and row[1]==return_pc)
    scoped=target['accesses'][:end]
    # The scope ends before the first instruction of the actual caller return.
    # Runtime fetch/walk counters are engine observations, not architectural state.
    save(args.output/'experiment.json',dict(
        hypothesis='actual9C3FC produces scheduler flags, interval and arm/cancel callback pointers by the same eight stores, then returns',
        target=args.stage,scope=['0x9c3fc',hex(return_pc)],initial_frame=first,
        thread_section=dict(start='0x4b8000',end='0x4b8000',size=0),
        prior_dynamic_thread_factory_assumed=False,guest_runs=0,Unicorn_runs=0,new_RAM_inputs=0,
        comparison='full nonstack RAM and exact ordered reads/writes; architecture/domain/Device unchanged'))
    compressed(args.output/'input-target.json.gz',dict(initial_ram=target['initial_ram'],
        initial_architecture=target['initial_architecture'],initial_device_io=target.get('initial_device_io'),
        initial_frame=first,scoped_original_accesses=scoped))
    raw=args.payload.read_bytes();memory=Memory(target,source,raw);expected=Memory(target,source,raw)
    wanted=[]
    for row in scoped:
        if fetch(row)or memory.stack(row[2]):continue
        assert row[0]=='w',('unexpected native nonstack access',row)
        wanted.append(row);expected.write(row[2],bytes.fromhex(row[4]))
    assert len(wanted)==8
    directory=Path(__file__).parent;library=args.output/'scheduler.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(directory/'mmu_runtime_scheduler_init.c'),'-o',str(library)]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_scheduler_init.argtypes=[C.POINTER(Bus),U,U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    accesses=[];errors=[];architecture=copy.deepcopy(target['initial_architecture'])
    device=copy.deepcopy(target.get('initial_device_io'));unexpected=[]
    @Read
    def read(_,pc,address,width,out):unexpected.append(['read',pc,address,width]);return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError:return 0
        except Exception as error:errors.append(str(error));return 0
    @Action
    def action(_,kind,pc,operand,out):unexpected.append(['action',kind,pc,operand]);return 0
    @Invoke
    def invoke(_,call,out):unexpected.append(['callee',call[0].pc,call[0].target]);return 0
    bus=Bus(None,read,read,write,action);result=Result()
    status=lib.runtime_scheduler_init(C.byref(bus),int(first['x'][0],16),int(first['x'][1],16),
        return_pc,invoke,None,C.byref(result))
    # Scope is before the caller's MOV W0,#0. X0 is unchanged in this empty
    # section path; compare the actual caller-return instruction's predecessor
    # semantics, not any later stage's caller-clobbered X0.
    assert not errors and not unexpected,(errors,unexpected)
    assert status==result.status==0 and result.returned==1
    assert result.stop==return_pc and result.value==int(first['x'][0],16)
    assert accesses==wanted,('ordered nonstack accesses',accesses,wanted)
    def nonstack(blocks):
        return {base+j:value for base,block in blocks for j,value in enumerate(block)
                if not memory.stack(base+j)}
    assert nonstack(memory.blocks)==nonstack(expected.blocks),'full nonstack RAM'
    assert architecture==target['initial_architecture'] and device==target.get('initial_device_io')
    for name in ('values','events','inputs','translation_domain'):
        assert target['initial_architecture'][name]==target['architecture'][name],('target architecture changed',name)
    assert target['initial_architecture']['mmio_writes']==target['mmio_writes'],'target MMIO journal changed'
    assert target.get('initial_device_io')==target.get('device_io'),'target Device changed'
    observed=dict(result={name:getattr(result,name)for name,_ in Result._fields_},
        accesses=accesses,final_ram=snapshot(memory),errors=errors,unexpected=unexpected)
    compressed(args.output/'C-observed.json.gz',observed)
    checks=dict(status='PASS_SCHEDULER_INIT_SAME_RESET',stage=args.stage,
        scope_start='0x9c3fc',scope_end=hex(return_pc),nonstack_writes=len(accesses),
        nonstack_write_bytes=sum(row[3]for row in accesses),
        full_nonstack_RAM_bytes=len(nonstack(memory.blocks)),
        architecture_domain_Device_unchanged=True,original_instructions=sum(fetch(row)for row in scoped),
        new_guest_instructions=0,Unicorn_runs=0,thread_factory_calls=0)
    save(args.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
