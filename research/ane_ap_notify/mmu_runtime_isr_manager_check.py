"""Compare the one new same-reset ISRManager caller/constructor with C.

Consumes only cached original stages. Never runs Native, Unicorn or a parent
case. After the first execution use --cached-reference to fix comparisons.
"""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import ScalarMemory,Call,Callee,Invoke
from mmu_runtime_peripherals import Architecture
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals


class HeapResult(C.Structure):
    _fields_=[(n,U)for n in 'heap extent_base extent_size sentinel allocation allocation_size stop missing missing_size'.split()]


class Result(C.Structure):
    _fields_=[('pending',Call),('heap',HeapResult)]+[(n,U)for n in
        'value object config storage units classes nodes stop missing width daif reads writes actions allocations'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]


def check(args):
    args.output=args.output or args.targets/'C'
    args.output.mkdir(parents=True,exist_ok=True)
    cache=args.output/'C-target.json.gz'
    assert cache.exists()==args.cached_reference,'execute the new input once; then consume the saved C result'
    source=load(args.targets/'source.json');names=source['runtime_isr_manager_stages']
    if getattr(args,'last_stage',None):names=names[:names.index(args.last_stage)+1]
    assert names,'the root runner must save actual ISRManager targets first'
    stages=[load(args.targets/(name+'.json.gz'))for name in names]
    first,target=stages[0],stages[-1]
    assert number(first['initial_frame']['pc'])==0x7cac
    assert target['error']!=8,'wait for the root runner to continue the native budget yield'
    bank=first['initial_architecture'];config=number(first['initial_frame']['x'][19])
    rows=[row for stage in stages for row in stage['accesses']]
    declared=set(tuple(map(number,row))for row in first['file_data_ranges']);late_files=[]
    for name,stage in zip(names,stages,strict=True):
        for bounds in stage['file_data_ranges']:
            bounds=tuple(map(number,bounds))
            if bounds not in declared:
                late_files.append(dict(stage=name,pc=number(stage['initial_frame']['pc']),range=list(bounds)))
                declared.add(bounds)
    # Each resume must use the preceding real Bus; only explicitly declared
    # file slots may be added. No later RAM/bank is used as C input.
    for previous,following in zip(stages,stages[1:]):
        assert previous['ram_overlay']==following['initial_ram'],'stage RAM continuity'
        old=previous['architecture'];new=following['initial_architecture']
        assert all(new[key]==value for key,value in old.items()),'stage architecture continuity'
        assert previous['device_io']==following['initial_device_io'],'stage Device continuity'
    compressed(args.output/'input.json.gz',dict(
        hypothesis='the actual7CAC caller uses current heaps and registry, constructs ISRManager through8ACC/276E0, initializes its calloc-backed IRQ records and publishes config+108',
        target_stages=names,scope=['0x7cac',target['frame']['pc']],
        initial_frame=first['initial_frame'],initial_architecture=bank,initial_ram=first['initial_ram'],
        file_data_ranges=first['file_data_ranges'],later_explicit_file_declarations=late_files,
        expected_frame=target['frame'],expected_error=target['error'],expected_detail=target['detail'],
        expected_architecture=target['architecture'],initial_device_io=first['initial_device_io'],
        expected_device_io=target['device_io'],
        execution_profile='explicit serialized single PE; supplied Bus architecture owns DC ZVA semantics',
        input='only first cached current-reset RAM/Frame/bank and admitted file data',
        function_ABI='nonstack complete RAM and ordered accesses/X0/DAIF; caller-private scratch is C local',
        allocation_return_services=0,callee_write_replay=0,foreign_RAM_imported=False,
        guest_instructions=0,Unicorn_runs=0,parent_replay=0,new_RAM_inputs=0,new_register_inputs=0))
    directory=Path(__file__).parent;library=args.output/'reference.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
        str(directory/(name+'.c'))for name in ('mmu_runtime_isr_manager','mmu_runtime_object_registry',
            'mmu_runtime_environment_hooks')]+['-o',str(library)]
    if not args.cached_reference:
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr)
        assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()))
        lib.runtime_isr_manager_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,
            Invoke,C.c_void_p,C.POINTER(Result)]
        lib.runtime_isr_manager_reference.restype=C.c_int
    memory=ScalarMemory(first,source,args.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(bank);arch.bus=memory;memory.arch=arch
    accesses=[];strict=[];errors=[];invokes=[];admissions=[]

    def admit_file(pc,address,width):
        if not late_files:return
        pa=memory.pa(address,'r')
        for row in late_files:
            lo,hi=row['range']
            if lo<=pa and pa+width<=hi and not any(a<=pa and pa+width<=b for a,b in memory.ranges):
                assert pc==row['pc'],('file declaration before actual boundary',hex(pc),row)
                assert not any(max(lo,base)<min(hi,base+len(block))for base,block in memory.blocks)
                memory.ranges=tuple(memory.ranges)+((lo,hi),)
                admissions.append(dict(**row,address=hex(address),physical=hex(pa),width=width))

    def zva(address,size):
        # The real architecture operation chooses its granule. Probe every
        # destination before mutation, as the current reset Bus does.
        destinations=[memory.pa(address+j,'w')for j in range(size)]
        if not all(any(base<=pa<base+len(block)for base,block in memory.blocks)for pa in destinations):
            raise KeyError(('missing DC ZVA backing',hex(address)))
        memory.write(address,bytes(size));accesses.append(['w',memory.pc,address,size,'00'*size])
    memory.zva=zva

    @Read
    def read(_,pc,address,width,out):
        try:
            assert not memory.stack(address),'private stack outside function ABI'
            admit_file(pc,address,width);data=memory.read(address,width)
            out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['read',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0

    @Write
    def write(_,pc,address,width,value):
        try:
            assert not memory.stack(address),'private stack outside function ABI'
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['write',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0

    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0];assert kind in(1,2,3,8,9,10)
            if kind==8:assert operand==word
            if kind==10:assert(pc,word)==(0x93588,0xd50b7423)
            memory.pc=pc;out[0]=arch.operation(pc,word,operand if kind in(9,10)else 0,0);return 1
        except KeyError as error:strict.append(['action',kind,pc,operand,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0

    @Invoke
    def invoke(_,call,out):
        # Known tree hooks execute inside the C composition. Unknown methods,
        # including an unimplemented calloc fallback, never receive success.
        invokes.append(plain(call.contents));out.contents.status=4
        out.contents.stop=call.contents.target;out.contents.daif=arch.values['daif'];return 0

    bus=Bus(None,read,read,write,action);result=Result()
    if args.cached_reference:
        observed=load(cache);status=observed['status'];blob=bytes.fromhex(observed['result_bytes'])
        assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,strict,errors,invokes=[observed[key]for key in ('accesses','strict','errors','invokes')]
        admissions=observed['admissions'];memory.ranges=tuple(map(tuple,observed['file_data_ranges']))
        arch.restore(observed['architecture'])
        memory.blocks=[(number(row['address']),bytearray.fromhex(row['data']))for row in observed['final_ram']]
    else:
        arguments=(U*4)(config,0,0,0)
        status=lib.runtime_isr_manager_reference(C.byref(bus),0x7cac,arguments,0x7cc8,
            bank['values']['daif'],1,invoke,None,C.byref(result))
        compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),
            accesses=accesses,strict=strict,errors=errors,invokes=invokes,admissions=admissions,
            file_data_ranges=list(memory.ranges),architecture=arch.state(),final_ram=snapshot(memory)))
    # Result is persisted before every target comparison below.
    assert not errors,errors
    expected_error=target['error'];expected_stop=number(target['frame']['pc'])
    assert result.stop==expected_stop,(plain(result),target['frame'])
    if not expected_error:
        assert(status,result.status,result.returned,result.stop)==(0,0,1,0x7cc8),plain(result)
        assert not strict and not invokes,(strict,invokes)
        assert result.value==number(target['frame']['x'][0])
    else:
        assert status==result.status==expected_error,(plain(result),expected_error)
        assert not result.returned and result.missing==number(target['detail'])
    expected=[row for row in rows if not fetch(row)and row[0]in('r','w')and not memory.stack(row[2])]
    actual,wanted=beats(accesses),beats(expected)
    if actual!=wanted:
        i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
        save(args.output/'first-access-difference.json',dict(index=i,actual=actual[max(0,i-3):i+8],
            expected=wanted[max(0,i-3):i+8],counts=[len(actual),len(wanted)]))
        raise AssertionError(('ordered complete nonstack accesses',i,len(actual),len(wanted)))
    compared=0
    for(base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==number(row['address']);wanted_data=bytes.fromhex(row['data']);assert len(data)==len(wanted_data)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==wanted_data[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi))
            compared+=hi-lo
    assert arch.state()==target['architecture'],'complete architecture bank/events/inputs/domain'
    assert first['initial_device_io']==target['device_io'],'Device unchanged'
    assert result.daif==arch.values['daif']
    if result.returned:
        assert result.config==config and result.units==4 and result.classes==128 and result.nodes==768
        assert int.from_bytes(memory.read(config+0x108,8),'little')==result.value
        assert int.from_bytes(memory.read(result.value,8),'little')==0xd4248
        assert int.from_bytes(memory.read(0x5085d8,8),'little')==result.value
    checks=dict(status='PASS_SAME_RESET_ISR_MANAGER_C',scope=['0x7cac',hex(expected_stop)],
        configuration=hex(config),ISRManager=hex(result.value),storage=hex(result.storage),
        units=result.units,classes=result.classes,nodes=result.nodes,allocations=result.allocations,
        ordered_nonstack_reads=sum(row[0]=='r'for row in accesses),
        ordered_nonstack_writes=sum(row[0]=='w'for row in accesses),complete_nonstack_RAM_bytes=compared,
        complete_architecture_Device_equal=True,explicit_late_file_admissions=admissions,
        original_executed_instructions=sum(fetch(row)for row in rows),returned=bool(result.returned),
        guest_instructions=0,Unicorn_runs=0,parent_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        allocation_return_services=0,callee_write_replay=0)
    save(args.output/'checks.json',checks);print(checks)
    return checks


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-isr-manager'))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--last-stage')
    parser.add_argument('--cached-reference',action='store_true')
    check(parser.parse_args())


if __name__=='__main__':main()
