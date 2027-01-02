"""Compare the saved, new same-reset CEnvironment initialization with C only."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_peripherals import Architecture
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals

class Call(C.Structure):
    _fields_=[('pc',U),('target',U),('arguments',U*8),('defined_argument_mask',U),('return_pc',U)]
class Callee(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width daif'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
Invoke=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(Call),C.POINTER(Callee))
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'value environment stop missing width daif reads writes allocations'.split()]+[
        ('pools',U*7)]+[(n,U)for n in 'heap_resource tree_resource print_lock'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

class ScalarMemory(Memory):
    """Walk every actual access/page, rather than walking each scalar byte.

    No translation is cached between operations. Current descriptor bytes and
    permissions are consumed again after every write. Normal backing remains
    strict at each byte, including adjacent/sparse physical extents.
    """
    def read(self,address,width):
        pieces=[]
        while width:
            count=min(width,0x4000-(address&0x3fff));pa=self.pa(address,'r')
            pieces.append(b''.join(self.physical(pa+j,1)for j in range(count)))
            address+=count;width-=count
        return b''.join(pieces)
    def write(self,address,data):
        offset=0
        while offset<len(data):
            count=min(len(data)-offset,0x4000-(address&0x3fff));pa=self.pa(address,'w')
            for j,value in enumerate(data[offset:offset+count]):
                for base,block in self.blocks:
                    if base<=pa+j<base+len(block):block[pa+j-base]=value;break
                else:raise KeyError(('write backing missing',hex(pa+j)))
            address+=count;offset+=count

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-environment'))
    p.add_argument('--output',type=Path)
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true')
    args=p.parse_args();args.output=args.output or args.targets/'C';args.output.mkdir(parents=True,exist_ok=True)
    cache=args.output/'C-target.json.gz'
    assert cache.exists()==args.cached_reference,'execute this new input once, then compare the retained C result'
    source=load(args.targets/'source.json');names=source['runtime_environment_stages']
    stages=[load(args.targets/(n+'.json.gz'))for n in names]
    first,target=stages[0],stages[-1]
    assert first['initial_frame']['pc']=='0x7ca4'
    assert target['error']not in(2,8),'wait for code binding/budget continuation, then compare the one complete C scope'
    if not target['error']:assert target['frame']['pc']=='0x7cac'
    rows=[r for stage in stages for r in stage['accesses']]
    config=number(first['initial_frame']['x'][19]);bank=first['initial_architecture']
    declared=set(tuple(map(number,r))for r in first['file_data_ranges']);late_files=[]
    for name,stage in zip(names,stages,strict=True):
        for bounds in stage['file_data_ranges']:
            bounds=tuple(map(number,bounds))
            if bounds not in declared:
                late_files.append(dict(pc=number(stage['initial_frame']['pc']),
                    range=list(bounds),stage=name,source='explicit saved cold-file admission at this original read boundary'))
                declared.add(bounds)
    later_counters=[]
    for name,previous,stage in zip(names[1:],stages,stages[1:]):
        before_plan=previous['architecture']['inputs'].get('counter_observations')
        after_plan=stage['initial_architecture']['inputs'].get('counter_observations')
        if before_plan!=after_plan:
            assert before_plan is not None and after_plan is not None
            prefix=before_plan['observations'];added=after_plan['observations'][len(prefix):]
            assert after_plan['observations'][:len(prefix)]==prefix and added
            assert before_plan['position']==after_plan['position']==len(prefix)
            assert before_plan['transactions']==after_plan['transactions']
            assert previous['error']==3 and number(previous['detail'])==0xd53be028
            assert stage['initial_frame']['pc']=='0x94644'
            later_counters.append(dict(stage=name,position=len(prefix),observations=added,
                source='explicit finite samples admitted after the saved original94644 exhaustion'))
    compressed(args.output/'input.json.gz',dict(
        hypothesis='the real CEnvironment initialization uses the current heaps and registry to create and publish seven pools, acquire two mutexes, publish real tree hooks and obtain/signal the print semaphore',
        scope=['0x7ca4','0x7cac'],target_stages=names,initial_frame=first['initial_frame'],
        initial_architecture=bank,initial_ram=first['initial_ram'],
        file_data_ranges=first['file_data_ranges'],
        later_explicit_file_declarations=late_files,
        later_explicit_counter_declarations=later_counters,
        input='only the first saved same-reset target initial state and inherited explicit architecture interfaces',
        execution_profile='serialized single PE',private_stack='C local scratch; nonstack RAM/X0/strict-stop ABI',
        allocation_return_services=0,callee_write_replay=0,foreign_RAM_imported=False,
        guest_instructions=0,Unicorn_runs=0,new_RAM_inputs=0,new_register_inputs=0))
    directory=Path(__file__).parent;library=args.output/'reference.so'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
        str(directory/(name+'.c'))for name in ['mmu_runtime_environment','mmu_runtime_environment_pools',
            'mmu_runtime_object_registry','mmu_runtime_environment_hooks','mmu_runtime_sync',
            'mmu_runtime_timer']]+['-o',str(library)]
    if not args.cached_reference:
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()))
        lib.runtime_environment_initialize.argtypes=[C.POINTER(Bus),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    memory=ScalarMemory(first,source,args.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(bank);arch.bus=memory;memory.arch=arch
    accesses=[];strict=[];errors=[];invokes=[];admissions=[];counter_admissions=[]
    def admit_file(pc,address,width):
        if not late_files:return
        pa=memory.pa(address,'r')
        for row in late_files:
            lo,hi=row['range']
            if lo<=pa and pa+width<=hi and not any(a<=pa and pa+width<=b for a,b in memory.ranges):
                assert pc==row['pc'],('cold-file declaration used before its real admission',hex(pc),row)
                assert not any(max(lo,base)<min(hi,base+len(block))for base,block in memory.blocks),'cold-file slot already has runtime bytes'
                memory.ranges=tuple(memory.ranges)+((lo,hi),)
                admissions.append(dict(**row,address=hex(address),physical=hex(pa),width=width))
    def zva(address,size):
        destinations=[memory.pa(address+j,'w')for j in range(size)]
        if not all(any(base<=pa<base+len(block)for base,block in memory.blocks)for pa in destinations):
            raise KeyError(('missing DC ZVA physical backing',hex(address)))
        memory.write(address,bytes(size));accesses.append(['w',memory.pc,address,size,'00'*size])
    memory.zva=zva
    @Read
    def read(_,pc,address,width,out):
        try:
            assert not memory.stack(address),'callee-private stack is outside this ABI'
            admit_file(pc,address,width)
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['read',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            assert not memory.stack(address),'callee-private stack is outside this ABI'
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['write',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0]
            assert kind in(1,2,3,8,9,10)
            if kind==8:assert operand==word
            if kind==10:assert(pc,word)==(0x93588,0xd50b7423)
            if kind==8 and(pc,word)==(0x94644,0xd53be028):
                plan=arch.inputs['counter_observations']
                if plan['position']==len(plan['observations']):
                    for row in later_counters:
                        if row['position']==plan['position']:
                            plan['observations'].extend(copy.deepcopy(row['observations']))
                            counter_admissions.append(copy.deepcopy(row));break
            memory.pc=pc
            out[0]=arch.operation(pc,word,operand if kind in(9,10)else 0,0);return 1
        except KeyError as e:strict.append(['action',kind,pc,operand,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Invoke
    def invoke(_,call,out):
        # Known hooks are executed inside the C composition, not returned
        # from this boundary. Every remaining external method is strict.
        invokes.append(plain(call.contents));out.contents.status=4
        out.contents.stop=call.contents.target;out.contents.daif=arch.values['daif'];return 0
    bus=Bus(None,read,read,write,action);result=Result()
    if args.cached_reference:
        observed=load(cache);status=observed['status'];blob=bytes.fromhex(observed['result_bytes'])
        assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,strict,errors,invokes=[observed[n]for n in ('accesses','strict','errors','invokes')]
        admissions=observed['admissions'];memory.ranges=tuple(map(tuple,observed['file_data_ranges']))
        counter_admissions=observed['counter_admissions']
        arch.restore(observed['architecture'])
        memory.blocks=[(number(row['address']),bytearray.fromhex(row['data']))for row in observed['final_ram']]
    else:
        status=lib.runtime_environment_initialize(C.byref(bus),config,0x7cac,bank['values']['daif'],1,invoke,None,C.byref(result))
        compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),
            accesses=accesses,strict=strict,errors=errors,invokes=invokes,admissions=admissions,
            counter_admissions=counter_admissions,
            file_data_ranges=list(memory.ranges),
            architecture=arch.state(),final_ram=snapshot(memory)))
    assert not errors,errors
    expected_error=target['error'];expected_stop=number(target['frame']['pc'])
    assert result.stop==expected_stop,(plain(result),target['frame'])
    if not expected_error:
        assert(status,result.status,result.returned)==(0,0,1),plain(result)
        assert not strict and not invokes,(strict,invokes)
        assert result.value==number(target['frame']['x'][0])
    else:
        assert status==result.status==expected_error,(plain(result),target['error'])
        assert not result.returned and result.missing==number(target['detail'])
    expected=[r for r in rows if not fetch(r)and r[0]in('r','w')and not memory.stack(r[2])]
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
            assert data[lo-base:hi-base]==wanted_data[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi));compared+=hi-lo
    assert arch.state()==target['architecture'],'complete architecture bank/events/inputs/domain'
    assert first['initial_device_io']==target['device_io'],'Device unchanged'
    assert result.daif==arch.values['daif']
    checks=dict(status='PASS_SAME_RESET_CENVIRONMENT_C',scope=['0x7ca4',hex(expected_stop)],
        environment=hex(config),pools=[hex(v)for v in result.pools],heap_resource=hex(result.heap_resource),
        tree_resource=hex(result.tree_resource),print_lock=hex(result.print_lock),allocations=result.allocations,
        ordered_nonstack_reads=sum(r[0]=='r'for r in accesses),ordered_nonstack_writes=sum(r[0]=='w'for r in accesses),
        complete_nonstack_RAM_bytes=compared,complete_architecture_Device_equal=True,
        original_fetches_in_scope=sum(fetch(r)for r in rows),
        guest_instructions=0,Unicorn_runs=0,old_C_replay=0,new_RAM_inputs=0,new_register_inputs=0,
        allocation_return_services=0,callee_write_replay=0,returned=bool(result.returned))
    checks['explicit_late_file_admissions']=admissions
    checks['explicit_late_counter_admissions']=counter_admissions
    save(args.output/'checks.json',checks)
    print({k:v for k,v in checks.items()if k not in('explicit_late_counter_admissions','explicit_late_file_admissions')},
        dict(late_file_admissions=len(admissions),late_counter_admissions=len(counter_admissions)))
if __name__=='__main__':main()
