"""One new same-Bus channel handshake C prefix, with timed explicit inputs."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_environment_check import ScalarMemory,Call,Invoke
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_peripherals import Architecture,FiniteASC
from mmu_runtime_thread_svc_check import number,beats
from mmu_runtime_thread_schedule_check import intervals
import mmu_runtime_io as io

class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value config stop missing width daif reads writes actions gpio_object gpio_calls boot_stub boot_stub_length handshake_flags'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def check(args):
    args.output=args.output or args.targets/'C';args.output.mkdir(parents=True,exist_ok=True)
    cache=args.output/'C-target.json.gz'
    assert cache.exists()==args.cached_reference,'execute this new input once, then compare the retained C result'
    source=load(args.targets/'source.json')
    names=args.target or source['runtime_channel_handshake_stages']
    stages=[load(args.targets/(name if name.endswith('.json.gz')else name+'.json.gz'))for name in names]
    first,target=stages[0],stages[-1]
    assert number(first['initial_frame']['pc'])==0x7d5c
    assert target['error']not in(2,8),'finish code binding/budget continuation first'
    rows=[row for stage in stages for row in stage['accesses']]
    bank=first['initial_architecture'];registers=[number(v)for v in first['initial_frame']['x']]
    declared=set(tuple(map(number,r))for r in first['file_data_ranges']);late_files=[];late_ports=[]
    for name,stage in zip(names,stages,strict=True):
        for bounds in stage['file_data_ranges']:
            bounds=tuple(map(number,bounds))
            if bounds not in declared:
                late_files.append(dict(pc=number(stage['initial_frame']['pc']),range=list(bounds),stage=name,
                    source='saved explicit unpatched cold-file declaration at the original strict read'))
                declared.add(bounds)
    for name,before,after in zip(names[1:],stages,stages[1:]):
        assert before['frame']==after['initial_frame'],'same live Frame must continue'
        assert before['ram_overlay']==after['initial_ram'],'same live RAM must continue'
        assert all(after['initial_architecture'][key]==value for key,value in before['architecture'].items()),'no new architecture inputs in this scope'
        if before['device_io']!=after['initial_device_io']:
            old,new=before['device_io']['port'],after['initial_device_io']['port']
            assert old['position']==new['position'] and old['transactions']==new['transactions']
            oldplan=old.get('continuation_transactions',[]);newplan=new.get('continuation_transactions',[])
            assert newplan[:len(oldplan)]==oldplan and len(newplan)>len(oldplan)
            assert all(row['operation']=='w' and 'read32'not in row and 'read64'not in row for row in newplan[len(oldplan):]),'this scope admits output sinks only'
            assert {k:v for k,v in old.items()if k!='continuation_transactions'}=={k:v for k,v in new.items()if k!='continuation_transactions'}
            late_ports.append(dict(stage=name,pc=number(after['initial_frame']['pc']),before=before['device_io'],
                admitted=after['initial_device_io'],added=newplan[len(oldplan):]))
    compressed(args.output/'input.json.gz',dict(
        hypothesis='the original caller publishes channel callbacks then writes the seven real GPIO arguments and polls only the explicit Device interface',
        scope=['0x7d5c',target['frame']['pc']],target_stages=names,initial_frame=first['initial_frame'],
        initial_ram=first['initial_ram'],initial_architecture=bank,initial_device_io=first['initial_device_io'],
        file_data_ranges=first['file_data_ranges'],later_file_declarations=late_files,later_Device_output_declarations=late_ports,
        function_ABI='complete nonstack RAM and ordered Normal/Device accesses, architecture/domain/inputs, strict stop; private stack remains C local',
        native_observation=False,new_Device_read_values=0,foreign_RAM_imported=False,
        guest_instructions=0,Unicorn_runs=0,old_C_replay=0,callee_write_replay=0))
    directory=Path(__file__).parent;library=args.output/'reference.so'
    if not args.cached_reference:
        command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(directory/(name+'.c'))for name in ('mmu_runtime_channel_handshake','mmu_runtime_gpio_io','mmu_runtime_memory')]+['-o',str(library)]
        built=subprocess.run(command,text=True,capture_output=True)
        (args.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
        lib=C.CDLL(str(library.resolve()))
        lib.runtime_channel_handshake_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        lib.runtime_channel_handshake_reference.restype=C.c_int
    memory=ScalarMemory(first,source,args.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(bank);arch.bus=memory;memory.arch=arch
    memory.pc=0;memory.code={};memory.accesses=[];memory.walk_count=0;memory.mmio_writes=[]
    io.restore(memory,first['initial_device_io'],FiniteASC)
    accesses=[];strict=[];errors=[];invokes=[];admissions=[];port_admissions=[]
    def admit_file(pc,address,width):
        if not late_files:return
        pa=memory.pa(address,'r')
        for row in late_files:
            lo,hi=row['range']
            if lo<=pa and pa+width<=hi and not any(a<=pa and pa+width<=b for a,b in memory.ranges):
                assert pc==row['pc'],('file bytes used before real admission',hex(pc),row)
                assert not any(max(lo,base)<min(hi,base+len(block))for base,block in memory.blocks),'cold file shadows live RAM'
                memory.ranges=tuple(memory.ranges)+((lo,hi),)
                admissions.append(dict(**row,address=hex(address),physical=hex(pa),width=width))
    def admit_port(pc,address,width,operation):
        for row in late_ports:
            if any(saved['stage']==row['stage']for saved in port_admissions):continue
            event=row['added'][0]
            if (pc,address,width,operation)==(row['pc'],event['VA'],event['width'],event['operation']):
                assert memory.device_io.state()==row['before'],'port admission needs exact original exhausted port'
                request=memory.device_io.request(address,width,operation)
                assert request=={key:event[key]for key in ('pc','VA','PA','width','operation','MAIR')}
                io.restore(memory,row['admitted'],FiniteASC)
                port_admissions.append(dict(stage=row['stage'],pc=hex(pc),added=copy.deepcopy(row['added'])))
    @Read
    def read(_,pc,address,width,out):
        try:
            assert not memory.stack(address),'private stack is outside this function ABI'
            memory.pc=pc;admit_file(pc,address,width);admit_port(pc,address,width,'r')
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['read',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Read
    def physical(_,pc,address,width,out):
        try:out[0]=int.from_bytes(memory.physical(address,width),'little');return 1
        except KeyError:return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            assert not memory.stack(address),'private stack is outside this function ABI'
            memory.pc=pc;admit_port(pc,address,width,'w')
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as error:strict.append(['write',pc,address,width,str(error)]);return 0
        except Exception as error:errors.append(repr(error));return 0
    @Action
    def action(_,kind,pc,operand,out):
        errors.append(('unexpected architecture action',kind,pc,operand));return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4
        out.contents.stop=call.contents.target;out.contents.daif=arch.values['daif'];return 0
    bus=Bus(None,read,physical,write,action);result=Result()
    if args.cached_reference:
        observed=load(cache);status=observed['status'];blob=bytes.fromhex(observed['result_bytes'])
        assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob))
        accesses,strict,errors,invokes=[observed[key]for key in ('accesses','strict','errors','invokes')]
        admissions,port_admissions=observed['admissions'],observed['port_admissions']
        arch.restore(observed['architecture']);memory.ranges=tuple(map(tuple,observed['file_data_ranges']))
        memory.blocks=[(number(row['address']),bytearray.fromhex(row['data']))for row in observed['final_ram']]
        io.restore(memory,observed['device_io'],FiniteASC)
    else:
        status=lib.runtime_channel_handshake_reference(C.byref(bus),(U*31)(*registers),number(first['initial_frame']['sp']),
            bank['values']['daif'],1,invoke,None,C.byref(result))
        compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),accesses=accesses,
            strict=strict,errors=errors,invokes=invokes,admissions=admissions,port_admissions=port_admissions,
            file_data_ranges=list(memory.ranges),architecture=arch.state(),device_io=memory.device_io.state(),final_ram=snapshot(memory)))
    assert not errors,errors
    expected_stop=number(target['frame']['pc']);assert result.stop==expected_stop,(plain(result),target['frame']['pc'])
    assert not result.returned and result.missing==number(target['detail'])
    assert status==result.status and status in(1,2),plain(result)
    assert len(strict)==1 and not invokes,(strict,invokes)
    fault=strict[0];assert fault[1:4]==[expected_stop,number(target['detail']),result.width]
    # The Native runner reports missing writes with error1; C preserves read/write status.
    assert result.status==(2 if fault[0]=='write'else 1) and target['error']==1
    actual,wanted=beats(accesses),beats([row for row in rows if not fetch(row)and row[0]in('r','w')and not memory.stack(row[2])])
    if actual!=wanted:
        i=next((i for i,(a,b)in enumerate(zip(actual,wanted))if a!=b),min(len(actual),len(wanted)))
        save(args.output/'first-access-difference.json',dict(index=i,actual=actual[max(0,i-3):i+8],
            expected=wanted[max(0,i-3):i+8],counts=[len(actual),len(wanted)]))
        raise AssertionError(('complete ordered nonstack accesses',i,len(actual),len(wanted)))
    compared=0
    for(base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==number(row['address']);wanted_data=bytes.fromhex(row['data']);assert len(data)==len(wanted_data)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==wanted_data[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi));compared+=hi-lo
    assert arch.state()==target['architecture'],'complete bank/events/inputs/domain'
    assert memory.device_io.state()==target['device_io'],'complete finite Device ledger/transactions'
    assert result.daif==arch.values['daif']
    assert len(admissions)==len(late_files) and len(port_admissions)==len(late_ports)
    checks=dict(status='PASS_SAME_RESET_CHANNEL_HANDSHAKE_PREFIX_C',scope=['0x7d5c',hex(expected_stop)],
        config=hex(result.config),GPIO=hex(result.gpio_object),successful_GPIO_calls=result.gpio_calls,
        strict_operation=fault[0],strict_address=hex(result.missing),strict_width=result.width,
        helper_address=hex(result.boot_stub),helper_length=result.boot_stub_length,handshake_flags=hex(result.handshake_flags),
        ordered_nonstack_reads=sum(row[0]=='r'for row in accesses),ordered_nonstack_writes=sum(row[0]=='w'for row in accesses),
        complete_nonstack_RAM_bytes=compared,complete_architecture_Device_equal=True,
        timed_file_admissions=len(admissions),timed_Device_output_admissions=len(port_admissions),
        Device_position=[first['initial_device_io']['port']['position'],target['device_io']['port']['position']],
        original_instruction_fetches=sum(fetch(row)for row in rows),
        original_executed_instructions=sum(row['instructions']for row in load(args.targets/'checks.json')['rows']if row['stage']in names),
        native_observation=False,new_Device_read_values=0,
        guest_instructions=0,Unicorn_runs=0,old_C_replay=0,callee_write_replay=0)
    save(args.output/'checks.json',checks);print(checks);return checks

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-channel-handshake'))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--target',action='append')
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--cached-reference',action='store_true')
    check(parser.parse_args())
