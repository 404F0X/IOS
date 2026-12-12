"""Consume one new same-Bus saved System/Task/Environment return; guest0."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import load,save,fetch
from mmu_runtime_environment_check import ScalarMemory,Call,Callee,Invoke
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import Frame,frame,number,beats
from mmu_runtime_thread_schedule_check import intervals
from mmu_runtime_thread_return_check import Read as ByteRead,Write as ByteWrite,as_frame
from mmu_runtime_peripherals import Architecture

class Result(C.Structure):
    _fields_=[('frame',Frame),('pending',Call)]+[(n,U)for n in
        'daif missing width reads writes actions allocations task environment print_lock'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint)]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--targets',type=Path,default=Path('../../ane-mmu-runtime-environment-return'))
    p.add_argument('--output',type=Path)
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--cached-reference',action='store_true')
    a=p.parse_args();a.output=a.output or a.targets/'C';a.output.mkdir(parents=True,exist_ok=True)
    cache=a.output/'C-target.json.gz';assert cache.exists()==a.cached_reference
    target=load(a.targets/'actual-CEnvironment-return.json.gz');source=load(a.targets/'source.json')
    assert target['target_saved_before_check']and target['error']==0
    assert target['initial_frame']['pc']=='0x9b768'and target['frame']['pc']=='0x7cac'
    compressed(a.output/'input.json.gz',dict(
        hypothesis='the restored real System Thread unwinds the escaped factory, finishes Task registration/publication, obtains and posts the print semaphore and returns through its own saved Environment stack',
        initial_frame=target['initial_frame'],initial_ram=target['initial_ram'],
        initial_architecture=target['initial_architecture'],file_data_ranges=target['file_data_ranges'],
        input='this saved target.initial only; actual algorithms, no completed prefix RAM/results',
        ABI='full first scheduler return; then X0/SP/PC/X19..X30, nonstack RAM, shared escaped stack reads; private helper scratch stack/GPR are checked by original Unicorn',
        new_RAM_inputs=0,new_register_inputs=0,foreign_RAM=False,guest=0,Unicorn=0))
    d=Path(__file__).parent;library=a.output/'reference.so'
    names=['mmu_runtime_environment_return','mmu_runtime_thread_return','mmu_runtime_object_registry',
        'mmu_runtime_environment_hooks','mmu_runtime_sync','mmu_runtime_timer']
    if not a.cached_reference:
        cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[
            str(d/(n+'.c'))for n in names]+['-o',str(library)]
        built=subprocess.run(cmd,capture_output=True,text=True)
        (a.output/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    memory=ScalarMemory(target,source,a.payload.read_bytes())
    arch=Architecture(source['words']);arch.restore(target['initial_architecture']);arch.bus=memory;memory.arch=arch
    accesses=[];byte_accesses=[];errors=[];strict=[];invokes=[]
    def get(pc,address,width):
        data=memory.read(address,width);row=['r',pc,address,width,data.hex()];accesses.append(row);return data,row
    def put(pc,address,data):
        memory.write(address,data);row=['w',pc,address,len(data),data.hex()];accesses.append(row);return row
    @ByteRead
    def bread(_,pc,address,width,out):
        try:
            data,row=get(pc,address,width);C.memmove(out,data,width);byte_accesses.append(row);return 1
        except KeyError as e:strict.append(['byte-read',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @ByteWrite
    def bwrite(_,pc,address,width,value):
        try:byte_accesses.append(put(pc,address,C.string_at(value,width)));return 1
        except KeyError as e:strict.append(['byte-write',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Read
    def read(_,pc,address,width,out):
        try:
            assert not memory.stack(address),'private helper stack outside C ABI'
            data,_=get(pc,address,width);out[0]=int.from_bytes(data,'little');return 1
        except KeyError as e:strict.append(['read',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            assert not memory.stack(address),'private helper stack outside C ABI'
            put(pc,address,value.to_bytes(width,'little'));return 1
        except KeyError as e:strict.append(['write',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            word=arch.sites[pc][0];assert kind in(1,2,3,8,9)
            if kind==8:assert operand==word
            memory.pc=pc;out[0]=arch.operation(pc,word,operand if kind==9 else 0,0);return 1
        except KeyError as e:strict.append(['action',kind,pc,operand,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Invoke
    def invoke(_,call,out):
        invokes.append(plain(call.contents));out.contents.status=4;out.contents.stop=call.contents.target
        out.contents.daif=arch.values['daif'];return 0
    result=Result();bus=Bus(None,read,read,write,action)
    if a.cached_reference:
        observed=load(cache);blob=bytes.fromhex(observed['result_bytes']);assert len(blob)==C.sizeof(result)
        C.memmove(C.byref(result),blob,len(blob));status=observed['status']
        accesses,byte_accesses,errors,strict,invokes=[observed[n]for n in ('accesses','byte_accesses','errors','strict','invokes')]
        arch.restore(observed['architecture']);memory.blocks=[(number(r['address']),bytearray.fromhex(r['data']))for r in observed['final_ram']]
    else:
        lib=C.CDLL(str(library.resolve()));fn=lib.runtime_environment_return_reference
        fn.argtypes=[C.POINTER(Frame),U,ByteRead,ByteWrite,Action,C.c_void_p,C.POINTER(Bus),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
        initial=frame(target['initial_frame'])
        status=fn(C.byref(initial),arch.values['daif'],bread,bwrite,action,None,C.byref(bus),1,invoke,None,C.byref(result))
        compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),
            accesses=accesses,byte_accesses=byte_accesses,errors=errors,strict=strict,invokes=invokes,
            architecture=arch.state(),final_ram=snapshot(memory)))
    assert not(errors or strict or invokes),(errors,strict,invokes,plain(result))
    assert(status,result.status,result.returned)==(0,0,1),plain(result)
    final=target['frame']
    assert result.frame.pc==number(final['pc'])and result.frame.sp==number(final['sp'])
    assert result.frame.x[0]==number(final['x'][0])
    assert list(result.frame.x[19:])==list(map(number,final['x'][19:])),('callee-saved Frame',as_frame(result.frame),final)
    rows=target['accesses'];wanted=[r for r in rows if not fetch(r)and not memory.stack(r[2])]
    actual=[r for r in accesses if not memory.stack(r[2])]
    if beats(actual)!=beats(wanted):
        aa,bb=beats(actual),beats(wanted);i=next((i for i,(x,y)in enumerate(zip(aa,bb))if x!=y),min(len(aa),len(bb)))
        save(a.output/'first-access-difference.json',dict(index=i,actual=aa[max(0,i-3):i+8],expected=bb[max(0,i-3):i+8],counts=[len(aa),len(bb)]))
        raise AssertionError(('complete ordered nonstack accesses',i,len(aa),len(bb)))
    boundary=next(i for i,r in enumerate(rows)if fetch(r)and r[1]==0x9dd48)
    cboundary=next(i for i,r in enumerate(accesses)if r[1]==0x9dd50)
    assert beats(accesses[:cboundary])==beats([r for r in rows[:boundary]if not fetch(r)]),'scheduler full access prefix'
    escaped_sites={0x9dd50,0x9dd60,0x9c600,0x37c70,0x37c84,0x37c88,0x37c8c,0x37c90,0x37c94,0x1dd94,0x1dd98}
    escaped=[r for r in byte_accesses if r[1]in escaped_sites]
    expected_escaped=[r for r in rows if not fetch(r)and r[1]in escaped_sites]
    assert escaped==expected_escaped,'all escaped saved pairs and their original access PCs'
    compared=0
    for(base,data),row in zip(memory.blocks,target['ram_overlay'],strict=True):
        assert base==number(row['address']);expected=bytes.fromhex(row['data']);assert len(data)==len(expected)
        for lo,hi in intervals(base,len(data),memory.stacks):
            assert data[lo-base:hi-base]==expected[lo-base:hi-base],('complete nonstack RAM',hex(lo),hex(hi));compared+=hi-lo
    assert arch.state()==target['architecture'],'complete current architecture including finite counter plan'
    assert target['initial_device_io']==target['device_io']
    checks=dict(status='PASS_SAME_RESET_ESCAPED_TASK_ENVIRONMENT_RETURN_C',scope=['0x9b768','0x7cac'],
        task=hex(result.task),environment=hex(result.environment),print_lock=hex(result.print_lock),
        value=hex(result.frame.x[0]),sp=hex(result.frame.sp),allocations=result.allocations,
        ordered_nonstack_reads=sum(r[0]=='r'for r in actual),ordered_nonstack_writes=sum(r[0]=='w'for r in actual),
        escaped_saved_pair_reads=len(escaped),complete_nonstack_RAM_bytes=compared,
        complete_architecture=True,Device_unchanged=True,return_callee_saved_Frame=True,
        original_fetches=sum(fetch(r)for r in rows),guest=0,Unicorn=0,old_C_replay=0,new_inputs=0)
    save(a.output/'checks.json',checks);print(checks)

if __name__=='__main__':main()
