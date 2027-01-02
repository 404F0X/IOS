"""New bounded AP cases: retained original words versus executable C, no AP boot."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from driver_handshake import B,STACK
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_thread_svc_check import beats

class Result(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads writes actions offset handshake device_address'.split()]+[
        ('pending',Call),('status',C.c_uint),('returned',C.c_uint)]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,default=Path('../../ane-driver-handshake'))
    p.add_argument('--rerun-failed',action='store_true')
    a=p.parse_args();out=a.directory/'C';out.mkdir(parents=True,exist_ok=True)
    source=load(a.directory/'source.json');cases=load(a.directory/'inputs.json.gz');targets=load(a.directory/'targets.json.gz')
    libpath=out/'reference.so';d=Path(__file__).parent
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'driver_handshake.c'),'-o',str(libpath)],capture_output=True,text=True)
    (out/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    lib=C.CDLL(str(libpath.resolve()));fn=lib.driver_handshake_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
    reports=[]
    for c in cases:
        name=c['name'];target=targets[name];check=out/(name+'-checks.json');cache=out/(name+'-C-target.json.gz')
        if check.exists():reports.append(load(check));continue
        if cache.exists()and a.rerun_failed:
            n=1
            while cache.with_name(cache.name+'.failed-'+str(n)).exists():n+=1
            cache.rename(cache.with_name(cache.name+'.failed-'+str(n)))
        blocks=[(r['address'],bytearray.fromhex(r['data']))for r in c['blocks']]
        accesses=[];events=[];calls=[];errors=[];strict=[];device=[]
        def stack(address):return STACK<=address<STACK+0x2000
        def get(address,width):
            for base,data in blocks:
                if base<=address and address+width<=base+len(data):return bytes(data[address-base:address-base+width])
            raise KeyError((address,width))
        def put(address,data):
            for base,block in blocks:
                if base<=address and address+len(data)<=base+len(block):block[address-base:address-base+len(data)]=data;return
            raise KeyError((address,len(data)))
        @Read
        def read(_,pc,address,width,value):
            try:
                data=get(address,width);accesses.append(['r',pc,address,width,data.hex()]);value[0]=int.from_bytes(data,'little');return 1
            except KeyError:strict.append(['read',pc,address,width]);return 0
            except Exception as e:errors.append(repr(e));return 0
        @Write
        def write(_,pc,address,width,value):
            try:
                data=value.to_bytes(width,'little');row=['w',pc,address,width,data.hex()]
                if address in c['device_writes']and width==4:device.append(row)
                else:put(address,data)
                accesses.append(row);return 1
            except KeyError:strict.append(['write',pc,address,width]);return 0
            except Exception as e:errors.append(repr(e));return 0
        @Action
        def action(_,kind,pc,operand,value):
            if(kind,pc,operand)!=(3,B+0x8eccb78,14)or not c['barrier_sink']:
                strict.append(['action',kind,pc,operand]);return 0
            events.append(dict(kind='DSB ST',pc=pc,after_access=len(accesses)));value[0]=0;return 1
        @Invoke
        def invoke(_,ptr,result):
            call=ptr.contents;result.contents.stop=call.target;result.contents.status=4
            if call.target==B+0x85cbe00:
                calls.append(dict(pc=call.target,arguments=list(call.arguments),return_pc=call.return_pc))
            strict.append(['callee',plain(call)]);return 0
        result=Result();bus=Bus(None,read,read,write,action)
        if cache.exists():
            observed=load(cache);blob=bytes.fromhex(observed['result_bytes']);assert len(blob)==C.sizeof(result)
            C.memmove(C.byref(result),blob,len(blob));status=observed['status']
            accesses,events,calls,errors,strict,device=[observed[n]for n in ('accesses','events','calls','errors','strict','Device')]
            blocks=[(r['address'],bytearray.fromhex(r['data']))for r in observed['final_blocks']]
        else:
            regs=(U*31)(*c['registers']);status=fn(C.byref(bus),c['entry'],regs,c['sp'],invoke,None,C.byref(result))
            compressed(cache,dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),
                accesses=accesses,events=events,calls=calls,errors=errors,strict=strict,Device=device,
                final_blocks=[dict(address=base,data=bytes(data).hex())for base,data in blocks]))
        assert not errors,(name,errors)
        assert status==result.status==target['status']and result.stop==target['stop'],(name,plain(result),target['status'],target['stop'])
        expected=[r for r in target['accesses']if not stack(r[2])or r[1]==B+0x8ecca30]
        actual=beats(accesses);wanted=beats(expected)
        if actual!=wanted:
            i=next((i for i,(x,y)in enumerate(zip(actual,wanted))if x!=y),min(len(actual),len(wanted)))
            save(out/(name+'-difference.json'),dict(index=i,actual=actual[max(0,i-3):i+6],expected=wanted[max(0,i-3):i+6],counts=[len(actual),len(wanted)]))
            raise AssertionError((name,'ordered accesses',i,len(actual),len(wanted)))
        for(base,data),r in zip(blocks,target['final_blocks'],strict=True):
            if not stack(base):assert bytes(data).hex()==r['data'],(name,'full nonstack RAM',hex(base))
        assert device==target['Device'],(name,'Device writes')
        if target['status']==0:
            assert result.returned==1 and not strict,(name,plain(result),strict)
            if name.startswith('writer-post-log'):
                initial=next(r for r in c['blocks']if r['address']==0x400000)
                pointer=result.handshake;tail=get(pointer+0x16c,8)
                assert tail==bytes.fromhex(initial['data'])[(pointer-0x400000)+0x16c:(pointer-0x400000)+0x174],'preserved tail'
                assert get(pointer+0x6c,0x100)==next(bytes.fromhex(r['data'])for r in c['blocks']if r['address']==0x500000)
            else:assert result.value==target['registers'][0],(name,'W0')
        else:
            assert not result.returned and result.pending.target==target['stop']
            assert result.pending.arguments[0]==target['registers'][0]
            assert result.pending.return_pc==target['registers'][30]
        def canonical_events(rows,ev):
            return [dict(e,after_access=len(beats([r for r in rows[:e['after_access']]if not stack(r[2])or r[1]==B+0x8ecca30])))for e in ev]
        assert canonical_events(accesses,events)==canonical_events(target['accesses'],target['events']),(name,'barrier order')
        assert [(r['pc'],r['arguments'][:4],r['return_pc'])for r in calls]==[(r['pc'],r['arguments'][:4],r['return_pc'])for r in target['calls']],(name,'strict logging entry')
        report=dict(name=name,status='PASS_NEW_AP_ORIGINAL_WORDS_AND_C',stop=hex(result.stop),
            original_instructions=target['instructions'],ordered_scalar_beats=len(actual),
            Device_writes=len(device),barriers=len(events),logging_entry_calls=len(calls),
            native_typed_stop=target['stop']==B+0x85eccdc,strict_log_stop=target['stop']==B+0x85cbe00,
            handshake=hex(result.handshake),device_address=hex(result.device_address),
            independent_software_ABI=True,native_AP_boot_runs=0,main_firmware_Bus_modified=False,old_tests_replayed=0)
        save(check,report);reports.append(report)
    checks=dict(status='PASS_NEW_AP_HANDSHAKE_AND_OFFSET_ALLOCATION',cases=reports,
        new_original_instructions=sum(r['original_instructions']for r in reports),
        original_cases=len(reports),C_cases=len(reports),native_typed_success_services=0,log_success_services=0,
        continuous_writer_through_log=False,post_log_scope='separate explicit interior ABI')
    save(a.directory/'checks.json',checks);print({k:v for k,v in checks.items()if k!='cases'})
if __name__=='__main__':main()
