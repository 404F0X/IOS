"""Compare only saved new strict factory/interior ABIs with independent C."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
from driver_shared_resource import B,STACK,auth
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Callee
from mmu_runtime_thread_svc_check import beats

class FactoryCall(C.Structure):_fields_=[('function',Call),('sp',U)]
class Result(C.Structure):
    _fields_=[(name,U)for name in'value stop missing width reads writes authentications calls record record_bytes'.split()]+[
        ('pending',FactoryCall),('status',C.c_uint),('returned',C.c_uint)]
PAC=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,U,C.POINTER(U))
Invoke=C.CFUNCTYPE(C.c_int,C.c_void_p,C.POINTER(FactoryCall),C.POINTER(Callee))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,default=Path('../../ane-driver-shared-resource'))
    p.add_argument('--rerun-failed',action='store_true')
    a=p.parse_args();out=a.directory/'C';out.mkdir(exist_ok=True)
    cases=load(a.directory/'inputs.json.gz');targets=load(a.directory/'targets.json.gz')
    source=load(a.directory/'source.json');bound={pc:int.from_bytes(bytes.fromhex(raw),'little')for pc,raw,*_ in source['words']}
    path=out/'reference.so';d=Path(__file__).parent
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'driver_shared_resource.c'),'-o',str(path)],capture_output=True,text=True)
    (out/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    lib=C.CDLL(str(path.resolve()));fn=lib.driver_shared_resource_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,PAC,Invoke,C.c_void_p,C.POINTER(Result)]
    fn.restype=C.c_int;reports=[]
    def stack(address):return STACK<=address<STACK+0x2000
    for case in cases:
        name=case['name'];target=targets[name];cache=out/(name+'-C-target.json.gz');report_path=out/(name+'-checks.json')
        # The first capture's generic invalid hook called an unmapped fetch a
        # write. Reclassify only a proved original BL target using immutable
        # raw PC/LR and its bound raw word. No target CPU/RAM is re-executed.
        if target['status']==2 and target['strict']==[[2,target['stop'],target['stop'],4]]:
            raw_target=target;target=copy.deepcopy(target);f=target['frame'];call_pc=f['x'][30]-4
            word=bound[call_pc];assert word>>26==0b100101,'actual original BL required'
            delta=(word&0x3ffffff)<<2
            if delta&(1<<27):delta-=1<<28
            assert(call_pc+delta)&((1<<64)-1)==target['stop']==f['pc']
            target['status']=4;target['strict']=[[4,target['stop'],target['stop'],0]]
            target['pending']=[dict(pc=call_pc,target=target['stop'],arguments=f['x'][:8],return_pc=f['x'][30],sp=f['sp'])]
            save(out/(name+'-fetch-classification.json'),dict(reason='bound BL to unmapped external code, not a data write',
                original_target_retained=True,original_BL_PC=hex(call_pc),word=hex(word),raw_strict=raw_target['strict'],corrected_strict=target['strict'],pending=target['pending']))
        if report_path.exists():reports.append(load(report_path));continue
        if cache.exists()and a.rerun_failed:
            n=1
            while cache.with_name(cache.name+'.failed-'+str(n)).exists():n+=1
            cache.rename(cache.with_name(cache.name+'.failed-'+str(n)))
        blocks=[(r['address'],bytearray.fromhex(r['data']))for r in case['blocks']]
        accesses=[];events=[];strict=[];pending=[];errors=[]
        def get(address,width):
            for base,data in blocks:
                if base<=address and address+width<=base+len(data):return bytes(data[address-base:address-base+width])
            raise KeyError((address,width))
        def put(address,data):
            for base,block in blocks:
                if base<=address and address+len(data)<=base+len(block):block[address-base:address-base+len(data)]=data;return
            raise KeyError((address,len(data)))
        @Read
        def read(_,pc,address,width,result):
            try:data=get(address,width);result[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
            except KeyError:strict.append([1,pc,address,width]);return 0
            except BaseException as e:errors.append(repr(e));return 0
        @Write
        def write(_,pc,address,width,value):
            try:data=value.to_bytes(width,'little');put(address,data);accesses.append(['w',pc,address,width,data.hex()]);return 1
            except KeyError:strict.append([2,pc,address,width]);return 0
            except BaseException as e:errors.append(repr(e));return 0
        @Action
        def action(*args):errors.append('unexpected mapper action');return 0
        @PAC
        def pac(_,pc,word,pointer,modifier,result):
            try:
                assert bound[pc]==word,(hex(pc),hex(bound[pc]),hex(word))
                value=auth(word,pointer,modifier);result[0]=value
                events.append(dict(pc=pc,word=word,pointer=pointer,modifier=modifier,value=value));return 1
            except KeyError:strict.append([3,pc,pointer,8]);return 0
            except BaseException as e:errors.append(repr(e));return 0
        @Invoke
        def invoke(_,ptr,result):
            call=ptr.contents;pending.append(plain(call));c=call.function
            result.contents.stop=c.target;result.contents.missing=c.target;result.contents.width=0;result.contents.status=4;result.contents.returned=0
            strict.append([4,c.target,c.target,0]);return 0
        result=Result()
        if cache.exists():
            observed=load(cache);blob=bytes.fromhex(observed['result_bytes']);assert len(blob)==C.sizeof(result)
            C.memmove(C.byref(result),blob,len(blob));status=observed['status']
            accesses,events,strict,pending,errors=[observed[n]for n in('accesses','events','strict','pending','errors')]
            blocks=[(r['address'],bytearray.fromhex(r['data']))for r in observed['blocks']]
        else:
            bus=Bus(None,read,read,write,action);regs=(U*31)(*case['registers'])
            status=fn(C.byref(bus),case['entry'],regs,case['sp'],pac,invoke,None,C.byref(result))
            observed=dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),
                accesses=accesses,events=events,strict=strict,pending=pending,errors=errors,
                blocks=[dict(address=base,data=bytes(data).hex())for base,data in blocks],output_saved_before_comparison=True)
            compressed(cache,observed)
        assert not errors,(name,errors)
        assert status==result.status==target['status'],(name,'status',plain(result),target['strict'])
        assert result.stop==target['stop']and strict==target['strict'],(name,'strict',plain(result),strict,target['strict'])
        actual=beats([r for r in accesses if not stack(r[2])]);expected=beats([r for r in target['accesses']if not stack(r[2])])
        if actual!=expected:
            j=next((j for j,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
            save(out/(name+'-difference.json'),dict(index=j,actual=actual[max(0,j-3):j+8],expected=expected[max(0,j-3):j+8],counts=[len(actual),len(expected)]))
            raise AssertionError((name,'ordered nonstack effects',j,len(actual),len(expected)))
        for(base,data),r in zip(blocks,target['blocks'],strict=True):
            if not stack(base):assert bytes(data).hex()==r['data'],(name,'full nonstack RAM',hex(base))
        assert events==target['events'],(name,'actual PAC operations',events,target['events'])
        if target['pending']:
            assert len(pending)==len(target['pending'])==1
            original=target['pending'][0];call=result.pending.function
            assert(call.pc,call.target,call.return_pc,result.pending.sp)==(original['pc'],original['target'],original['return_pc'],original['sp'])
            for j in range(8):
                if call.defined_argument_mask>>j&1:assert call.arguments[j]==original['arguments'][j],(name,'argument',j,hex(call.arguments[j]),hex(original['arguments'][j]))
        else:assert not pending
        if name.startswith('publish72-'):
            output=case['registers'][21] # actual out pointer is stack+40; retain source independently
            output=int.from_bytes(next(bytes.fromhex(r['data'])[case['sp']+0x40-r['address']:case['sp']+0x48-r['address']]
                for r in case['blocks']if r['address']<=case['sp']+0x40<r['address']+len(bytes.fromhex(r['data']))),'little')
            pointer=int.from_bytes(get(output,8),'little');assert pointer==result.record and result.record_bytes==0x48
            expected_record=next(bytes.fromhex(r['data'])[case['sp']+0x50-r['address']:case['sp']+0x98-r['address']]
                for r in case['blocks']if r['address']<=case['sp']+0x50<r['address']+len(bytes.fromhex(r['data'])))
            assert get(pointer,0x48)==expected_record,(name,'all72 published record bytes including high64 fields')
        report=dict(name=name,status='PASS_TARGET_WORDS_AND_C',instructions=target['instructions'],stop=hex(result.stop),
            missing=hex(result.missing),width=result.width,ordered_nonstack_beats=len(actual),
            authentications=len(events),record=hex(result.record),record_bytes=result.record_bytes,
            successful_allocator_map_callee_services=0,Device_inputs=0,old_input_replays=0,
            function_ABI=True,private_stack_Frame_not_claimed=True)
        save(report_path,report);reports.append(report)
    checks=dict(status='PASS_AP_SHARED_RESOURCE_STRICT_FACTORY_AND_PUBLICATION',cases=reports,
        new_original_instructions=sum(r['instructions']for r in reports),new_ABIs=len(reports),
        complete_factory_source_bound=True,full_native_factory_returned=False,
        native_AP_Bus_modified=False,successful_allocation_map_callee_services=0,old_tests_replayed=0,
        record_bytes=0x48,targets_saved_before_C=True)
    save(a.directory/'checks.json',checks);print({k:v for k,v in checks.items()if k!='cases'})
if __name__=='__main__':main()
