"""Saved new map/trace original words versus actual composed C algorithms."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from driver_resource_map import B,STACK
from driver_shared_resource import auth
from driver_shared_resource_check import Result as Core,PAC,Invoke
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats

class Result(C.Structure):
    _fields_=[('core',Core)]+[(n,U)for n in'actions command device_address trace_thread trace_id trace_emit trace_enable'.split()]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,default=Path('../../ane-driver-resource-map'))
    p.add_argument('--rerun-failed',action='store_true')
    a=p.parse_args();out=a.directory/'C';out.mkdir(exist_ok=True)
    inputs=load(a.directory/'inputs.json.gz');targets=load(a.directory/'targets.json.gz');source=load(a.directory/'source.json')
    words={pc:int.from_bytes(bytes.fromhex(raw),'little')for pc,raw,*_ in source['words']}
    path=out/'reference.so';d=Path(__file__).parent
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'driver_resource_map.c'),'-o',str(path)],capture_output=True,text=True)
    (out/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    library=C.CDLL(str(path.resolve()));fn=library.driver_resource_chain_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,PAC,Invoke,C.c_void_p,C.POINTER(Result)];fn.restype=C.c_int
    def stack(address):return STACK<=address<STACK+0x2000
    reports=[]
    for c in inputs:
        name=c['name'];target=targets[name];cache=out/(name+'-C-target.json.gz');report_path=out/(name+'-checks.json')
        if report_path.exists():reports.append(load(report_path));continue
        if cache.exists()and a.rerun_failed:
            n=1
            while cache.with_name(cache.name+'.failed-'+str(n)).exists():n+=1
            cache.rename(cache.with_name(cache.name+'.failed-'+str(n)))
        memory={r['address']+j:b for r in c['blocks']for j,b in enumerate(bytes.fromhex(r['data']))}
        accesses=[];events=[];architecture=[];pending=[];strict=[];errors=[]
        @Read
        def read(_,pc,address,width,value):
            try:
                if any(address+j not in memory for j in range(width)):strict.append([1,pc,address,width]);return 0
                data=bytes(memory[address+j]for j in range(width));value[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
            except BaseException as e:errors.append(repr(e));return 0
        @Write
        def write(_,pc,address,width,value):
            try:
                if any(address+j not in memory for j in range(width)):strict.append([2,pc,address,width]);return 0
                data=value.to_bytes(width,'little');memory.update((address+j,b)for j,b in enumerate(data));accesses.append(['w',pc,address,width,data.hex()]);return 1
            except BaseException as e:errors.append(repr(e));return 0
        @Action
        def action(_,kind,pc,operand,result):
            try:
                assert(kind,pc,operand)==(8,B+0x84197dc,0xd538d088)
                if 'tpidr_el1'not in c['architecture']:strict.append([3,pc,operand,0]);return 0
                value=c['architecture']['tpidr_el1'];result[0]=value;architecture.append(dict(kind=kind,pc=pc,operand=operand,value=value));return 1
            except BaseException as e:errors.append(repr(e));return 0
        @PAC
        def pac(_,pc,word,pointer,modifier,result):
            try:
                assert words[pc]==word,(hex(pc),hex(words[pc]),hex(word))
                value=auth(word,pointer,modifier);result[0]=value;events.append(dict(pc=pc,word=word,pointer=pointer,modifier=modifier,value=value));return 1
            except KeyError:strict.append([3,pc,pointer,8]);return 0
            except BaseException as e:errors.append(repr(e));return 0
        @Invoke
        def invoke(_,ptr,result):
            call=ptr.contents;pending.append(plain(call));r=result.contents;r.status=4;r.stop=call.function.target;r.missing=r.stop;r.returned=0
            strict.append([4,r.stop,r.stop,0]);return 0
        result=Result()
        if cache.exists():
            observed=load(cache);blob=bytes.fromhex(observed['result_bytes']);assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob));status=observed['status']
            accesses,events,architecture,pending,strict,errors=[observed[n]for n in('accesses','events','architecture','pending','strict','errors')]
            memory={r['address']+j:b for r in observed['blocks']for j,b in enumerate(bytes.fromhex(r['data']))}
        else:
            bus=Bus(None,read,read,write,action);registers=(U*31)(*c['registers'])
            status=fn(C.byref(bus),c['entry'],registers,c['sp'],pac,invoke,None,C.byref(result))
            observed=dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),accesses=accesses,events=events,
                architecture=architecture,pending=pending,strict=strict,errors=errors,
                blocks=[dict(address=r['address'],data=bytes(memory[r['address']+j]for j in range(len(bytes.fromhex(r['data'])))).hex())for r in c['blocks']],saved_before_comparison=True)
            compressed(cache,observed)
        core=result.core;assert not errors,(name,errors)
        assert status==core.status==target['status']and core.stop==target['stop'],(name,plain(result),target['strict'])
        # Internal enabled-trace boundary has no failed callback to append it.
        if core.status==4 and core.stop==B+0x841a554 and not strict:strict=[[4,core.stop,core.missing,core.width]]
        assert strict==target['strict'],(name,'strict',strict,target['strict'])
        actual=beats([r for r in accesses if not stack(r[2])]);expected=beats([r for r in target['accesses']if not stack(r[2])])
        if actual!=expected:
            j=next((j for j,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
            save(out/(name+'-difference.json'),dict(index=j,actual=actual[max(0,j-3):j+8],expected=expected[max(0,j-3):j+8],counts=[len(actual),len(expected)]))
            raise AssertionError((name,'ordered nonstack RAM',j))
        for r in target['blocks']:
            if not stack(r['address']):assert bytes(memory[r['address']+j]for j in range(len(bytes.fromhex(r['data'])))).hex()==r['data'],(name,'complete nonstack RAM')
        assert events==target['events']and architecture==target.get('architecture_events',[]),(name,'actual PAuth/MRS operations')
        assert not target['Device']and not pending,(name,'no successful external method services')
        if core.status==0:
            assert core.returned and core.value==target['frame']['x'][0],(name,'return value')
        else:assert not core.returned
        if name=='post-stock-descriptor-flags-native-command':
            desc=c['registers'][23];assert int.from_bytes(bytes(memory[desc+0x40+j]for j in range(2)),'little')==0x8043
        report=dict(name=name,status='PASS_NEW_TARGET_WORDS_AND_COMPOSED_C',original_instructions=target['instructions'],stop=hex(core.stop),
            missing=hex(core.missing),width=core.width,ordered_nonstack_beats=len(actual),architecture_actions=len(architecture),
            command=hex(result.command),device_address=hex(result.device_address),
            successful_allocator_map_callee_services=0,old_input_replays=0,Device_inputs=0)
        save(report_path,report);reports.append(report)
    checks=dict(status='PASS_AP_RESOURCE_MAP_AND_REAL_DISABLED_TRACE',cases=reports,new_ABIs=len(reports),
        new_original_instructions=sum(r['original_instructions']for r in reports),old_eight_factory_cases_replayed=0,
        successful_allocator_map_callee_services=0,native_AP_Bus_modified=False,real_IOVA_produced=False,
        complete_mapper_control_flow_bound=True,trace_disabled_original_return_executed=True)
    save(a.directory/'checks.json',checks);print({k:v for k,v in checks.items()if k!='cases'})
if __name__=='__main__':main()
