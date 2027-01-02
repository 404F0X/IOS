"""Only saved new class-constructor/wrapper inputs; old resource cases cached."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from driver_resource_metaclass import B,META,STACK,RETURN,auth
from driver_resource_map_check import Result
from driver_shared_resource_check import PAC,Invoke
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,default=Path('../../ane-driver-resource-metaclass'))
    p.add_argument('--rerun-failed',action='store_true')
    a=p.parse_args();out=a.directory/'C';out.mkdir(exist_ok=True)
    inputs=load(a.directory/'inputs.json.gz');targets=load(a.directory/'targets.json.gz');source=load(a.directory/'source.json')
    words={pc:int.from_bytes(bytes.fromhex(raw),'little')for pc,raw,*_ in source['words']}
    path=out/'reference.so';d=Path(__file__).parent
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(d/'driver_resource_metaclass.c'),str(d.parent/'typed_heap/iomalloc_type.c'),'-o',str(path)],capture_output=True,text=True)
    (out/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    library=C.CDLL(str(path.resolve()));fn=library.driver_resource_metaclass_chain_reference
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
        accesses=[];events=[];architecture=[];pending=[];strict=[];errors=[];phases=[]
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
            strict.append([3,pc,operand,8]);return 0
        @PAC
        def pac(_,pc,word,pointer,modifier,result):
            try:
                assert words[pc]==word,(hex(pc),hex(words[pc]),hex(word))
                value=auth(word,pointer,modifier);result[0]=value
                events.append(dict(pc=pc,word=word,pointer=pointer,modifier=modifier,value=value));return 1
            except KeyError:strict.append([3,pc,pointer,8]);return 0
            except BaseException as e:errors.append(repr(e));return 0
        @Invoke
        def invoke(_,ptr,result):
            call=ptr.contents;pending.append(plain(call));r=result.contents
            r.status=4;r.stop=call.function.target;r.missing=r.stop;r.returned=0
            strict.append([4,r.stop,r.stop,0]);return 0
        result=Result()
        if cache.exists():
            observed=load(cache);blob=bytes.fromhex(observed['result_bytes']);assert len(blob)==C.sizeof(result);C.memmove(C.byref(result),blob,len(blob));status=observed['status']
            accesses,events,architecture,pending,strict,errors,phases=[observed[n]for n in('accesses','events','architecture','pending','strict','errors','phases')]
            memory={r['address']+j:b for r in observed['blocks']for j,b in enumerate(bytes.fromhex(r['data']))}
        else:
            bus=Bus(None,read,read,write,action);registers=(U*31)(*c['registers'])
            status=fn(C.byref(bus),c['entry'],registers,c['sp'],pac,invoke,None,C.byref(result))
            phases.append(dict(entry=c['entry'],result=plain(result)))
            if 'phase2_entry'in c:
                # Independent caller ABI after actual writer return. Only the
                # same live RAM is retained; no target-final RAM/GPR is read.
                if status==0 and result.core.returned:
                    registers=(U*31)(*([0]*30+[RETURN]))
                    status=fn(C.byref(bus),c['phase2_entry'],registers,c['sp']+0x10,pac,invoke,None,C.byref(result))
                    phases.append(dict(entry=c['phase2_entry'],result=plain(result)))
            observed=dict(status=status,result=plain(result),result_bytes=bytes(result).hex(),accesses=accesses,events=events,
                architecture=architecture,pending=pending,strict=strict,errors=errors,phases=phases,
                blocks=[dict(address=r['address'],data=bytes(memory[r['address']+j]for j in range(len(bytes.fromhex(r['data'])))).hex())for r in c['blocks']],saved_before_comparison=True)
            compressed(cache,observed)
        core=result.core;assert not errors,(name,errors)
        assert status==core.status==target['status']and core.stop==target['stop'],(name,plain(result),target['strict'])
        assert strict==target['strict'],(name,'strict',strict,target['strict'])
        actual=beats([r for r in accesses if not stack(r[2])]);expected=beats([r for r in target['accesses']if not stack(r[2])])
        if actual!=expected:
            j=next((j for j,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
            save(out/(name+'-difference.json'),dict(index=j,actual=actual[max(0,j-3):j+8],expected=expected[max(0,j-3):j+8],counts=[len(actual),len(expected)]))
            raise AssertionError((name,'ordered nonstack RAM',j))
        total=0
        for r in target['blocks']:
            if not stack(r['address']):
                data=bytes.fromhex(r['data']);total+=len(data)
                assert bytes(memory[r['address']+j]for j in range(len(data)))==data,(name,'complete nonstack RAM')
        assert events==target['events']and architecture==target['architecture_events'],(name,'actual PAuth/MRS')
        assert not target['Device']and not pending and not core.returned,(name,'strict native boundary')
        if 'phase2_entry'in c:
            assert len(phases)==2 and phases[0]['result']['core']['returned']
            assert any(e['pc']==B+0x8f088bc for e in events),'actual dynamic PACDA writer'
            assert any(e['pc']==B+0x8ea7a98 for e in events),'actual wrapper IA authentication'
            assert len(bytes.fromhex(next(r['data']for r in c['blocks']if r['address']==META)))==8,'base fields stay absent'
        report=dict(name=name,status='PASS_NEW_ORIGINAL_WORDS_AND_C',original_instructions=target['instructions'],
            stop=hex(core.stop),missing=hex(core.missing),width=core.width,ordered_nonstack_beats=len(actual),nonstack_RAM_bytes=total,
            PAuth_operations=len(events),actual_dynamic_writer_then_wrapper='phase2_entry'in c,
            successful_allocator_or_base_constructor_services=0,old_input_replays=0)
        save(report_path,report);reports.append(report)
    checks=dict(status='PASS_AP_RESOURCE_METACLASS_IDENTITY_WRITER_AND_WRAPPER',cases=reports,new_ABIs=len(reports),
        new_original_instructions=sum(r['original_instructions']for r in reports),old_eleven_map_cases_replayed=0,
        successful_allocator_or_base_constructor_services=0,native_AP_Bus_modified=False,
        complete_OSMetaClass_startup=False,real_instance_allocation=False)
    save(a.directory/'checks.json',checks);print({k:v for k,v in checks.items()if k!='cases'})
if __name__=='__main__':main()
