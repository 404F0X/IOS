"""Only new typed-front-end ABIs: saved raw target versus independent C."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,sys
from pathlib import Path
import iomalloc_type as raw
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
class Result(C.Structure):
    _fields_=[(n,U)for n in 'value stop missing width reads actions view zone stats selected_zone allocation_flags allocation_size'.split()]+[
        ('pending',Call),('status',C.c_uint),('returned',C.c_uint)]
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--directory',type=Path,default=Path('../../typed-iomalloc-type'))
    p.add_argument('--rerun-failed',action='store_true');a=p.parse_args();out=a.directory/'C';out.mkdir(parents=True,exist_ok=True)
    cases=raw.load(a.directory/'inputs.json.gz');targets=raw.load(a.directory/'targets.json.gz')
    library=out/'reference.so';d=Path(__file__).parent
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'iomalloc_type.c'),'-o',str(library)],capture_output=True,text=True)
    (out/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library.resolve()));fn=lib.iomalloc_type_reference
    fn.argtypes=[C.POINTER(Bus),U,U,U,U,Invoke,C.c_void_p,C.POINTER(Result)];reports=[]
    def nonstack(rows):return[r for r in rows if not raw.STACK<=r[2]<raw.STACK+0x1000]
    for c in cases:
        name=c['name'];t=targets[name];check=out/(name+'-checks.json');cache=out/(name+'-C-target.json.gz')
        if check.exists():reports.append(raw.load(check));continue
        if cache.exists()and a.rerun_failed:
            i=1
            while cache.with_name(cache.name+'.failed-'+str(i)).exists():i+=1
            cache.rename(cache.with_name(cache.name+'.failed-'+str(i)))
        blocks=[(r['address'],bytes.fromhex(r['data']))for r in c['blocks']]
        accesses=[];events=[];calls=[];errors=[];position=[0]
        @Read
        def read(_,pc,address,width,value):
            try:
                for base,data in blocks:
                    if base<=address and address+width<=base+len(data):
                        v=data[address-base:address-base+width];accesses.append(['r',pc,address,width,v.hex()]);value[0]=int.from_bytes(v,'little');return 1
                return 0
            except Exception as e:errors.append(repr(e));return 0
        @Write
        def write(*args):errors.append('unexpected nonstack writer');return 0
        @Action
        def action(_,kind,pc,operand,value):
            try:
                assert kind==8
                if position[0]>=len(c['mrs']):return 0
                r=c['mrs'][position[0]];assert(r['pc'],r['word'])==(pc,operand)
                position[0]+=1;value[0]=r['value'];events.append(dict(kind=kind,pc=pc,operand=operand,value=r['value']));return 1
            except Exception as e:errors.append(repr(e));return 0
        @Invoke
        def invoke(_,call,result):
            calls.append(plain(call.contents));result.contents.stop=call.contents.target;result.contents.status=4;return 0
        result=Result();bus=Bus(None,read,read,write,action)
        if cache.exists():o=raw.load(cache)
        else:
            status=fn(C.byref(bus),c['entry'],c['view'],c['flags'],c['return_pc'],invoke,None,C.byref(result))
            o=dict(status=status,result=plain(result),accesses=accesses,events=events,calls=calls,errors=errors,mrs_position=position[0],
                final_blocks=c['blocks'],no_allocator_success_service=True)
            raw.save(cache,o)
        r=o['result'];assert not o['errors'],o['errors']
        assert(o['status'],r['status'],r['stop'],r['missing'],r['width'])==(t['status'],t['status'],t['stop'],t['missing'],t['width']),(name,'strict result',r,t)
        assert o['accesses']==nonstack(t['accesses']),(name,'ordered reads',o['accesses'],nonstack(t['accesses']))
        assert o['events']==t['events']and o['mrs_position']==t['mrs_position'],(name,'architecture')
        assert not r['returned']and not any(z[0]=='w'for z in o['accesses'])
        assert [z for z in o['final_blocks']if z['address']!=raw.STACK]==[z for z in t['final_blocks']if z['address']!=raw.STACK],(name,'all nonstack bytes')
        if t['calls']:
            assert len(o['calls'])==len(t['calls'])==1
            q=o['calls'][0];actual=t['calls'][0];mask=q['defined_argument_mask']
            n=4 if mask==15 else 3
            assert mask in(7,15)and q['target']==actual['target']and q['return_pc']==actual['return_pc']
            assert q['pc']==t['trace'][-1]and q['arguments'][:n]==actual['arguments'][:n],(name,'callee arguments',q,actual)
        else:assert not o['calls']
        report=dict(name=name,status='PASS_NEW_RAW_WORDS_AND_INDEPENDENT_C',original_instructions=t['instructions'],stop=hex(t['stop']),
            ordered_nonstack_reads=len(o['accesses']),same_Bus_MRS=len(o['events']),allocation_success_services=0)
        raw.save(check,report);reports.append(report)
    result=dict(status='PASS_NEW_IOMALLOC_TYPE_FRONTEND',cases=reports,new_original_instructions=sum(r['original_instructions']for r in reports),
        cases_count=len(reports),original_native_Bus_modified=False,allocator_success_services=0,old_cases_replayed=0,
        scope='function ABI effects and strict callee arguments; raw words execute actual stack prologue under explicit PAC-opaque ABI')
    raw.save(a.directory/'checks.json',result);print({k:v for k,v in result.items()if k!='cases'})
if __name__=='__main__':main()
