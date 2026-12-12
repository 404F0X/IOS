"""Compare only new saved allocator continuations and their same-Bus invoke."""
from __future__ import annotations
import argparse,ctypes as C,subprocess,sys
from pathlib import Path
import iomalloc_allocator as raw
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import beats
class Result(C.Structure):
    _fields_=[(n,U)for n in 'value value2 stop missing width reads writes actions heap zone stats size flags thread cache'.split()]+[
        ('pending',Call),('status',C.c_uint),('returned',C.c_uint)]
class Context(C.Structure):
    _fields_=[('bus',C.POINTER(Bus)),('next',Invoke),('opaque',C.c_void_p),('result',C.POINTER(Result))]+[
        (n,U)for n in 'calls reads writes actions'.split()]
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,default=Path('../..'));p.add_argument('--rerun-failed',action='store_true');a=p.parse_args()
    out=a.q/'typed-iomalloc-allocator';cdir=out/'C';cdir.mkdir(exist_ok=True)
    inputs=raw.load(out/'inputs.json.gz');targets=raw.load(out/'targets.json.gz');d=Path(__file__).parent;library=cdir/'reference.so'
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(d/'iomalloc_allocator.c'),'-o',str(library)],capture_output=True,text=True)
    (cdir/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library.resolve()));fn=lib.iomalloc_allocator_invoke
    fn.argtypes=[C.c_void_p,C.POINTER(Call),C.c_void_p]
    class Callee(C.Structure):
        _fields_=[(n,U)for n in 'value stop missing width daif'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
    reports=[]
    for c in inputs:
        name=c['name'];t=targets[name];check=cdir/(name+'-checks.json');cache=cdir/(name+'-C-target.json.gz')
        if check.exists():reports.append(raw.load(check));continue
        if cache.exists()and a.rerun_failed:
            i=1
            while cache.with_name(cache.name+'.failed-'+str(i)).exists():i+=1
            cache.rename(cache.with_name(cache.name+'.failed-'+str(i)))
        blocks=[(r['address'],bytearray.fromhex(r['data']))for r in c['blocks']];accesses=[];events=[];forwarded=[];errors=[]
        def stack(address):return any(lo<=address<hi for lo,hi in c['stack_ranges'])
        def get(address,width):
            for base,data in blocks:
                if base<=address and address+width<=base+len(data):return data[address-base:address-base+width]
            raise KeyError((address,width))
        @Read
        def read(_,pc,address,width,value):
            try:
                data=get(address,width);value[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,width,data.hex()]);return 1
            except KeyError:return 0
            except Exception as e:errors.append(repr(e));return 0
        @Write
        def write(_,pc,address,width,value):
            try:
                get(address,width);data=value.to_bytes(width,'little')
                for base,block in blocks:
                    if base<=address and address+width<=base+len(block):block[address-base:address-base+width]=data;break
                accesses.append(['w',pc,address,width,data.hex()]);return 1
            except KeyError:return 0
            except Exception as e:errors.append(repr(e));return 0
        @Action
        def action(_,kind,pc,operand,value):
            try:
                assert kind==8 and operand in(0xd538d088,0xd538d089)
                if 'tpidr_el1'not in c['architecture']:return 0
                v=c['architecture']['tpidr_el1']['value'];value[0]=v;events.append(dict(kind=kind,pc=pc,operand=operand,value=v));return 1
            except Exception as e:errors.append(repr(e));return 0
        @Invoke
        def invoke(_,call,result):forwarded.append(plain(call.contents));result.contents.stop=call.contents.target;result.contents.status=4;return 0
        bus=Bus(None,read,read,write,action);result=Result();context=Context(C.pointer(bus),invoke,None,C.pointer(result),0,0,0,0)
        pending=c['pending_call'];call=Call()
        for field in('pc','target','defined_argument_mask','return_pc'):setattr(call,field,pending[field])
        call.arguments[:]=pending['arguments'];outer=Callee()
        if cache.exists():o=raw.load(cache)
        else:
            status=fn(C.byref(context),C.byref(call),C.byref(outer))
            o=dict(invoke_return=status,result=plain(result),outer=plain(outer),
                totals={n:getattr(context,n)for n in('calls','reads','writes','actions')},
                accesses=accesses,events=events,forwarded=forwarded,errors=errors,
                final_blocks=[dict(address=base,data=bytes(block).hex())for base,block in blocks])
            raw.save(cache,o)
        r=o['result'];assert not o['errors'],o['errors']
        assert o['invoke_return']==0 and not r['returned']and not o['outer']['returned']
        assert (r['status'],r['stop'],r['missing'],r['width'])==(t['status'],t['stop'],t['missing'],t['width']),(name,r,t)
        assert all(o['outer'][n]==r[n]for n in('status','stop','missing','width'))
        expected=[z for z in t['accesses']if not stack(z[2])]
        assert beats(o['accesses'])==beats(expected),(name,'ordered nonstack accesses',o['accesses'],expected)
        assert [z for z in o['final_blocks']if not stack(z['address'])]==[z for z in t['final_blocks']if not stack(z['address'])],(name,'complete nonstack RAM')
        assert o['events']==t['events']and not o['forwarded']and not t['calls']
        assert o['totals']==dict(calls=1,reads=r['reads'],writes=r['writes'],actions=r['actions'])
        assert r['reads']==sum(z[0]=='r'for z in o['accesses'])and r['writes']==sum(z[0]=='w'for z in o['accesses'])and r['actions']==len(o['events'])
        if c['new_inputs']:
            writes=[z for z in o['accesses']if z[0]=='w'];assert len(writes)==1 and writes[0][1:]==[raw.B+0x8088ee0,0x6001a8,4,'01000000']
        report=dict(name=name,status='PASS_SAVED_ACTUAL_ALLOCATOR_CONTINUATION_AND_C',original_instructions=t['instructions'],stop=hex(t['stop']),missing=hex(t['missing']),
            reads=r['reads'],writes=r['writes'],actions=r['actions'],parent_target=c['parent_target'],allocation_success_services=0)
        raw.save(check,report);reports.append(report)
    checks=dict(status='PASS_IOMALLOC_ACTUAL_ALLOCATOR_DEPENDENCIES',cases=reports,cases_count=len(reports),
        new_original_instructions=sum(r['original_instructions']for r in reports),old_cases_replayed=0,native_inventory_values_supplied=0,allocation_success_services=0)
    raw.save(out/'checks.json',checks);print({k:v for k,v in checks.items()if k!='cases'})
if __name__=='__main__':main()
