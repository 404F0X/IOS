"""New continuous AP ctor/split -> typed front end, no allocation success."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
import driver_handshake as original
import driver_handshake_check as outer_check
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_thread_svc_check import beats
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'typed_heap'))
from iomalloc_type_check import Result as TypedResult
B=original.B
class Result(C.Structure):
    _fields_=[('driver',outer_check.Result),('typed',TypedResult),('reads',U),('actions',U),('typed_calls',U),('status',C.c_uint)]
def cases():
    templates={c['name']:c for c in original.make_cases()}
    ctor=templates['constructor-needs-native-typed'];split=templates['split-needs-native-typed']
    rows=[]
    for name,source,view,metadata in [
        ('constructor-through-wrapper-missing-flags',ctor,B+0x7c2c7b0,()),
        ('constructor-through-wrapper-missing-zone',ctor,B+0x7c2c7b0,((0x28,4,0x8064),)),
        ('constructor-explicit-zero-zone-fallback',ctor,B+0x7c2c7b0,((0x28,4,0x8064),(0,8,0),(0x2c,4,0x20))),
        ('split-through-wrapper-missing-zone',split,B+0x7c2c830,((0x28,4,0x8064),))]:
        c=copy.deepcopy(source);c['name']=name
        c['blocks'] += [dict(address=view+off,data=value.to_bytes(width,'little'))for off,width,value in metadata]
        c['provenance']='new continuous function-component ABI; sparse software view inputs only, no native typed initialization'
        rows.append(c)
    return rows
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../ane-driver-handshake-typed'))
    p.add_argument('--rerun-failed',action='store_true');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
    source_paths=[out.parent/'ane-driver-handshake/source.json',out.parent/'typed-iomalloc-type/source.json']
    words={}
    for path in source_paths:
        for pc,data in load(path)['words']:
            address=int(pc,16);raw=bytes.fromhex(data)
            if address in words:assert words[address]==raw
            words[address]=raw
    source=dict(hypothesis='actual AP constructor and split call the full typed wrapper/external front end continuously on one sparse Bus, then strictly miss metadata or the real allocator',
        receipts=list(map(str,source_paths)),words=[[hex(pc),v.hex()]for pc,v in words.items()],
        strict_callees=list(map(hex,(B+0x8026c54,B+0x8088eb0,B+0x85cbe00))),
        allocation_success_services=0,main_AP_Bus_modified=False,old_cases_replayed=0)
    save(out/'source.json',source);inputs=cases();compressed(out/'inputs.json.gz',[original.encode_case(c)for c in inputs]);targets={}
    for c in inputs:
        path=out/(c['name']+'-target.json.gz')
        t=load(path)if path.exists()else original.run_case(c,words,strict_callees={B+0x8026c54,B+0x8088eb0,B+0x85cbe00})
        if not path.exists():compressed(path,t)
        targets[c['name']]=t
    compressed(out/'targets.json.gz',targets)
    cdir=out/'C';cdir.mkdir(exist_ok=True);d=Path(__file__).parent;library=cdir/'reference.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(d/'driver_handshake_alloc.c'),str(d/'driver_handshake.c'),str(d.parent/'typed_heap/iomalloc_type.c'),'-o',str(library)],capture_output=True,text=True)
    (cdir/'build.log').write_text(build.stdout+build.stderr);assert build.returncode==0,build.stderr
    lib=C.CDLL(str(library.resolve()));fn=lib.driver_handshake_alloc_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)];reports=[]
    def stack(address):return original.STACK<=address<original.STACK+0x2000
    for c in inputs:
        name=c['name'];t=targets[name];cache=cdir/(name+'-C-target.json.gz');check=cdir/(name+'-checks.json')
        if check.exists():reports.append(load(check));continue
        if cache.exists()and a.rerun_failed:
            i=1
            while cache.with_name(cache.name+'.failed-'+str(i)).exists():i+=1
            cache.rename(cache.with_name(cache.name+'.failed-'+str(i)))
        blocks=[(r['address'],bytearray(r['data']))for r in c['blocks']];accesses=[];errors=[];forwarded=[]
        def get(a,n):
            for base,data in blocks:
                if base<=a and a+n<=base+len(data):return data[a-base:a-base+n]
            raise KeyError((a,n))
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
        def action(*args):errors.append('unexpected architectural input');return 0
        @Invoke
        def invoke(_,call,result):
            forwarded.append(plain(call.contents));result.contents.stop=call.contents.target;result.contents.status=4;return 0
        bus=Bus(None,read,read,write,action);r=Result()
        if cache.exists():o=load(cache)
        else:
            regs=(U*31)(*c['registers']);status=fn(C.byref(bus),c['entry'],regs,c['sp'],invoke,None,C.byref(r))
            o=dict(status=status,result=plain(r),accesses=accesses,errors=errors,forwarded=forwarded,
                final_blocks=[dict(address=base,data=bytes(data).hex())for base,data in blocks])
            compressed(cache,o)
        r=o['result'];driver=r['driver'];typed=r['typed']
        assert not o['errors'],o['errors']
        assert o['status']==r['status']==driver['status']==typed['status']==t['status']
        assert driver['stop']==typed['stop']==t['stop']
        assert (driver['missing'],driver['width'])==(typed['missing'],typed['width'])==tuple(t['strict'][-1][2:])
        expected=[z for z in t['accesses']if not stack(z[2])]
        assert beats(o['accesses'])==beats(expected),(name,'ordered accesses',o['accesses'],expected)
        assert [z for z in o['final_blocks']if not stack(z['address'])]==[z for z in t['final_blocks']if not stack(z['address'])],(name,'full nonstack RAM')
        assert r['typed_calls']==1 and r['reads']==driver['reads']+typed['reads']==sum(z[0]=='r'for z in o['accesses'])
        assert r['actions']==driver['actions']+typed['actions']==0
        assert driver['pending']['target']==B+0x85eccdc and driver['pending']['arguments'][0]==typed['view']
        assert driver['pending']['defined_argument_mask']==1
        if t['status']==4:
            q=typed['pending'];assert q==o['forwarded'][0]and len(o['forwarded'])==1
            assert q['target']==B+0x8026c54 and q['arguments'][:4]==t['registers'][:4]and q['return_pc']==t['registers'][30]
            assert q['defined_argument_mask']==15 and q['arguments'][1:4]==[0x20,0xd1004,0]
        else:assert not o['forwarded']and typed['pending']['target']==0
        assert not driver['returned']and not typed['returned']
        report=dict(name=name,status='PASS_CONTINUOUS_AP_TYPED_FRONTEND',original_instructions=t['instructions'],stop=hex(t['stop']),
            outer_pending=hex(driver['pending']['target']),inner_pending=hex(typed['pending']['target']),reads=r['reads'],actions=r['actions'],allocation_success_services=0)
        save(check,report);reports.append(report)
    checks=dict(status='PASS_AP_HANDSHAKE_DIRECT_TYPED_CONNECTION',cases=reports,cases_count=len(reports),
        new_original_instructions=sum(r['original_instructions']for r in reports),old_cases_replayed=0,allocation_success_services=0,original_AP_Bus_modified=False)
    save(out/'checks.json',checks);print({k:v for k,v in checks.items()if k!='cases'})
if __name__=='__main__':main()
