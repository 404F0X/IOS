"""Two new continuous AP scopes through the real allocator dependency read."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys
from pathlib import Path
import unicorn as uc
from unicorn import arm64_const as ar
import driver_handshake as original
from driver_handshake_alloc_check import Result as ConnectedResult
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Invoke
from mmu_runtime_thread_svc_check import beats
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'typed_heap'))
from iomalloc_allocator_check import Result as AllocatorResult
B=original.B
GPR=original.GPR
class Result(C.Structure):
    _fields_=[('connected',ConnectedResult),('allocator',AllocatorResult)]+[
        (n,U)for n in 'reads writes actions allocator_calls'.split()]+[('status',C.c_uint)]
def cases():
    templates={c['name']:c for c in original.make_cases()};rows=[]
    def field(c,address,width,value):c['blocks'].append(dict(address=address,data=value.to_bytes(width,'little')))
    c=copy.deepcopy(templates['constructor-needs-native-typed']);c['name']='continuous-constructor-zero-zone-to-heap-hash'
    for off,n,v in((0x28,4,0x8064),(0,8,0),(0x2c,4,0x20)):field(c,B+0x7c2c7b0+off,n,v)
    c['architecture']={};rows.append(c)
    c=copy.deepcopy(templates['split-needs-native-typed']);c['name']='continuous-split-private-zone-to-thread-preemption'
    for a,n,v in((B+0x7c2c858,4,0x8064),(B+0x7c2c830,8,0x400000),(B+0x7c2c838,8,0x500000),
        (0x6001a0,8,0x610000),(0x610000,2,1),(0x50401c,4,1)):field(c,a,n,v)
    c['architecture']={'tpidr_el1':0x600000};rows.append(c)
    for c in rows:c['provenance']='new continuous explicit AP function ABI; same sparse Bus, declared software metadata/CPU inputs, native inventory absent'
    return rows
def target(c,words):
    m=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);pages=set()
    def mapped(a,data):
        for p in range(a&~4095,(a+len(data)+4095)&~4095,4096):
            if p not in pages:m.mem_map(p,4096);pages.add(p)
        m.mem_write(a,data)
    for a,data in words.items():mapped(a,data)
    for r in c['blocks']:mapped(r['address'],r['data'])
    for reg,value in zip(GPR,c['registers']):m.reg_write(reg,value)
    m.reg_write(ar.UC_ARM64_REG_SP,c['sp'])
    accesses=[];events=[];trace=[];stopped={}
    def halt(pc,status,missing=0,width=0):stopped.update(stop=pc,status=status,missing=missing,width=width);m.emu_stop()
    def backed(a,n):return any(r['address']<=a and a+n<=r['address']+len(r['data'])for r in c['blocks'])
    def code(_,pc,n,user):
        raw=words.get(pc)
        if raw is None:halt(pc,4,pc);return
        word=int.from_bytes(raw,'little')
        if word in(0xd538d088,0xd538d089,0xd538d08b):
            if 'tpidr_el1'not in c['architecture']:halt(pc,3,word,8);return
            value=c['architecture']['tpidr_el1'];events.append(dict(kind=8,pc=pc,operand=word,value=value))
            m.reg_write(GPR[word&31],value);m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif word in(0xd503237f,0xd50323ff):m.reg_write(ar.UC_ARM64_REG_PC,pc+4)
        elif word==0xd65f0fff:m.reg_write(ar.UC_ARM64_REG_PC,m.reg_read(GPR[30]))
        trace.append(pc)
    def read(_,access,a,n,v,user):
        pc=m.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(a,n):halt(pc,1,a,n);return
        accesses.append(['r',pc,a,n,bytes(m.mem_read(a,n)).hex()])
    def write(_,access,a,n,v,user):
        pc=m.reg_read(ar.UC_ARM64_REG_PC)
        if not backed(a,n):halt(pc,2,a,n);return
        accesses.append(['w',pc,a,n,(v&((1<<(8*n))-1)).to_bytes(n,'little').hex()])
    def invalid(_,access,a,n,v,user):halt(m.reg_read(ar.UC_ARM64_REG_PC),1,a,n);return False
    m.hook_add(uc.UC_HOOK_CODE,code);m.hook_add(uc.UC_HOOK_MEM_READ,read);m.hook_add(uc.UC_HOOK_MEM_WRITE,write);m.hook_add(uc.UC_HOOK_MEM_INVALID,invalid)
    try:m.emu_start(c['entry'],0,count=2000)
    except uc.UcError:
        if not stopped:raise
    assert stopped,('unmodeled target',c['name'])
    return dict(**stopped,accesses=accesses,events=events,trace=trace,instructions=len(trace),
        registers=[m.reg_read(r)for r in GPR],sp=m.reg_read(ar.UC_ARM64_REG_SP),
        final_blocks=[dict(address=r['address'],data=bytes(m.mem_read(r['address'],len(r['data']))).hex())for r in c['blocks']],
        target_saved_before_C=True,PAC='explicit opaque software caller-return ABI; no native PAC authentication claim')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../ane-driver-typed-allocator'));p.add_argument('--rerun-failed',action='store_true')
    a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True);d=Path(__file__).parent
    source_paths=[out.parent/x/'source.json'for x in('ane-driver-handshake','typed-iomalloc-type','typed-iomalloc-allocator')]
    words={}
    for path in source_paths:
        for pc,data in load(path)['words']:
            pc=int(pc,16);data=bytes.fromhex(data)
            if pc in words:assert words[pc]==data
            words[pc]=data
    save(out/'source.json',dict(receipts=list(map(str,source_paths)),words=[[hex(pc),v.hex()]for pc,v in words.items()],
        hypothesis='continuous original AP constructor/split executes through the typed wrapper/external and actual allocator, reaching absent live heap or thread state',
        software_ABI=True,native_Bus_modified=False,allocation_success_services=0))
    inputs=cases();compressed(out/'inputs.json.gz',[original.encode_case(c)for c in inputs]);targets={}
    for c in inputs:
        path=out/(c['name']+'-target.json.gz');t=load(path)if path.exists()else target(c,words)
        if not path.exists():compressed(path,t)
        targets[c['name']]=t
    compressed(out/'targets.json.gz',targets);cdir=out/'C';cdir.mkdir(exist_ok=True);library=cdir/'reference.so'
    sources=[d/'driver_handshake_allocator.c',d/'driver_handshake_alloc.c',d/'driver_handshake.c',
        d.parent/'typed_heap/iomalloc_type.c',d.parent/'typed_heap/iomalloc_allocator.c']
    built=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*map(str,sources),'-o',str(library)],capture_output=True,text=True)
    (cdir/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str(library.resolve()));fn=lib.driver_handshake_allocator_reference
    fn.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)];reports=[]
    def stack(address):return original.STACK<=address<original.STACK+0x2000
    for c in inputs:
        name=c['name'];t=targets[name];cache=cdir/(name+'-C-target.json.gz');check=cdir/(name+'-checks.json')
        if check.exists():reports.append(load(check));continue
        if cache.exists()and a.rerun_failed:
            i=1
            while cache.with_name(cache.name+'.failed-'+str(i)).exists():i+=1
            cache.rename(cache.with_name(cache.name+'.failed-'+str(i)))
        blocks=[(r['address'],bytearray(r['data']))for r in c['blocks']];accesses=[];events=[];errors=[];forwarded=[]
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
                assert kind==8 and operand in(0xd538d088,0xd538d089,0xd538d08b)
                if 'tpidr_el1'not in c['architecture']:return 0
                v=c['architecture']['tpidr_el1'];value[0]=v;events.append(dict(kind=kind,pc=pc,operand=operand,value=v));return 1
            except Exception as e:errors.append(repr(e));return 0
        @Invoke
        def invoke(_,call,result):forwarded.append(plain(call.contents));result.contents.stop=call.contents.target;result.contents.status=4;return 0
        bus=Bus(None,read,read,write,action);result=Result()
        if cache.exists():o=load(cache)
        else:
            regs=(U*31)(*c['registers']);status=fn(C.byref(bus),c['entry'],regs,c['sp'],invoke,None,C.byref(result))
            o=dict(status=status,result=plain(result),accesses=accesses,events=events,errors=errors,forwarded=forwarded,
                final_blocks=[dict(address=base,data=bytes(block).hex())for base,block in blocks]);compressed(cache,o)
        r=o['result'];connected=r['connected'];driver=connected['driver'];typed=connected['typed'];allocator=r['allocator']
        assert not o['errors']and not o['forwarded'],(name,o['errors'],o['forwarded'])
        assert o['status']==r['status']==connected['status']==driver['status']==typed['status']==allocator['status']==t['status']
        for part in(driver,typed,allocator):assert(part['stop'],part['missing'],part['width'])==(t['stop'],t['missing'],t['width'])and not part['returned']
        expected=[z for z in t['accesses']if not stack(z[2])]
        assert beats(o['accesses'])==beats(expected),(name,'ordered accesses',o['accesses'],expected)
        assert [z for z in o['final_blocks']if not stack(z['address'])]==[z for z in t['final_blocks']if not stack(z['address'])],(name,'complete nonstack RAM')
        assert o['events']==t['events']
        assert driver['pending']['target']==B+0x85eccdc and driver['pending']['arguments'][0]==typed['view']
        assert typed['pending']['target']in(B+0x8026c54,B+0x8088eb0)and allocator['pending']['target']==0
        assert connected['typed_calls']==r['allocator_calls']==1
        assert r['reads']==connected['reads']+allocator['reads']==sum(z[0]=='r'for z in o['accesses'])
        assert r['writes']==driver['writes']+allocator['writes']==sum(z[0]=='w'for z in o['accesses'])
        assert r['actions']==connected['actions']+allocator['actions']==len(o['events'])
        report=dict(name=name,status='PASS_CONTINUOUS_AP_TYPED_ACTUAL_ALLOCATOR',original_instructions=t['instructions'],stop=hex(t['stop']),missing=hex(t['missing']),
            reads=r['reads'],writes=r['writes'],actions=r['actions'],outer_pending=hex(driver['pending']['target']),
            typed_pending=hex(typed['pending']['target']),allocation_success_services=0)
        save(check,report);reports.append(report)
    checks=dict(status='PASS_AP_DRIVER_TYPED_ALLOCATOR_CONNECTION',cases=reports,cases_count=len(reports),new_original_instructions=sum(r['original_instructions']for r in reports),
        old_cases_replayed=0,native_inventory_values_supplied=0,allocation_success_services=0)
    save(out/'checks.json',checks);print({k:v for k,v in checks.items()if k!='cases'})
if __name__=='__main__':main()
