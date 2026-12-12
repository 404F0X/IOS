"""New ordered pre-expander zone-submap producer ABIs and exact writer scopes."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
for d in ('ane_ap_notify','vm_upl_lifetime','avd'):sys.path.insert(0,str(HERE.parent/d))
from driver_shared_resource import B,KC,RETURN
import object_lock_check as harness
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_environment_check import Call,Invoke
from mmu_runtime_device_chain_check import plain
from abort_range_check import memory,put,add
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions index start end size owner map parent'.split()]+[
        ('status',C.c_uint),('returned',C.c_uint),('published',C.c_uint)]
BASE,PARAM,PARENT=0x8a00000,0x8a03000,B+0x15900000
ENTRY,WRITE=B+0x87321e0,B+0x87323d8
WINDOWS=((0x87321e0,0x8732498),(0x80cbf60,0x80cbfc0),(0x80c8e84,0x80c8f38),(0x80d4ed8,0x80d4f14))

def blocks(cells):
    rows=[];keys=sorted(cells)
    for a in keys:
        if not rows or a!=rows[-1][0]+len(rows[-1][1]):rows.append((a,bytearray()))
        rows[-1][1].append(cells[a])
    return [dict(address=a,data=b.hex())for a,b in rows]

def cases(a):
    import communication_zone as ancestor
    parent=a.results/'avd-communication-zone/thread-publication.json.gz'
    old=ancestor.restore(a.kernel,parent);cells=old['bus'].memory
    assert int.from_bytes(bytes(cells[ancestor.THREAD+0x1a8+j]for j in range(4)),'little')==0
    # The future communication zone has not even been declared in this ancestor.
    assert B+0xab62bc0 not in cells
    retained=copy.deepcopy(old['paused_zone_frame'])
    def base(name,idx):
        c=dict(name=name,entry=ENTRY,registers=list(retained['x']),sp=BASE+0x1f00,
            initial_q=b''.join(q.to_bytes(16,'little')for q in retained['q']).hex(),initial_nzcv=retained['nzcv']<<28,profile=1,
            blocks=blocks(cells),architecture={},Device=[],parent_checkpoint=str(parent),
            retained_caller=retained,ancestor_preemption=0,future_zone_descriptor_absent=True,
            ABI='explicit ordered function component before zone_create/expander; no native startup claim',
            private_ranges=[],admissions=[])
        for address,n,role in [(BASE,0x2000,'private producer stack'),(PARAM,24,'explicit function parameters')]:
            assert all(address+j not in cells for j in range(n));add(c,address,n);c['admissions'].append([address,n,role])
        c['registers'][:5]=[PARAM,idx,1,PARAM+8,PARAM+16];c['registers'][30]=RETURN
        put(c,PARAM,B+0x4000000);put(c,PARAM+8,4);put(c,PARAM+16,0x400000)
        sp=c['sp']-0xb0;c['private_ranges']=[[sp+0x50,sp+0xb0],[sp-0x50,sp],[sp-0xc0,sp-0x80]]
        return c
    def declare(c,address,n,value,role):
        m=memory(c['blocks']);assert all(address+j not in m for j in range(n))
        add(c,address,n);put(c,address,value,n);c['admissions'].append([address,n,role])
    def owners(c):
        declare(c,B+0xac68db8,4,0,'explicit cold early-map owner count declaration')
        declare(c,B+0xac68dc0,16*8,int.from_bytes(bytes([0xcc])*128,'little'),'owner array raw writable storage; actual target writes owner')
    rows=[]
    c=base('ancestor-general2-needs-early-owner-inventory',2);rows.append(c)
    c=base('ordered-general2-owner-before-kernel-map',2);owners(c);rows.append(c)
    for idx in (0,2):
        c=base('software-parent-map-null-pmap-index'+str(idx),idx);owners(c)
        declare(c,B+0x7ad2798,8,PARENT,'explicit parent-map FUNCTION ABI, not kernel_map producer output')
        declare(c,PARENT,0xd0,int.from_bytes(bytes([0xcc])*0xd0,'little'),'explicit comparison parent map backing')
        put(c,PARENT+0x40,0);rows.append(c)
    c=copy.deepcopy(rows[-1]);c['name']='software-parent-map-authentication-strict';put(c,PARENT+0x40,B+0x15910000);rows.append(c)
    for idx in (0,2):
        c=base('publication-interior-index'+str(idx),idx);c['entry']=WRITE;c['sp']-=0xb0;owners(c)
        declare(c,B+0x79d3b40+idx*8,8,0xcccccccccccccccc,'raw destination; real STR publishes explicit interior map argument')
        x=c['registers'];x[21]=PARAM+16;x[22]=PARAM;x[23]=0x100000;x[24]=B+0x4100000;x[25]=B+0x4000000
        x[27]=PARENT;x[28]=B+0x79d3b40+idx*8
        c['ABI']='explicit post-map-enter writer INTERIOR ABI; opaque map argument, no allocator return or completed map construction'
        put(c,c['sp']+0x38,1);put(c,c['sp']+0x40,PARAM+8)
        for off,regs in [(0x50,(28,27)),(0x60,(26,25)),(0x70,(24,23)),(0x80,(22,21)),(0x90,(20,19)),(0xa0,(29,30))]:
            for j,r in enumerate(regs):put(c,c['sp']+off+8*j,x[r])
        rows.append(c)
    return rows

def original(c,words,decoded):
    text=inspect.getsource(harness.original)
    text=text.replace("elif op=='paciza':status=4;missing=word;break","elif op=='autda':status=3;missing=word;break")
    scope=dict(vars(harness));exec(compile(text,__file__+':raw','exec'),scope)
    return scope['original'](c,words,decoded)

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
    @Read
    def read(_,pc,address,n,out):
        if any(address+j not in cells for j in range(n)):strict.append([1,pc,address,n]);return 0
        data=bytes(cells[address+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,address,n,data.hex()]);return 1
    @Write
    def write(_,pc,address,n,value):
        if any(address+j not in cells for j in range(n)):strict.append([2,pc,address,n]);return 0
        data=value.to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):strict.append([3,pc,operand,0]);return 0
    @Invoke
    def invoke(_,p,out):
        calls.append(plain(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target
        strict.append([4,p.contents.target,p.contents.target,0]);return 0
    r=Result();bus=Bus(None,read,read,write,action)
    status=lib.vm_zone_submap_producer_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],invoke,None,C.byref(r))
    if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
    return dict(status=status,result=plain(r),accesses=accesses,strict=strict,calls=calls,blocks=blocks(cells))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Path('../../vm-zone-submap-producer'))
    p.add_argument('--results',type=Path,default=Path('../..'));p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
    p.add_argument('--targets-only',action='store_true');a=p.parse_args();a.output.mkdir(exist_ok=True,parents=True)
    assert(a.output/'experiment.json').exists();k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
    for lo,hi in WINDOWS:
        for pc in range(B+lo,B+hi,4):
            raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));words[pc]=raw;decoded[pc]=(i.mnemonic,i.op_str)
    if not(a.output/'source.json').exists():save(a.output/'source.json',dict(version='21G93 XNU10063.142.1~1',public_baseline='xnu10063.141.1 zalloc.c10018..10098',
        words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],native_mem_size_stop='814CA60/AB9BFB0 inherited unchanged; not executed here',old_cases_reexecuted=0))
    ip=a.output/'inputs.json.gz'
    if not ip.exists():compressed(ip,cases(a))
    inputs=load(ip)
    for c in inputs:
        t=a.output/(c['name']+'-target.json.gz')
        if not t.exists():compressed(t,original(c,words,decoded))
    if a.targets_only:print([(c['name'],load(a.output/(c['name']+'-target.json.gz'))['instructions'])for c in inputs]);return
    out=a.output/'C';out.mkdir(exist_ok=True);library=out/'reference.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'zone_submap_producer.c'),'-o',str(library)],capture_output=True,text=True)
    (out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(library.resolve()));lib.vm_zone_submap_producer_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,Invoke,C.c_void_p,C.POINTER(Result)]
    rows=[]
    for c in inputs:
        cp=out/(c['name']+'-C.json.gz')
        if not cp.exists():compressed(cp,reference(lib,c))
        got=load(cp);t=load(a.output/(c['name']+'-target.json.gz'));r=got['result']
        assert(got['status'],r['stop'])==(t['status'],t['stop']),(c['name'],'stop',r,t['stop'])
        private=lambda address:any(lo<=address<hi for lo,hi in c['private_ranges'])
        ga=[x for x in got['accesses']if not private(x[2])];ta=[x for x in t['accesses']if not private(x[2])]
        if ga!=ta:
            j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
            save(out/(c['name']+'-difference.json'),dict(index=j,C=ga[max(0,j-2):j+5],original=ta[max(0,j-2):j+5]));raise AssertionError((c['name'],'access',j))
        gm,tm=memory(got['blocks']),memory(t['blocks']);assert all(v==tm[a]for a,v in gm.items()if not private(a)),(c['name'],'RAM')
        assert got['strict']==t['strict'],(c['name'],'strict',got['strict'],t['strict'])
        rows.append(dict(name=c['name'],status='PASS',new_words=t['instructions'],stop=hex(r['stop']),missing=hex(r['missing']),published=bool(r['published']),ordered_accesses=len(ga)))
    checks=dict(status='PASS_ZONE_SUBMAP_PRODUCER_NEW_ABIS',rows=rows,new_retired_words=sum(r['new_words']for r in rows),cases=len(rows),old_guest_words_reexecuted=0,
        ancestor='thread-publication before zone creation/expander',native_mem_size_supplied=False,donor_map_or_page_inventory_imported=False,successful_callee_services=0)
    save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
