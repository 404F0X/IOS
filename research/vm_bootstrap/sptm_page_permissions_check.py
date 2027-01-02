"""Actual SPTM bootstrap page walker and permission stores, strict barriers."""
from __future__ import annotations
import argparse, copy, ctypes as C, inspect, struct, subprocess
from pathlib import Path
import sptm_debug_header_check as image
import arm_vm_protection_check as prot
import object_lock_check as raw
from vnode_reference_check import U, Call, Bus, Invoke, Read, Write, Action, load, save, compressed, memory, put
from zone_submap_producer_check import blocks
B=image.B; LEAF=B+0x87100; ENTRY=B+0x877a8; RETURN=0x110000
PHYS=0x3000000000; TABLES=0xb700000; VA=0xb600000; STACK=0xb800000; SP=STACK+0x3e00
class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions leaf_slot old_pte new_pte'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
    im=image.files(k)['sptm'];w={};d={};receipts=[]
    for lo,hi in [(LEAF,B+0x872b0),(ENTRY,B+0x8789c)]:
        data,proof=im.read(lo,hi-lo);receipts.append(proof)
        for i in image.vr.Cs(image.vr.CS_ARCH_ARM64,image.vr.CS_MODE_ARM).disasm(data,lo):
            w[i.address]=data[i.address-lo:i.address-lo+4];d[i.address]=(i.mnemonic,i.op_str)
    assert int.from_bytes(w[B+0x87824],'little')==0xd5033a9f
    return w,d,dict(build='21G101 SPTM',ranges=[[LEAF,B+0x872b0],[ENTRY,B+0x8789c]],sources=receipts,
        words=[[pc,word.hex(),*d[pc]]for pc,word in sorted(w.items())],
        algorithm='research/sptm_startup_memory/mapped_view.c:67..122; exact87100/877A8 words')

def declare_inputs(k,c):
    im=image.files(k)['sptm'];cells=memory(c['blocks']);c.setdefault('permission_input_sources',[])
    for level in range(1,4):
        address=B+0xfc80+level*0x38+0x10;data,proof=im.read(address,16)
        for j,v in enumerate(data):
            if address+j in cells:assert cells[address+j]==v,('immutable geometry overlap',hex(address+j))
            else:cells[address+j]=v
        c['permission_input_sources'].append(dict(address=address,bytes=16,source=proof,role='actual page-table level shift/mask geometry'))
    c['blocks']=blocks(cells)
    return c

def abi(c,entry=ENTRY,*,address=VA,attribute=5,frame=None):
    if frame is not None:
        return dict(entry=entry,registers=frame['x'],sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
    x=[0x12340000+j for j in range(31)];x[0]=address;x[1]=attribute;x[30]=RETURN
    return dict(entry=entry,registers=x,sp=SP,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def fixture(k):
    c=dict(blocks=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
        private_ranges=[[STACK,STACK+0x4000]],native_boot_admission=False,successful_callee_services=0,
        provenance='fresh raw software root/row/PTE inputs; immutable geometry from target; no hardware cache/TLB completion')
    for a,data in [(STACK,b'\xcc'*0x4000),(B+0xa53f8,struct.pack('<Q',0x100)),
                   (B+0x5bb30,struct.pack('<Q',PHYS+0x4000)),
                   (B+0xa5a58,struct.pack('<I',1)),
                   (B+0xa5a60,struct.pack('<QQII',PHYS,TABLES,16,0))]:
        c['blocks'].append(dict(address=a,data=data.hex()))
    declare_inputs(k,c);cells=memory(c['blocks']);slots=[]
    for level in range(1,4):
        geometry=B+0xfc80+level*0x38
        shift=int.from_bytes(bytes(cells[geometry+0x10+j]for j in range(8)),'little')
        mask=int.from_bytes(bytes(cells[geometry+0x18+j]for j in range(8)),'little')
        slot=TABLES+level*0x4000+((VA&mask)>>shift)*8;slots.append(slot)
        pte=(PHYS+(level+1)*0x4000 if level<3 else PHYS+0x200000)|3
        assert not any(slot+j in cells for j in range(8))
        cells.update(enumerate(pte.to_bytes(8,'little'),slot))
    c['blocks']=blocks(cells);c['permission_geometry']=dict(slots=slots,root_pa=PHYS+0x4000)
    c.update(abi(c));return c

def remove(c,a,n):
    cells=memory(c['blocks'])
    for p in range(a,a+n):del cells[p]
    c['blocks']=blocks(cells)

def cases(k):
    base=fixture(k);base['name']='permission-store-before-unknown-DSB';rows=[base]
    def case(name):c=copy.deepcopy(base);c['name']=name;rows.append(c);return c
    c=case('direct-three-level-leaf');c.update(abi(c,LEAF))
    c=case('missing-root-PA');remove(c,B+0x5bb30,8)
    c=case('root-not-in-translation-rows');put(c,B+0xa5a60,PHYS+0x400000,8)
    c=case('missing-table-entry');remove(c,c['permission_geometry']['slots'][0],8)
    c=case('missing-level-geometry');remove(c,B+0xfc80+0x38+0x10,16)
    c=case('direct-invalid-middle-PTE');c.update(abi(c,LEAF));put(c,c['permission_geometry']['slots'][1],0,8)
    c=case('invalid-permission-attribute');c.update(abi(c,attribute=16))
    c=case('MMU-not-active');put(c,B+0xa53f8,0,8)
    c=case('phase17-forbidden');put(c,B+0xa53f8,0x20100,8)
    c=case('direct-walker-phase17-forbidden');c.update(abi(c,LEAF));put(c,B+0xa53f8,0x20100,8)
    c=case('direct-linear-translation');c.update(abi(c,LEAF));put(c,B+0xa53f8,0,8)
    c['blocks'] += [dict(address=B+0x5bb40,data=struct.pack('<Q',PHYS).hex()),dict(address=B+0x59220,data=struct.pack('<Q',TABLES).hex())]
    return rows

def original(c,w,d):
    text=inspect.getsource(raw.original).replace('for _ in range(500):','for _ in range(10000):')
    text=text.replace('initial=frame()','initial=frame();before=initial')
    text=text.replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];')
    text=text.replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
    text=text.replace("        elif op=='paciza':", "        elif op in ('dsb','dmb','isb'):\n            events.append(dict(kind=11,pc=pc,operand=word,known=False));status=3;missing=word;break\n        elif op=='paciza':")
    ns=dict(vars(raw));exec(compile(text,__file__+':strict-original-barrier','exec'),ns)
    return ns['original'](c,w,d)

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
    @Read
    def read(_,pc,a,n,out):
        if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
        data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
    @Write
    def write(_,pc,a,n,v):
        if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
        data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
    @Action
    def action(_,kind,pc,word,out):
        assert kind==11;events.append(dict(kind=kind,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);return 0
    @Invoke
    def invoke(_,p,out):
        q=p.contents;calls.append(image.vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target;strict.append([4,q.target,q.target,0]);return 0
    bus=Bus(None,read,read,write,action);r=Result()
    lib.vm_sptm_page_permissions_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
    if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
    return dict(status=r.status,stop=r.stop,result=image.vr.pl.serial(r),strict=strict,accesses=accesses,calls=calls,architecture_events=events,blocks=blocks(cells))

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'))
    ap.add_argument('--output',type=Path,default=Path('../../sptm-page-permissions'));ap.add_argument('--targets-only',action='store_true');ap.add_argument('--reference-name',default='C');a=ap.parse_args()
    out=a.output;out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real877A8 and87100 read explicit same-Bus raw tables and immutable geometry, publish actual leaf permissions before retaining unknown hardware DSB',expected='exact leaf/partial-PTE/diagnostic/strict boundary, no fake root/TLB state',reject='any public ordered access, applicableRAM, strict/pending or architecture mismatch',native_boot_admission=False,old_passed_scopes_reexecuted=0))
    w,d,source=bind(a.firmware)
    if not(out/'source.json').exists():save(out/'source.json',source)
    ip=out/'inputs.json.gz'
    if not ip.exists():compressed(ip,cases(a.firmware))
    inputs=load(ip);targets=[]
    for c in inputs:
        tp=out/(c['name']+'-target.json.gz')
        if not tp.exists():compressed(tp,original(c,w,d))
        targets.append(load(tp))
    if a.targets_only:print([dict(name=c['name'],words=t['instructions'],strict=t['strict'])for c,t in zip(inputs,targets)]);return
    co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('sptm_page_permissions.c')),'-o',str(so)],capture_output=True,text=True)
    (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(so.resolve()));lib.vm_sptm_page_permissions_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
    checks=[]
    for c,t in zip(inputs,targets):
        gp=co/(c['name']+'-C.json.gz')
        if not gp.exists():compressed(gp,reference(lib,c))
        g=load(gp);escaped=[]
        if t['pending'] and t['pending'][-1]['target']==B+0x94a44:
            escaped=[[t['frame']['sp'],t['frame']['sp']+16]]
        private=lambda addr:any(lo<=addr<hi for lo,hi in c['private_ranges'])and not any(lo<=addr<hi for lo,hi in escaped)
        def beats(rows):return[[m,pc,addr+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,addr,n,data in rows if not private(addr)for j in range(0,n,8)]
        ta,ga=beats(t['accesses']),beats(g['accesses']);diff={}
        if ta!=ga:
            j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+6],C=ga[max(0,j-2):j+6],counts=[len(ta),len(ga)])
        tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(addr)for addr in tm if not private(addr)and tm[addr]!=gm[addr]]
        save(co/(c['name']+'-difference.json'),dict(accesses=diff,RAM=ram[:24],original_strict=t['strict'],C=g['result'],escaped=escaped))
        assert not diff and not ram,(c['name'],diff,ram[:24])
        assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
        assert g['architecture_events']==t['architecture_events']
        assert len(g['calls'])==len(t['pending'])
        for call,pending in zip(g['calls'],t['pending']):
            assert all(call[n]==pending[n]for n in('pc','target','return_pc'))
            assert all(call['arguments'][j]==pending['arguments'][j]for j in range(8)if call['defined_argument_mask']&(1<<j))
        if not t['status']:assert g['result']['returned']and g['result']['value']==t['frame']['x'][0]and t['frame']['sp']==c['sp']
        checks.append(dict(name=c['name'],status='PASS',original_words=t['instructions'],strict=t['strict'],public_accesses=len(ta),RAM_bytes=sum(not private(addr)for addr in tm)))
    result=dict(status='PASS_SPTM_LEAF_AND_PERMISSION_STORE',cases=checks,new_original_words=sum(t['instructions']for t in targets),successful_callee_services=0,native_boot_admission=False)
    save(out/'checks.json',result);print(result)
if __name__=='__main__':main()
