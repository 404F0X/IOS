"""One raw memory publication component: original BootArgs writer, then ADT."""
from __future__ import annotations
import argparse,contextlib,copy,ctypes as C,io,json,os,struct,subprocess
from pathlib import Path
from types import SimpleNamespace
import sptm_bootargs_source as bs
import sptm_adt_source as ds
import sptm_bootargs_source_check as bc
import sptm_adt_source_check as dc
U=C.c_uint64
class Result(C.Structure):
    _fields_=[('bootargs',bc.Result),('adt',dc.Result)]+[(k,C.c_uint32)for k in ('status','stage','bootargs_retired','adt_retired')]
Write=bc.Write
HERE=bs.HERE;Q=bs.Q

def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')

def fixture(*,capacity,bootargs_address,dt_address,top_of_kernel_data,plan=None,caller_raw=None):
    """Fresh explicit caller ABI, never source/C completed output.

    Addresses/capacity/top are caller declarations. Defaults use the original
    complete software r2 input and real T8132 raw template plus21 source edits.
    Supply caller_raw to retain another explicitly declared complete caller.
    """
    if plan is None:plan=json.loads((Q/'sptm-loader-plan/large-prefix.json').read_text())
    old_dt=json.loads((Q/'sptm-adt-source/inputs.json').read_text())
    tree=next(c for c in old_dt if c['name']=='T8132-plus-source21-raw-property-edits')
    if caller_raw is None:
        old_ba=json.loads((Q/'sptm-bootargs-source/inputs.json').read_text())
        raw=bytearray(bytes.fromhex(next(c for c in old_ba if c['name']=='revision-2-complete-caller')['raw']))
        struct.pack_into('<HHI',raw,0,2,0,0)
        struct.pack_into('<I',raw,104,capacity)
        origin='complete original software r2 caller fixture; explicit revision2/version0 and caller devtree_size declaration'
    else:raw=bytearray(caller_raw);origin='explicit caller-provided bytes without supplementation'
    alloc=plan['allocation_abi'];guest=alloc['guest_base'];phys=alloc['physical_base']
    assert guest<=bootargs_address<(1<<64) and 0<=capacity<=0xffffffff
    assert len(raw)<108 or struct.unpack_from('<I',raw,104)[0]==capacity,'caller raw devtree_size must equal declared capacity'
    ba=dict(phys_base=phys,mem_size=alloc['ram_end']-phys,adt_base=dt_address,
            guest_base=guest,bootargs_off=bootargs_address-guest,top_of_kernel_data=top_of_kernel_data)
    dt=dict(address=dt_address,capacity=capacity,known_address=1,known_capacity=1)
    return dict(name='software-complete-source-writer-chain',bootargs_raw=bytes(raw).hex(),
                tree_raw=tree['raw'],edits=copy.deepcopy(tree['edits']),bootargs_layout=ba,adt_layout=dt,
                outputs=[dict(role='BootArgs caller storage',address=bootargs_address,size=0x4000,fill=0xa5),
                         dict(role='DeviceTree caller storage',address=dt_address,size=(capacity+0x3fff)&~0x3fff,fill=0xa5)],
                caller_raw_origin=origin,tree_origin=tree['input_source'],
                source_prefix_frontier=plan['next_required_input'],native_boot_admission=False,
                native_finalDT=False,continuous_loader_complete=False)

class Memory:
    """One finite recipient memory for both actual publications."""
    def __init__(self,c):
        self.regions=[dict(**r,data=bytearray([r['fill']])*r['size'])for r in c['outputs']]
        self.events=[];self.c=c
    def write(self,address,data):
        if self.c.get('reject_dt',False)and address==self.c['adt_layout']['address']:return False
        for r in self.regions:
            off=address-r['address']
            if 0<=off and off+len(data)<=r['size']:
                r['data'][off:off+len(data)]=data
                self.events.append(dict(address=address,length=len(data),data=bytes(data).hex()));return True
        return False
    def read(self,address,n):
        for r in self.regions:
            off=address-r['address']
            if 0<=off and off+n<=r['size']:return bytes(r['data'][off:off+n])
        raise ValueError('unbacked finite memory read')
    def dump(self):return [dict(role=r['role'],address=r['address'],data=bytes(r['data']).hex())for r in self.regions]

def original(c):
    """Whole original writer bodies, same recipient callback, publication order.

    Raw-component parsing occurs at each writer boundary; earlier HV.init,
    runtime blob acquisition and unrelated hypervisor start steps are excluded.
    """
    memory=Memory(c);log=io.StringIO();err=io.StringIO();pending=None;stage=1;ba_retired=False;dt_retired=False
    ba=c['bootargs_layout'];dt=c['adt_layout'];layout=bs.Layout(**ba)
    def write(address,data):
        if not memory.write(address,bytes(data)):raise RuntimeError('finite publication backing unavailable')
    ctx=SimpleNamespace(iface=SimpleNamespace(writemem=write),
                        **{k:getattr(layout,k)for k in bs.Layout.__dataclass_fields__ if k!='top_of_kernel_data'})
    host_ba=SimpleNamespace()
    if dt['known_capacity']:host_ba.devtree_size=dt['capacity']
    ctx.u=SimpleNamespace(ba=host_ba)
    with contextlib.redirect_stdout(log),contextlib.redirect_stderr(err):
        try:
            raw=bytes.fromhex(c['bootargs_raw']);revision=struct.unpack_from('<H',raw)[0]
            ctx.tba=bs.schema(revision).parse(raw)
            bs.original_functions()[0]['_write_boot_args'](ctx,layout.top_of_kernel_data)
            ba_retired=True;stage=2
            adt,align,code,_=ds.original_functions()
            ctx.adt=adt.ADTNode(adt.ADTNodeStruct.parse(bytes.fromhex(c['tree_raw'])))
            ds.apply_edits(ctx.adt,c['edits'])
            if dt['known_address']:ctx.adt_base=dt['address']
            else:del ctx.adt_base
            exec(code,dict(self=ctx,align=align))
            dt_retired=True;stage=3
        except Exception as e:pending=dict(kind=type(e).__name__,detail=str(e),stage=stage)
    return dict(status=0 if not pending else stage,stage=stage,bootargs_retired=ba_retired,adt_retired=dt_retired,
                writes=memory.events,regions=memory.dump(),pending=pending,stdout=log.getvalue(),stderr=err.getvalue(),
                source_commit=bs.PIN,actual_writers=['HV._write_boot_args:1823-1837','HV.start:2327-2330'],
                native_boot_admission=False)

def load_library(path):
    lib=C.CDLL(str(path))
    lib.vm_sptm_boot_publication_reference.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.POINTER(C.c_uint8),C.c_size_t,
        C.POINTER(dc.Edit),C.c_size_t,C.POINTER(bc.LayoutC),C.POINTER(dc.Layout),Write,C.c_void_p,C.POINTER(Result)]
    lib.vm_sptm_boot_publication_reference.restype=C.c_int
    return lib

def reference(c,recipient_write,lib):
    """Recompute C publications directly into the recipient's own backing."""
    raw=bytes.fromhex(c['bootargs_raw']);tree=bytes.fromhex(c['tree_raw'])
    a=(C.c_uint8*len(raw)).from_buffer_copy(raw);t=(C.c_uint8*len(tree)).from_buffer_copy(tree)
    keep=[];edits=[]
    for e in c['edits']:
        value=bytes.fromhex(e.get('data',''));data=(C.c_uint8*len(value)).from_buffer_copy(value);keep.append(data)
        edits.append(dc.Edit(e['path'].encode(),e['key'].encode(),data,len(value),1 if e.get('kind')=='delete'else 0))
    vector=(dc.Edit*len(edits))(*edits);ba=bc.LayoutC(**c['bootargs_layout']);dt=dc.Layout(**c['adt_layout']);r=Result()
    @Write
    def write(context,address,data,length):return int(bool(recipient_write(address,C.string_at(data,length))))
    lib.vm_sptm_boot_publication_reference(a,len(a),t,len(t),vector,len(vector),C.byref(ba),C.byref(dt),write,None,C.byref(r))
    return dict(status=r.status,stage=r.stage,bootargs_retired=bool(r.bootargs_retired),adt_retired=bool(r.adt_retired),
                bootargs={k:getattr(r.bootargs,k)for k,_ in bc.Result._fields_},adt={k:getattr(r.adt,k)for k,_ in dc.Result._fields_})

def build(out):
    out.mkdir(exist_ok=True);cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']
    cmd +=[str(HERE/f)for f in ('sptm_boot_publication.c','sptm_bootargs_source.c','sptm_adt_source.c')]
    cmd +=['-o',str(out/'boot_publication.so')]
    proc=subprocess.run(cmd,text=True,capture_output=True,env=dict(os.environ,TMPDIR=str(out)))
    save(out/'build.json',dict(command=cmd,returncode=proc.returncode,stdout=proc.stdout,stderr=proc.stderr))
    assert proc.returncode==0,proc.stderr
    return out/'boot_publication.so'

def cases():
    plan=json.loads((Q/'sptm-loader-plan/large-prefix.json').read_text());alloc=plan['allocation_abi']
    c=fixture(capacity=0x4c000,bootargs_address=alloc['ram_end']-0x4000,
              dt_address=plan['memory_map']['DeviceTree'][0],top_of_kernel_data=alloc['ram_end'],plan=plan)
    c['name']='T8132-source21-complete-ordered-publications';c['expected_status']=0
    rows=[c]
    small=copy.deepcopy(c);small['name']='ADT-capacity-fails-after-retired-BootArgs';small['expected_status']=2
    raw=bytearray(bytes.fromhex(small['bootargs_raw']));struct.pack_into('<I',raw,104,0x4000);small['bootargs_raw']=raw.hex()
    small['adt_layout']['capacity']=0x4000;small['outputs'][1]['size']=0x4000;rows.append(small)
    partial=copy.deepcopy(c);partial['name']='current-32-byte-prefix-remains-pending'
    ba=c['bootargs_layout'];phys=ba['phys_base'];virt=0xfffffe0010000000+(phys&((32<<20)-1))
    partial['bootargs_raw']=struct.pack('<HHIQQQ',2,0,0,virt,phys,ba['mem_size']).hex()
    partial['expected_status']=1;rows.append(partial)
    absent=copy.deepcopy(c);absent['name']='missing-source-capacity-after-retired-BootArgs';absent['adt_layout']['known_capacity']=0;absent['expected_status']=2;rows.append(absent)
    reject=copy.deepcopy(c);reject['name']='ADT-backing-unknown-after-retired-BootArgs';reject['reject_dt']=True;reject['expected_status']=2;rows.append(reject)
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-publication');a=p.parse_args()
    out=a.output.resolve();assert out.is_dir(),'root-provided Q-to-G directory required'
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='same memory receives full original BootArgs writer then original ADT publication; independent C directly links both raw producers in that order',
        expected='T8132 plus21 source fields publishes complete ADT; inherited DT capacity and VA-to-PA relation agree; failed ADT retains retired BootArgs and untouched DT storage; incomplete32-byte input stays pending',
        reject='rolled-back earlier publication, C installs original completed bytes, incoherent DT pointer/capacity, fabricated native handoff or full memory/order mismatch',
        native_boot_admission=False,continuous_loader_complete=False,old_passed_scopes_reexecuted=0))
    inputs=cases();saved=out/'source-original.json'
    if saved.exists():assert json.loads((out/'inputs.json').read_text())==inputs;source=json.loads(saved.read_text())
    else:save(out/'inputs.json',inputs);source=[dict(name=c['name'],**original(c))for c in inputs];save(saved,source)
    lib=load_library(build(out/'build'));rows=[]
    for c,expected in zip(inputs,source):
        mem=Memory(c);actual=reference(c,mem.write,lib);errors=[]
        if actual['status']!=c['expected_status']or actual['status']!=expected['status']:errors.append('pending/complete status')
        for key in ('stage','bootargs_retired','adt_retired'):
            if actual[key]!=expected[key]:errors.append(key)
        if mem.events!=expected['writes']:errors.append('full ordered publication bytes/address')
        if mem.dump()!=expected['regions']:errors.append('complete recipient memory')
        relation=None
        if actual['bootargs_retired']:
            ba=c['bootargs_layout'];address=ba['guest_base']+ba['bootargs_off'];raw=mem.read(address,108)
            virt,phys=struct.unpack_from('<QQ',raw,8);dt_va=struct.unpack_from('<Q',raw,96)[0];capacity=struct.unpack_from('<I',raw,104)[0]
            relation=dict(dt_PA=c['adt_layout']['address'],dt_VA=dt_va,virt_base=virt,phys_base=phys,devtree_size=capacity)
            if dt_va!=c['adt_layout']['address']-phys+virt:errors.append('DT VA/PA relation')
            if raw[104:108]!=bytes.fromhex(c['bootargs_raw'])[104:108]:errors.append('devtree_size inheritance')
            if c['adt_layout']['known_capacity']and capacity!=c['adt_layout']['capacity']:errors.append('explicit capacity coherence')
            if not actual['adt_retired']:
                region=mem.regions[1]
                if region['data']!=bytearray([region['fill']])*region['size']:errors.append('pending ADT changed recipient storage')
        row=dict(name=c['name'],**actual,ordered_writes=[dict(address=e['address'],bytes=e['length'])for e in mem.events],DT_relation=relation,errors=errors)
        rows.append(row);save(out/(c['name']+'-C.json'),dict(**row,writes=mem.events,regions=mem.dump()))
    result=dict(status='PASS_SPTM_BOOT_PUBLICATION'if all(not r['errors']for r in rows)else'FAIL',cases=rows,
                C_uses_original_completed_bytes=False,native_boot_admission=False,native_finalDT=False,
                continuous_loader_complete=False,old_passed_scopes_reexecuted=0)
    save(out/'checks.json',result);print(json.dumps(dict(status=result['status'],cases=len(rows),retirements=[dict(name=r['name'],BootArgs=r['bootargs_retired'],ADT=r['adt_retired'])for r in rows])))
    if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
