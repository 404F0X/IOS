"""Resume the saved real leaf commit at DMB in an explicit software domain."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_boot_barriers as domain
import sptm_boot_tables_check as tables
from early_map_inventory_check import replay_read_proof
from vnode_reference_check import U,Bus,Read,Write,Action,Invoke,load,save,compressed,memory
HERE=Path(__file__).resolve().parent

def reference(lib,c):
    cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];barriers=domain.SerialDomain(c)
    @Read
    def read(_,pc,a,n,out):
        if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
        raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
    @Write
    def write(_,pc,a,n,value):
        if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
        raw=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
    @Action
    def action(_,kind,pc,word,out):
        assert kind==11
        event=barriers.event(pc,word,accesses);events.append(event)
        if not event['known']:strict.append([3,pc,word,0]);return 0
        out[0]=0;return 1
    @Invoke
    def invoke(_,p,out):
        calls.append(tables.prefix.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
    bus=Bus(None,read,read,write,action);r=tables.Result()
    lib.vm_sptm_boot_tables_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
    if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
    return dict(status=r.status,result=tables.prefix.vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=events,
        blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-tables'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-barriers'));p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='explicit serialized Normal-RAM domain determines DMB ordering and ISB fetch epoch without hardware completion',expected='reuse all old reads/writes up to DMB; actual two barriers and epilogue return; independent C recomputes leaf/count and same events',reject='any read-proof/access/RAM/architecture/return difference or imported target state in C',old_target_reexecution=0))
    c=copy.deepcopy(load(a.parent/'commit-input.json.gz'));c['barrier_domain']=copy.deepcopy(domain.PROFILE)
    ip=out/'input.json.gz'
    if not ip.exists():compressed(ip,c)
    c=load(ip);old=load(a.parent/'commit-target.json.gz');assert old['strict']==[[3,domain.B+0x88208,0xd5033bbf,0]]
    w,d,source=tables.bind(a.firmware)
    if not(out/'source.json').exists():save(out/'source.json',source)
    post=copy.deepcopy(c);proof=replay_read_proof(post,old['accesses']);f=old['frame'];assert f['pc']==domain.B+0x88208
    private=lambda address:any(lo<=address<hi for lo,hi in c['private_ranges'])
    public=[row for row in proof if not private(row[2])]
    post['serial_barrier_state']=dict(public_accesses=sum((r[3]+7)//8 for r in public),public_writes=sum((r[3]+7)//8 for r in public if r[0]=='w'),order_epoch=0,fetch_epoch=0)
    post.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28,stop_pc=c['registers'][30])
    if not(out/'tail-input.json.gz').exists():compressed(out/'tail-input.json.gz',post)
    tp=out/'tail-target.json.gz'
    if not tp.exists():compressed(tp,domain.original(load(out/'tail-input.json.gz'),w,d))
    tail=load(tp);assert not tail['status'] and not tail['strict'] and tail['stop']==c['registers'][30],tail['strict']
    joined=copy.deepcopy(tail);joined['accesses']=old['accesses']+tail['accesses'];joined['instructions']=old['instructions']+tail['instructions'];joined['initial_frame']=old['initial_frame'];joined['trace']=old['trace'][:-1]+tail['trace']
    compressed(out/'target.json.gz',joined)
    save(out/'prefix-read-proof.json',dict(all_ordered_reads_equal=True,accesses=len(proof),reused_original_words=old['instructions'],new_original_words=tail['instructions'],old_unknown_barrier_not_retired=True,barrier_state_derived_from_this_prefix=post['serial_barrier_state']))
    co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';units=[HERE/n for n in('sptm_boot_tables.c','sptm_boot_allocate.c','sptm_page_permissions.c')]
    if not(co/'source.c').exists():(co/'source.c').write_bytes((HERE/'sptm_boot_tables.c').read_bytes())
    assert(co/'source.c').read_bytes()==(HERE/'sptm_boot_tables.c').read_bytes(),'changed C needs a new --reference-name'
    if not so.exists():
        build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(q)for q in units],'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_tables_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(tables.Result)]
    cp=co/'result.json.gz'
    if not cp.exists():compressed(cp,reference(lib,c))
    g=load(cp);row=tables.compare(c,joined,g,co,'commit-software-domain');assert not row['errors'],row
    checks=dict(status='PASS_SPTM_SOFTWARE_BARRIERS',new_original_words=tail['instructions'],reused_original_words=old['instructions'],row=row,architecture_events=g['architecture_events'],native_hardware_completion=False,old_unknown_domain_case_unchanged=True)
    save(co/'checks.json',checks);save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
