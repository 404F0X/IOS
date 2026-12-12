"""Earliest workspace/descriptor inputs -> real SPTM outer mapping on one Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_boot_inventory_composed_check as inventory
import sptm_boot_mapping_check as mapping
import sptm_boot_barriers as barriers
from vnode_reference_check import U,Bus,Invoke,load,save,compressed,memory
HERE=Path(__file__).resolve().parent

def prepare(k=None):
    c=inventory.prepare(k);before=memory(c['blocks']);mapping.declare_inputs(k,c);after=memory(c['blocks'])
    assert all(after[a]==v for a,v in before.items())
    c['barrier_domain']=copy.deepcopy(barriers.PROFILE)
    c.update(name='earliest-workspace-descriptors-through-real-mapping',
        semantic_scope='workspace/descriptor and mapping/merge PC-aware; prefix and qsort are explicit algorithm semantic boundaries',
        native_boot_admission=False,old_LAB_state_imported=False)
    return c

def prefix_originals(c,k,out,parent):
    source=load(parent/'source.json');ts=[];previous=None
    for label,module,a in inventory.stages(c):
        q=copy.deepcopy(c);q.pop('stop_pc',None);q.update(a)
        if previous:q['blocks']=previous['blocks']
        ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
        if not ip.exists():compressed(ip,q)
        q=load(ip)
        if not tp.exists():
            stem=label+'-return'if label=='descriptor-0' and(parent/(label+'-return-target.json.gz')).exists()else label
            old=load(parent/(stem+'-input.json.gz'));target=load(parent/(stem+'-target.json.gz'))
            w,d,_=module.bind(k);s=next(row['source']for row in source['components']if row['module']==module.__name__)
            t=inventory.read_proof(q,target,old,w,s,out/(label+'-read-proof.json'));compressed(tp,t)
        t=load(tp);assert not t['status']and not t['strict']and not t['pending'],(label,t['strict'])
        ts.append(t);previous=t
    return ts

def derive_barriers(c,t):
    """Recompute event effects against the newly proven recipient access log.

    Event positions come from the original execution's public-access cursors.
    The replay proves every access at those positions; epochs/effects are
    evaluated afresh, never copied as hardware state.
    """
    private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
    beats=[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in t['accesses']if not private(a)for j in range(0,n,8)]
    positions=[pc for pc in t['trace']if pc in barriers.SITES]
    assert positions==[e['pc']for e in t['architecture_events']]
    state=barriers.SerialDomain(c);events=[];last=0
    for old in t['architecture_events']:
        n=old['committed_public_accesses'];assert last<=n<=len(beats);last=n
        event=state.event(old['pc'],old['operand'],beats[:n]);assert event==old
        events.append(event)
    return events

def originals(c,k,out,inventory_parent,mapping_parent):
    ts=prefix_originals(c,k,out,inventory_parent);post=copy.deepcopy(c);post['blocks']=ts[-1]['blocks'];post.update(mapping.abi(c,frame=ts[-1]['frame']))
    ip=out/'mapping-input.json.gz';tp=out/'mapping-target.json.gz'
    if not ip.exists():compressed(ip,post)
    post=load(ip)
    if not tp.exists():
        old=load(mapping_parent/'input.json.gz');target=load(mapping_parent/'target.json.gz');w,d,_=mapping.bind(k)
        t=inventory.read_proof(post,target,old,w,load(mapping_parent/'source.json'),out/'mapping-read-proof.json')
        t['architecture_events']=derive_barriers(post,t)
        t['barrier_effects_recomputed_from_recipient_accesses']=True
        compressed(tp,t)
    ts.append(load(tp));return ts

def build(out):
    out.mkdir(parents=True,exist_ok=True);so=out/'reference.so'
    units=[HERE/n for n in('sptm_boot_workspace.c','sptm_debug_header.c','sptm_bzero.c','sptm_boot_descriptor.c','sptm_boot_mapping.c','sptm_boot_tables.c','sptm_boot_allocate.c','sptm_page_permissions.c','sptm_boot_regions.c','sptm_io_sort.c')]
    units += [HERE.parent/'sptm_startup_memory'/n for n in('boot_layout.c','allocator.c')]
    build=subprocess.run(['gcc','-std=c11','-O2','-fno-strict-aliasing','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(p)for p in units],'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
    lib=C.CDLL(str(so.resolve()))
    for symbol,module in [('vm_sptm_boot_workspace_reference',inventory.workspace),('vm_sptm_boot_descriptor_reference',inventory.desc),('vm_sptm_boot_mapping_reference',mapping)]:
        getattr(lib,symbol).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(module.Result)]
    lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(inventory.layout.Services),U,U,U,U,U,C.POINTER(inventory.layout.Result)]
    return lib

def reference(lib,c):
    first=inventory.reference(lib,c)
    own=copy.deepcopy(c);own['blocks']=first['blocks'];own.update(mapping.abi(c))
    last=mapping.reference(lib,own)
    return dict(inventory=first,mapping=last,blocks=last['blocks'],prefix_runs_from_earliest=1,target_output_RAM_imported=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--inventory-parent',type=Path,default=Path('../../sptm-boot-inventory-composed'));p.add_argument('--mapping-parent',type=Path,default=Path('../../sptm-boot-mapping'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-mapping-composed'));p.add_argument('--reference-name',default='C');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
    if not a.targets_only:assert load(a.mapping_parent/'checks.json')['status']=='PASS_SPTM_BOOT_MAPPING'
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='earliest raw workspace/descriptor backing can produce root/pools/metadata and complete mapping/regions/software bit8 on one recipient',expected='all original stages read-proof reusable; C runs producers once then own mapping without reseeding',reject='any CPU/word/read proof difference, barrier effect or final RAM/access/state difference, target RAM import or successful service',prefix_data_semantics_only=True,qsort_algorithm_semantics_only=True,native_boot_admission=False))
    ip=out/'input.json.gz'
    if not ip.exists():compressed(ip,prepare(a.firmware))
    c=load(ip);ts=originals(c,a.firmware,out,a.inventory_parent,a.mapping_parent)
    if a.targets_only:
        print(dict(reused_original_words=sum(t['instructions']for t in ts),new_original_words=0,stops=[hex(t['stop'])for t in ts]));return
    co=out/a.reference_name;lib=build(co);cp=co/'result.json.gz'
    if not cp.exists():compressed(cp,reference(lib,c))
    g=load(cp);base=inventory.compare(c,ts[:5],g['inventory'],co);save(co/'inventory-prefix-checks.json',base)
    row=mapping.compare(load(out/'mapping-input.json.gz'),ts[-1],g['mapping'],co);assert not row['errors'],row
    row.update(logical_words=row['new_original_words'],new_original_words=0,reused_original_words=ts[-1]['instructions'])
    private=lambda address:any(lo<=address<hi for lo,hi in c['private_ranges']);tm,gm=memory(ts[-1]['blocks']),memory(g['blocks']);assert all(private(a)or gm[a]==v for a,v in tm.items())
    checks=dict(status='PASS_EARLIEST_SPTM_MAPPING',new_original_words=0,reused_original_words=sum(t['instructions']for t in ts),PC_aware_public_accesses=base['PC_aware_public_accesses']+row['public_accesses'],applicable_RAM_bytes=sum(not private(a)for a in tm),mapping=row,prefix_runs_from_earliest=1,barrier_effects_recomputed=True,target_output_RAM_imported=False,successful_callee_services=0,native_boot_admission=False,old_LAB_state_imported=False,prefix_data_semantics_only=True,qsort_algorithm_semantics_only=True)
    save(co/'checks.json',checks);save(out/'checks.json',checks);print(checks)
if __name__=='__main__':main()
