"""New returned-random VA selection and real missing-submap publishers only."""
from zone_va import *
from zone_early_random_check import services
from zone_random_seed_check import invariant
from map_entry_zone_check import persistent_equal
import gc,os,subprocess

class VaResult(C.Structure):
    _fields_=[(k,U)for k in('runs','pages','guards','mask','lead','bytes','random_calls','counter')]+[
        ('samples',U*64),('key',C.c_ubyte*32),('value',C.c_ubyte*32)]
class Producer(C.Structure):
    _fields_=[(k,U)for k in('maximum_pages','range_min','metadata_size','bits_size',
        'denominator','submap_size','owner','count')]

def load(name):return restore(json.loads((OUT/(name+'.json')).read_text()))
def report(name,row):
    (OUT/(name+'-check.json')).write_text(json.dumps(row,indent=2)+'\n')
    print(json.dumps(dict(case=name,pc=row.get('pc'),instructions=row.get('original_instructions'),
        result='PASS',checkpoint=row.get('checkpoint')),indent=2),flush=True)
def ref_select(lib,state,first,chunk,kma,submap,zone):
    r=VaResult();api,faults=services(state)
    lib.zone_va_select.argtypes=[C.c_void_p,U,U,U,U,U,U,C.POINTER(VaResult)]
    assert lib.zone_va_select(C.byref(api),B,zone,first,chunk,kma,submap,C.byref(r))==0,faults
    assert not faults
    return r

if __name__=='__main__':
    so=OUT/'zone_va.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(pathlib.Path(__file__).with_name('zone_va_readable.c'))],check=True)
    lib=C.CDLL(str(so));case=os.environ.get('ZONE_VA_CASE','select')
    if case=='select':
        n,o,p=resume_va(),resume_va(),resume_va()
        first=n[2].x[0]
        row=compare('real-returned-random-zone-va-selection',n,o,B+0x80859d8)
        assert n[2].pc==B+0x80859d8 and not n[2].error
        r=ref_select(lib,p,first,1,0x5100150,0,ENTRY_ZONE)
        got=dict(runs=r.runs,pages=r.pages,guards=r.guards,mask=hex(r.mask),lead=r.lead,bytes=hex(r.bytes),
            random_calls=r.random_calls,counter=r.counter)
        assert got==dict(runs=14,pages=14,guards=4,mask='0x2421',lead=0,bytes='0x48000',random_calls=4,counter=6),got
        assert n[2].x[26]==r.mask
        assert val(n[0],n[2].sp+0x94,4)==r.lead
        assert val(n[0],n[2].sp+0x98,4)==r.pages
        assert val(n[0],n[2].sp+0xa0,4)==r.guards
        assert val(n[0],n[2].sp+0xc0,4)==r.runs
        assert n[0].read_backing(B+0xab2f598,32)==bytes(r.key)
        assert n[0].read_backing(B+0xab2f5d8,32)==bytes(r.value)
        assert val(n[0],B+0xab2f618)==r.counter
        invariant(n);path=save_va('zone-va-selected-state',n)
        row.update(independent_readable_c_random_geometry_drbg_equal=True,selection=got,checkpoint=str(path))
        report('selection',row)
    elif case=='missing-submap':
        n,o=load('zone-va-selected-state'),load('zone-va-selected-state')
        row=compare('real-selected-zone-null-submap-mutex-read',n,o,RETURN)
        assert(n[2].pc,n[2].error,n[2].detail)==(B+0x802dc30,1,10)
        p=load('zone-va-selected-state');api,faults=services(p);out=U()
        lib.zone_va_submap_lock.argtypes=[C.c_void_p,U,U,C.POINTER(U)]
        assert lib.zone_va_submap_lock(C.byref(api),B,0,C.byref(out))==1
        assert out.value==0 and faults==[(10,2)],faults
        invariant(n);path=save_va('zone-va-missing-submap-state',n)
        row.update(independent_readable_c_actual_null_mutex_read_equal=True,checkpoint=str(path));report(case,row)
    elif case=='sizes':
        n,o,p=[initializer_abi(load('zone-va-selected-state'))for _ in range(3)]
        row=compare('real-zone-set-map-sizes-producer',n,o,RETURN)
        assert n[2].pc==RETURN and not n[2].error
        api,faults=services(p);r=Producer();lib.zone_va_sizes.argtypes=[C.c_void_p,U,C.POINTER(Producer)]
        assert lib.zone_va_sizes(C.byref(api),B,C.byref(r))==0,faults
        assert not faults
        persistent_equal(p,n,[(0x280000,0x290000),(INITIALIZER_STACK,INITIALIZER_STACK+0x10000)])
        assert(r.maximum_pages,r.range_min,r.metadata_size,r.bits_size)==(0,0xfffffe1f19994000,0x1820000,0)
        invariant(n);path=save_va('zone-va-sizes-state',n,initializer_component_abi=dict(
            caller='explicit zone_set_map_sizes then zone_init',stack=hex(INITIALIZER_STACK),size=0x10000,
            unexecuted_upstream=['enclosing kmem startup','zone-map VA reservation/assignment']))
        row.update(independent_readable_c_persistent_ram_equal=True,checkpoint=str(path));report(case,row)
    elif case=='register':
        def start():
            s=load('zone-va-sizes-state');s[2].pc=B+0x8731ac0;s[2].x[30]=RETURN;return s
        n,o,p=start(),start(),start()
        row=compare('real-zone-init-submap-register-to-kmem-suballoc',n,o,B+0x80c8e84)
        assert n[2].pc==B+0x80c8e84 and not n[2].error
        api,faults=services(p);r=Producer();lib.zone_va_submap_register.argtypes=[C.c_void_p,U,C.POINTER(Producer)]
        assert lib.zone_va_submap_register(C.byref(api),B,C.byref(r))==0,faults
        persistent_equal(p,n,[(INITIALIZER_STACK,INITIALIZER_STACK+0x10000)])
        assert(r.submap_size,r.owner,r.count)==(0xe6664000,B+0x79d3b40,1)
        assert n[2].x[0]==0x17000 and n[2].x[2]==r.submap_size
        assert val(n[0],B+0x79d3b40)==0
        invariant(n);path=save_va('zone-va-kmem-suballoc-entry-state',n)
        row.update(independent_readable_c_persistent_ram_equal=True,checkpoint=str(path));report(case,row)
    elif case=='constructor':
        n,o=load('zone-va-kmem-suballoc-entry-state'),load('zone-va-kmem-suballoc-entry-state')
        row=compare('real-kmem-suballoc-map-zone-expansion-to-resource-boundary',n,o,RETURN)
        assert(n[2].pc,n[2].error,n[2].detail)==(B+0x802dc30,1,10)
        invariant(n);path=save_va('zone-va-map-constructor-boundary-state',n)
        row.update(checkpoint=str(path));report(case,row)
    elif case=='constructor-reference':
        # Accepted raw run is an input. Only the new independent C model runs.
        p,n=load('zone-va-kmem-suballoc-entry-state'),load('zone-va-map-constructor-boundary-state')
        api,faults=services(p);r=VaResult();first=U();entry_sp=p[2].sp
        lib.zone_va_map_constructor.argtypes=[C.c_void_p,U,U,U,C.POINTER(VaResult),C.POINTER(U)]
        assert lib.zone_va_map_constructor(C.byref(api),B,THREAD,entry_sp,C.byref(r),C.byref(first))==1,faults
        assert faults==[(10,2)],faults
        persistent_equal(p,n,[(0x280000,0x290000),(INITIALIZER_STACK,INITIALIZER_STACK+0x10000)])
        context=entry_sp-0x220
        assert val(n[0],B+0xab61aa0)==context
        assert p[0].read_backing(context,24)==n[0].read_backing(context,24)
        assert(r.runs,r.pages,r.guards,r.mask,r.lead,r.bytes,r.counter)==(3,3,2,4,1,0x14000,8)
        zone_sp=n[2].sp+0x30
        assert val(n[0],zone_sp+0x94,4)==r.lead
        assert val(n[0],zone_sp+0x98,4)==r.pages
        assert val(n[0],zone_sp+0xa0,4)==r.guards
        row=json.loads((OUT/'constructor-check.json').read_text())
        row.update(independent_readable_c_persistent_ram_context_geometry_drbg_equal=True,
            map_zone_expander=hex(context),selection=dict(runs=r.runs,pages=r.pages,guards=r.guards,
            mask=hex(r.mask),lead=r.lead,bytes=hex(r.bytes),counter=r.counter))
        save_va('zone-va-map-constructor-boundary-state',n,observed_stop=row['native'])
        report('constructor',row)
    elif case=='finalize':
        # Independent readable model checks the accepted selection's complete
        # persistent state too. The 166681-word target run stays saved.
        p,n=resume_va(),load('zone-va-selected-state')
        ref_select(lib,p,p[2].x[0],1,0x5100150,0,ENTRY_ZONE)
        persistent_equal(p,n,[(0x280000,0x290000)])
        del p,n;gc.collect()
        # Correct-width C check against the already accepted 13-word fault.
        p=load('zone-va-selected-state');api,faults=services(p);out=U()
        lib.zone_va_submap_lock.argtypes=[C.c_void_p,U,U,C.POINTER(U)]
        assert lib.zone_va_submap_lock(C.byref(api),B,0,C.byref(out))==1
        assert faults==[(10,2)]
        checks=[json.loads((OUT/(name+'-check.json')).read_text())for name in
            ('selection','missing-submap','sizes','register','constructor')]
        checks[0]['independent_readable_c_persistent_ram_equal']=True
        checks[1]['independent_readable_c_fault_width']=2
        for name,row in zip(('selection','missing-submap','sizes','register','constructor'),checks):
            row['checkpoint']=str(OUT/pathlib.Path(row['checkpoint']).name)
            (OUT/(name+'-check.json')).write_text(json.dumps(row,indent=2)+'\n')
        for name in('zone-va-sizes-state','zone-va-kmem-suballoc-entry-state'):
            state=load(name);save_va(name,state);del state;gc.collect()
        # restore() intentionally clears transient execution errors. Preserve
        # the accepted constructor fault in checkpoint metadata, not the Frame.
        boundary=OUT/'zone-va-map-constructor-boundary-state.json'
        data=json.loads(boundary.read_text())
        data['stop']={key:checks[-1]['native'][key]for key in('pc','error','detail')}
        boundary.write_text(json.dumps(data,indent=2)+'\n');del data
        assert checks[-1]['independent_readable_c_persistent_ram_context_geometry_drbg_equal']
        final=dict(result='PASS',**component_provenance(),old_checks_reexecuted=False,
            new_original_instructions=sum(r['original_instructions']for r in checks),checks=checks,
            checkpoint=str(OUT/'zone-va-map-constructor-boundary-state.json'),
            next_resource='real zone15 early map inventory / vm_map_steal_memory producer',
            scope_of_c='geometry and DRBG plus all persistent producer/constructor RAM and expander context')
        (OUT/'checks.json').write_text(json.dumps(final,indent=2)+'\n')
        print(json.dumps(dict(result='PASS',instructions=final['new_original_instructions'],checkpoint=final['checkpoint']),indent=2))
    else:raise ValueError(case)
