"""New early-inventory producer/consumer, never replaying retained VM paths."""
from early_vm_inventory import *
from zone_early_random_check import services
from zone_random_seed_check import invariant
from map_entry_zone_check import persistent_equal
import os,subprocess
class Created(C.Structure):_fields_=[('map',U),('holes',U)]
class EnterResult(C.Structure):_fields_=[('error',U),('panic_pc',U),('end',U)]

def report(name,row):
    (OUT/(name+'-check.json')).write_text(json.dumps(row,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',phase=name,instructions=row['original_instructions'],
        native=row['native'],checkpoint=row.get('checkpoint')),indent=2),flush=True)

if __name__=='__main__':
    so=OUT/'early_vm_inventory.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(pathlib.Path(__file__).with_name('early_vm_inventory_readable.c'))],check=True)
    lib=C.CDLL(str(so));phase=os.environ.get('EARLY_VM_PHASE','static')
    if phase=='static':
        n,o,p=inventory_entry(),inventory_entry(),inventory_entry()
        row=compare_inventory('actual-vm-map-steal-static-zone-early-mem-init',n,o,RETURN)
        assert n[2].pc==RETURN and not n[2].error,row
        api,faults=services(p);lib.early_vm_static_inventory.argtypes=[C.c_void_p,U]
        assert lib.early_vm_static_inventory(C.byref(api),B)==0 and not faults,faults
        persistent_equal(p,n,[(EARLY_STACK,EARLY_STACK+0x10000)])
        invariant(n);path=save_inventory('early-vm-static-state',n)
        row.update(independent_readable_c_persistent_ram_equal=True,checkpoint=str(path))
        report(phase,row)
    elif phase=='cram':
        n,o=[map_init_continuation(load_inventory('early-vm-static-state'))for _ in range(2)]
        row=compare_inventory('actual-archived-vm-map-init-early-zone-cram',n,o,RETURN)
        invariant(n);path=save_inventory('early-vm-cram-state',n)
        row.update(checkpoint=str(path));report(phase,row)
    elif phase=='cram-reference':
        p,n=load_inventory('early-vm-static-state'),load_inventory('early-vm-cram-state')
        api,faults=services(p);lib.early_vm_cram_inventory.argtypes=[C.c_void_p,U,U]
        rc=lib.early_vm_cram_inventory(C.byref(api),B,THREAD)
        assert rc==0 and not faults,(rc,faults)
        persistent_equal(p,n,[(0x340000,0x350000),(EARLY_STACK,EARLY_STACK+0x10000)])
        row=json.loads((OUT/'cram-check.json').read_text())
        row.update(independent_readable_c_persistent_ram_equal=True,free_elements=[
            val(n[0],B+0xab60f40+index*0xc0+0xa8,4)for index in range(15,18)])
        assert row['free_elements']==[78,204,512]
        report('cram',row)
    elif phase=='construct':
        n,o=[submap_continuation(load_inventory('early-vm-cram-state'))for _ in range(2)]
        row=compare_inventory('real-produced-map-inventory-consumed-by-kmem-suballoc',n,o,B+0x80cdaf0)
        assert n[2].pc==B+0x80cdaf0 and not n[2].error
        invariant(n);path=save_inventory('early-vm-map-created-state',n)
        row.update(checkpoint=str(path));report(phase,row)
    elif phase=='construct-reference':
        p,n=load_inventory('early-vm-cram-state'),load_inventory('early-vm-map-created-state')
        api,faults=services(p);r=Created();lib.early_vm_create_map.argtypes=[C.c_void_p,U,U,U,C.POINTER(Created)]
        rc=lib.early_vm_create_map(C.byref(api),B,THREAD,0xe6664000,C.byref(r))
        assert rc==0 and not faults,(rc,faults)
        persistent_equal(p,n,[(0x390000,0x3a0000)])
        assert r.map==n[2].x[5] and val(n[0],r.map+0x70,4)==2
        row=json.loads((OUT/'construct-check.json').read_text())
        row.update(independent_readable_c_persistent_ram_equal=True,map=hex(r.map),holes=hex(r.holes))
        report('construct',row)
    elif phase=='enter':
        n,o=[load_inventory('early-vm-map-created-state')for _ in range(2)]
        row=compare_inventory('real-vm-map-enter-and-kmem-suballoc-result',n,o,RETURN)
        invariant(n);path=save_inventory('early-vm-map-enter-state',n)
        row.update(checkpoint=str(path),arguments=list(map(hex,n[2].x[:9])),
            sp=hex(n[2].sp),parent_bounds=[hex(val(n[0],0x17000+off))for off in(0x20,0x28)])
        report(phase,row)
    elif phase=='enter-reference':
        p,n=load_inventory('early-vm-map-created-state'),load_inventory('early-vm-map-enter-state')
        api,faults=services(p);r=EnterResult();f=p[2]
        lib.early_vm_enter_fixed_submap.argtypes=[C.c_void_p]+[U]*8+[C.POINTER(EnterResult)]
        rc=lib.early_vm_enter_fixed_submap(C.byref(api),B,THREAD,f.x[0],f.x[5],
            val(p[0],f.x[1]),f.x[2],f.x[4],f.x[22],C.byref(r))
        assert rc==0 and not faults,(rc,faults)
        persistent_equal(p,n,[(0x390000,0x3a0000)])
        assert r.error==n[2].x[24]==1 and r.panic_pc==n[2].pc
        invariant(n);row=json.loads((OUT/'enter-check.json').read_text())
        row.update(independent_readable_c_persistent_ram_equal=True,kern_return=r.error,
            requested_end=hex(r.end),next_boundary='real KMS_NOFAIL panic call')
        report('enter',row)
    else:raise ValueError(phase)
