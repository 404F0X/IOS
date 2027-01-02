"""One new genuine-Args/root/pmap producer case, reusing accepted inventory."""
from bootstrap_model import *
import os

Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class API(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write)]
class Result(C.Structure):_fields_=[(name,U)for name in('root_pa','root_va','group','id','attr','fault')]

def reference_only():
    """Independent public-source model; no target instructions are replayed."""
    report=json.loads((OUT/'checks.json').read_text())
    with gzip.open(report['checkpoint'],'rt')as stream:data=json.load(stream)
    n=restore_bootstrap(data);p=start();b,a,f=p;faults=[]
    @Read
    def rd(context,address,out,width):
        try:
            if any(v in b.uninitialized for v in range(address,address+width)):raise KeyError('undefined')
            C.memmove(out,b.read_backing(address,width),width);return 0
        except KeyError:faults.append((address,width));return 1
    @Write
    def wr(context,address,source,width):
        b.write_backing(address,C.string_at(source,width));b.uninitialized.difference_update(range(address,address+width));return 0
    api=API(None,rd,wr);lib=C.CDLL(str(OUT/'bootstrap_readable.so'));result=Result()
    lib.bootstrap_reference.argtypes=[C.POINTER(API),U,U,C.POINTER(Result)]
    rc=lib.bootstrap_reference(C.byref(api),B,ARGS,C.byref(result))
    assert rc==1 and faults==[(B+0xab9bfb0,8)],(rc,faults)
    assert data['stop']==dict(pc=hex(B+0x814ca60),error=1,detail=hex(result.fault))
    for base,region in n[0].regions.items():
        if base==BOOTSTRAP_STACK:continue
        assert b.regions[base]==region,('readable RAM',hex(base),
            [(hex(base+j),x,y)for j,(x,y)in enumerate(zip(b.regions[base],region))if x!=y][:40])
    assert b.image.overlay==n[0].image.overlay,('readable overlay',
        [(hex(k),b.image.overlay.get(k),n[0].image.overlay.get(k))
         for k in b.image.overlay.keys()|n[0].image.overlay.keys()
         if b.image.overlay.get(k)!=n[0].image.overlay.get(k)][:20])
    assert b.uninitialized==n[0].uninitialized,'readable defined bytes'
    report.update(independent_readable_c_all_persistent_ram_through_resource_equal=True,
        compact_id=result.id,pmap_group=hex(result.group),
        producer_entries=['arm_init Args-copy slice@814f6f8','arm_vm_init root slice@814ffc8','pmap_bootstrap@8141acc'],
        diagnostic_read_only_replay=dict(pc=hex(B+0x7ffda90),reason='actual format8 fixup read provider installed'),
        kernel_pmap_range=[hex(val(n[0],B+0xab81830)),hex(val(n[0],B+0xab81838))],
        next_resource=dict(name='mem_size',address=hex(result.fault),width=8,
            producer='arm_vm_init BootArgs rounding/cap at 814ff30',pc=hex(B+0x814ca60)),
        original_kernel_map_fault_preserved=True,kernel_map_initializer_reexecuted=False)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions',
        'independent_readable_c_all_persistent_ram_through_resource_equal','compact_id','next_resource')},indent=2))

if __name__=='__main__':
    if os.environ.get('VM_BOOTSTRAP_PHASE')=='reference':
        reference_only();raise SystemExit(0)
    prior=OUT/'checks.json'
    if prior.exists():
        report=json.loads(prior.read_text());checks=report['checks']
        with gzip.open(report['checkpoint'],'rt')as stream:d=json.load(stream)
        n,o=restore_bootstrap(d),restore_bootstrap(d)
        if d['stop']==dict(pc=hex(B+0x814ca60),error=1,detail=hex(B+0xab9bfb0))and any(
                B+0xab9bfb0+j in n[0].uninitialized for j in range(8)):
            print(json.dumps(dict(result='RETAINED',checkpoint=report['checkpoint'],
                next_resource='arm_vm_init BootArgs-dependent mem_size producer',
                target_instructions_reexecuted=0),indent=2));raise SystemExit(0)
        if n[2].pc==B+0x7ffdac4 and d['stop']['detail']=='0x160000003b282b8':
            # Replay the real read-only table/bitmap load block after the
            # actual image's chained-fixup provider becomes available.
            for b,a,f in(n,o):f.pc=B+0x7ffda90
        if n[2].pc not in code:raise RuntimeError('next target PC still missing: '+hex(n[2].pc))
    else:
        n,o=start(),start();checks=[]
        row=compare('actual-exported-args-through-arm-init-copy',n,o,B+0x814f718)
        checks.append(row)
        root_writer(n);root_writer(o)
        row=compare('actual-arm-vm-init-root-publication-via-libsptm',n,o,B+0x814fff8)
        checks.append(row);save('bootstrap-root-state',n)
        pmap_entry(n);pmap_entry(o)
    row=compare('actual-pmap-bootstrap-through-next-resource-'+str(len(checks)),n,o,RETURN)
    checks.append(row);path=save('bootstrap-pmap-state',n)
    report=dict(result='PASS',scope=saved['scope'],caller=saved['caller'],unmet_boot=saved['unmet_boot'],
        checks=checks,new_original_instructions=sum(r['original_instructions']for r in checks),
        endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
        cpu_ttep=hex(val(n[0],B+0x79d90f8)),cpu_tte=hex(val(n[0],B+0x79d9100)),
        pmap_pt_attr=hex(val(n[0],B+0xab81840)),checkpoint=str(path),
        pmap_bootstrap_returned=n[2].pc==RETURN and not n[2].error,
        old_checks_reexecuted=False)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','endpoint','error','detail',
        'cpu_ttep','cpu_tte','pmap_pt_attr','checkpoint')},indent=2))
