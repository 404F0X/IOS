"""One new producer/consumer run; accepted early VM paths are inputs."""
from model import *
import os

class Created(C.Structure):_fields_=[('map',U),('holes',U)]
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class API(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write)]
Sign=C.CFUNCTYPE(U,U,U)

def reference(state):
    b,a,f=state;faults=[]
    @Read
    def rd(context,address,out,width):
        try:
            if any(v in b.uninitialized for v in range(address,address+width)):raise KeyError('undefined')
            C.memmove(out,b.read_backing(address,width),width);return 0
        except Exception as exc:faults.append((hex(address),width,repr(exc)));return 1
    @Write
    def wr(context,address,data,width):
        try:
            b.write_backing(address,C.string_at(data,width));b.uninitialized.difference_update(range(address,address+width));return 0
        except Exception as exc:faults.append((hex(address),width,repr(exc)));return 1
    api=API(None,rd,wr);lib=C.CDLL(str(OUT/'readable.so'))
    @Sign
    def sign(pointer,modifier):return a.pac.sign(pointer,modifier,'da')
    lib.kernel_map_publish.argtypes=[C.POINTER(API),U,U,C.POINTER(Created),Sign]
    out=Created();rc=lib.kernel_map_publish(C.byref(api),B,THREAD,C.byref(out),sign)
    assert rc==0 and not faults,(rc,faults)
    return out

def persistent_equal(p,n):
    pb,pa,pf=p;nb,na,nf=n
    for base,region in nb.regions.items():
        if base==STACK:continue
        assert pb.regions[base]==region,('readable RAM',hex(base),next((j for j,(x,y)in enumerate(zip(pb.regions[base],region))if x!=y),None))
    assert pb.image.overlay==nb.image.overlay,'readable overlay'
    assert pb.uninitialized==nb.uninitialized,'readable defined bytes'

def finish():
    """New C reference and two real consumer instructions only."""
    report=json.loads((OUT/'checks.json').read_text())
    with gzip.open(OUT/'kernel-map-published-state.json.gz','rt')as stream:published=json.load(stream)
    with gzip.open(report['checkpoint'],'rt')as stream:initializer=json.load(stream)
    p=restore(published);n=restore(initializer);b,a,f=p;faults=[]
    @Read
    def rd(context,address,out,width):
        try:
            if any(v in b.uninitialized for v in range(address,address+width)):raise KeyError('undefined')
            C.memmove(out,b.read_backing(address,width),width);return 0
        except KeyError:faults.append((address,width));return 1
    @Write
    def wr(context,address,data,width):
        b.write_backing(address,C.string_at(data,width));b.uninitialized.difference_update(range(address,address+width));return 0
    @Sign
    def auth(token,modifier):return a.pac.auth(token,modifier,'da')
    api=API(None,rd,wr);lib=C.CDLL(str(OUT/'readable.so'));entry=U();fault=U()
    lib.kernel_first_region.argtypes=[C.POINTER(API),U,U,C.POINTER(U),C.POINTER(U),Sign]
    rc=lib.kernel_first_region(C.byref(api),B,THREAD,C.byref(entry),C.byref(fault),auth)
    assert rc==1 and faults==[(0x4c,1)] and fault.value==0x4c,(rc,faults)
    assert initializer['stop']==dict(pc=hex(B+0x80d7b88),error=1,detail=hex(fault.value))
    assert n[2].x[1]==entry.value
    persistent_equal(p,n)
    # The initializer remains the active checkpoint. A separate explicit
    # consumer probe replays its retained caller's pure ADRP/LDR pair only.
    probe_n,probe_o=consumer(restore(initializer)),consumer(restore(initializer))
    reload=compare('real-caller-two-word-kernel-map-global-reload',probe_n,probe_o,B+0x8732310)
    assert probe_n[2].x[0]==val(n[0],B+0x7ad2798)!=0x17000
    probe=checkpoint('kernel-map-caller-reload-state',probe_n,
        caller_probe_scope='separate two-word global-read component; initializer has not returned',
        suspended_kernel_map_initializer_frame=initializer['frame'],
        suspended_kernel_map_initializer_stop=initializer['stop'])
    report['checks'].append(reload)
    report.update(new_original_instructions=sum(row['original_instructions']for row in report['checks']),
        independent_readable_c_all_persistent_ram_through_resource_equal=True,
        first_entry=hex(entry.value),first_entry_range=[hex(B),hex(B+0x1000000000)],
        real_caller_reloaded_kernel_map=hex(probe_n[2].x[0]),caller_probe_checkpoint=str(probe),
        initializer_returned=False,zone_submap_published=False,
        next_resource=dict(name='kernel_pmap_store.pmap_pt_attr',field=hex(B+0xab81840),
            value=hex(val(n[0],B+0xab81840)),read=hex(fault.value),pc=hex(n[2].pc)))
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','kernel_map',
        'endpoint','error','detail','checkpoint','real_caller_reloaded_kernel_map','next_resource')},indent=2))

if __name__=='__main__':
    if os.environ.get('VM_BOOTSTRAP_PHASE')=='finish':
        finish();raise SystemExit(0)
    checks=[];publication=OUT/'publication-raw-check.json'
    previous=OUT/'checks.json'
    phase='initializer'
    if previous.exists():
        previous=json.loads(previous.read_text());checks=previous['checks']
        with gzip.open(previous['checkpoint'],'rt')as stream:data=json.load(stream)
        n,o=restore(data),restore(data);kernel_map=val(n[0],B+0x7ad2798)
        phase=previous.get('phase','initializer')
        if n[2].pc not in code:raise RuntimeError('next exact PC still requires target implementation: '+hex(n[2].pc))
    elif publication.exists()and json.loads(publication.read_text()).get('independent_readable_c_all_persistent_ram_equal'):
        row=json.loads(publication.read_text())
        with gzip.open(OUT/'kernel-map-published-state.json.gz','rt')as stream:data=json.load(stream)
        n,o=restore(data),restore(data);kernel_map=val(n[0],B+0x7ad2798)
    else:
        n,o,p=producer(),producer(),producer()
        row=compare('kmem-init-real-constructor-and-global-publication',n,o,B+0x8733f0c)
        checkpoint('kernel-map-published-state',n)
        result=reference(p);persistent_equal(p,n)
        kernel_map=val(n[0],B+0x7ad2798)
        assert kernel_map==result.map and kernel_map!=0x17000
        row.update(independent_readable_c_all_persistent_ram_equal=True,kernel_map=hex(kernel_map),
            pmap=hex(n[1].pac.auth(val(n[0],kernel_map+0x40),
                ((kernel_map+0x40)&0xffffffffffff)|0x250c000000000000,'da')),
            bounds=[hex(val(n[0],kernel_map+off))for off in(0x20,0x28)])
        publication.write_text(json.dumps(row,indent=2)+'\n')
    if not checks:checks.append(row)
    # Continue the genuine initializer, including its real VM reservations.
    if phase=='initializer':
        row=compare('kmem-init-real-pmap-regions-and-return-'+str(len(checks)),n,o,RETURN)
        checks.append(row);path=checkpoint('kernel-map-initializer-state',n)
    if phase=='initializer'and n[2].pc==RETURN and not n[2].error:
        consumer(n);consumer(o)
        phase='consumer'
    if phase=='consumer':
        row=compare('same-bus-zone-submap-real-parent-global-reload-'+str(len(checks)),n,o,RETURN)
        checks.append(row);path=checkpoint('kernel-map-consumer-state',n)
    report=dict(result='PASS',scope=saved['scope'],caller=saved['caller'],unmet_boot=saved['unmet_boot'],
        checks=checks,new_original_instructions=sum(row['original_instructions']for row in checks),
        kernel_map=hex(kernel_map),endpoint=hex(n[2].pc),error=n[2].error,detail=hex(n[2].detail),
        checkpoint=str(path),phase=phase,old_checks_reexecuted=False)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','kernel_map','endpoint','error','detail','checkpoint')},indent=2))
