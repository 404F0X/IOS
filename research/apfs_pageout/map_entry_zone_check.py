"""One new raw-word/readable-C producer and its changed allocator consumer."""
from map_entry_zone import *
import subprocess


def readable_library():
    output = OUT/'map_entry_zone.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output),str(pathlib.Path(__file__).with_name('map_entry_zone_readable.c'))],check=True)
    return C.CDLL(str(output))


def services(state):
    b, a, f = state
    errors, writes = [], []
    R = C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
    W = C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
    class API(C.Structure):
        _fields_ = [('context',C.c_void_p),('read',R),('write',W)]
    @R
    def rd(ctx,address,out,width):
        try:
            if any(p in b.uninitialized for p in range(address,address+width)):
                raise KeyError(('uninitialized',hex(address)))
            C.memmove(out,b.read_backing(address,width),width)
            return 0
        except Exception as e:
            errors.append(repr(e));return 1
    @W
    def wr(ctx,address,source,width):
        try:
            data = C.string_at(source,width)
            b.write_backing(address,data)
            b.uninitialized.difference_update(range(address,address+width))
            writes.append((address,data.hex()))
            return 0
        except Exception as e:
            errors.append(repr(e));return 1
    return API(None,rd,wr),errors,writes


class Result(C.Structure):
    _fields_ = [(name,U) for name in ('stop_pc','address','zone','stats','reserve',
        'preemption_before','preemption_after')]


def persistent_equal(model,target,stack_ranges):
    pb,pa,pf = model;nb,na,nf = target
    for address,data in pb.regions.items():
        wanted = nb.regions[address]
        assert len(data)==len(wanted)
        assert all(x==y or any(lo<=address+i<hi for lo,hi in stack_ranges)
            for i,(x,y) in enumerate(zip(data,wanted))),('readable RAM',hex(address))
    assert pb.image.overlay==nb.image.overlay, 'readable image overlay'
    assert pb.uninitialized==nb.uninitialized, 'readable definedness'


if __name__=='__main__':
    n,o,p = producer(),producer(),producer()
    checks = [compare('real-vm-map-zone-init-publication',n,o,B+0x87350ec)]
    assert n[2].error==0 and n[1].registers==o[1].registers
    assert n[0].uninitialized==o[0].uninitialized
    lib = readable_library();api,errors,writes = services(p);r = Result()
    lib.map_entry_zone_publish.argtypes = [C.c_void_p,U,U,C.POINTER(Result)]
    assert lib.map_entry_zone_publish(C.byref(api),B,THREAD,C.byref(r))==0,errors
    assert not errors
    assert (r.stop_pc,r.zone,r.stats,r.reserve,r.preemption_before,r.preemption_after)==(
        B+0x87350ec,ENTRY_ZONE,B+0xac169b8,32,3,3)
    persistent_equal(p,n,[(STACK,STACK+0x10000)])
    target_writes = [(row[2],row[3])for row in n[0].log if row[0]=='w'
        and not STACK<=row[2]<STACK+0x10000]
    assert writes==target_writes, 'readable ordered persistent stores'
    published = save_checkpoint('map-entry-zone-published-state',n)
    # Clone the accepted, newly produced state for the independent successor;
    # do not replay the producer or the earlier six VM segments.
    p[0].regions=copy.deepcopy(n[0].regions);p[0].image.overlay=dict(n[0].image.overlay)
    p[0].uninitialized=set(n[0].uninitialized)
    for state in (n,o):consumer(state)
    api,errors,writes=services(p);end=Result();entry_sp=n[2].sp
    lib.map_entry_zone_consume.argtypes=[C.c_void_p,U,U,U,C.POINTER(Result)]
    assert lib.map_entry_zone_consume(C.byref(api),B,THREAD,entry_sp,C.byref(end))==1,errors
    assert not errors
    first=len(n[0].log)
    checks.append(compare('published-zone-to-real-va-random-request',n,o,B+0x81383c4))
    assert n[2].error==0 and n[1].registers==o[1].registers
    assert n[0].uninitialized==o[0].uninitialized
    persistent_equal(p,n,[(STACK,STACK+0x10000),(entry_sp-0x1000,entry_sp)])
    target_writes=[(row[2],row[3])for row in n[0].log[first:]if row[0]=='w'
        and not entry_sp-0x1000<=row[2]<entry_sp]
    assert [(a,d)for a,d in writes if not entry_sp-0x1000<=a<entry_sp]==target_writes
    assert end.stop_pc==n[2].pc and end.address==val(n[0],ENTRY_ZONE+0x20)
    assert (end.preemption_before,end.preemption_after)==(3,3)
    assert p[0].read_backing(end.address,24)==n[0].read_backing(end.address,24)
    continued=save_checkpoint('map-entry-zone-random-request-state',n)
    report=dict(result='PASS',**component_provenance(),checks=checks,
        independent_readable_c=dict(result='PASS',persistent_ram_equal=True,
            ordered_persistent_stores_equal=True,live_expander_context_equal=True),
        producer=dict(entry=hex(B+0x8735094),end=hex(r.stop_pc),zone=hex(r.zone),
            stats=hex(r.stats),reserve=r.reserve,element_size=val(n[0],ENTRY_ZONE+0x34,2),
            chunk_pages=val(n[0],ENTRY_ZONE+0x38,2),chunk_elements=val(n[0],ENTRY_ZONE+0x3a,2),
            zones_initialized=val(n[0],B+0xab60f06,2),published_zones=val(n[0],B+0xabe4490,2)),
        consumer=dict(entry=hex(B+0x80d6b34),end=hex(end.stop_pc),
            pending='early_random requested by zone_allocate_va_locked sequestered VA run selection',
            expander_context=hex(end.address),expander_context_bytes=n[0].read_backing(end.address,24).hex(),
            zone_free_elements=val(n[0],ENTRY_ZONE+0xa8,4),page_free_count=val(n[0],B+0xaba0fa4,4),
            early_random_initialized=val(n[0],B+0xabea7e0,1),
            preemption=val(n[0],THREAD+0x1a8,4),thread_vm_privileged=bool(val(n[0],THREAD+0xc0,2)&4)),
        archived_faulting_consumer=dict(checkpoint=str(SOURCE),pc=hex(B+0x8088ee4),
            address='0x40',preemption_before=3,preemption_after=4),
        published_checkpoint=str(published),checkpoint=str(continued),old_checks_reexecuted=False)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in('result','producer','consumer','published_checkpoint','checkpoint')},indent=2))
