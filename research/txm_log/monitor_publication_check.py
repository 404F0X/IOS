"""Use a freshly computed SPTM publication as a physical C reader for TXM."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import tempfile

import cold_check as cold
from cold_check import U,I,Y,Read,log,handoff,load,write,PAGE
from monitor_start_check import MonitorRead,Options,Run,install
from monitor_records_check import Pending
import monitor_physical_slots_check as slots
import monitor_caller_check as caller

P=C.c_void_p
Observe=C.CFUNCTYPE(None,P,I,U,U,U,I,U)
cpu=caller.cpu


class Source(C.Structure):
    _fields_=[('base',U),('count_pa',U),('rows_pa',U),('physical',MonitorRead),
              ('action',caller.Action),('observe',Observe),('ctx',P)]


class Publication(C.Structure):
    _fields_=[('args',caller.Result),('shared',caller.SharedResult),
              ('handoff',caller.State),('exit',caller.State)]+[
              (k,U) for k in ('address','regions','stores','stored_bytes','missing','width')]+[
              ('stage',I),('memory_status',I)]


def build(tmp,extra_units=()):
    modules=('monitor_regions','monitor_caller','monitor_preamble','monitor_image_args',
             'sptm_debug_header','sptm_shared_export_relocated','monitor_publication',
             'monitor_slots','monitor_physical_slots','sptm_boot_args_state',
             'sptm_io_ranges','sptm_physical_record_va','sptm_boot_args_return')
    cold.build(tmp,('boot_input.c','model_bus.c','monitor_start.c',
                    *('../vm_bootstrap/'+n+'.c' for n in modules),*extra_units))
    lib=C.CDLL(str(Path(tmp)/'cold.so'))
    lib.vm_monitor_publish.argtypes=[C.POINTER(Source),C.POINTER(caller.State),
                                    C.POINTER(Publication),C.POINTER(P)]
    lib.vm_monitor_publication_release.argtypes=[P]
    lib.vm_monitor_publication_release.restype=None
    lib.vm_monitor_physical_slots.argtypes=[MonitorRead,P,U,U,U,C.POINTER(slots.Slot),
                                            C.c_size_t,C.POINTER(slots.Result)]
    lib.txm_monitor_start_list.argtypes=[C.POINTER(Options),MonitorRead,P,P,P,C.c_size_t,
                                        C.POINTER(Run),Read,P,C.POINTER(Pending)]
    return lib


def consume(lib,view,src,pub,used_pages=100):
    read=MonitorRead(('vm_monitor_published_read',lib))
    out=(slots.Slot*10)()
    topology=slots.Result()
    rc=lib.vm_monitor_physical_slots(read,view,src.count_pa,src.rows_pa,pub.address,
                                     out,len(out),C.byref(topology))
    assert rc==0 and topology.completed==10 and topology.stage==4
    o=Options(src.base,pub.address,src.count_pa,src.rows_pa,0,0x6162636465666768,
              log.BOOT+0x800,0,2049)
    cases={}
    first=0
    for count in (0,10):
        o.records=count
        accesses=[]
        @Read
        def vector(_,a,n,value):
            accesses.append((a,n))
            if (a,n)!=(o.list,8) or not first: return 0
            value[0]=first
            return 1
        run,request=Run(),Pending()
        mem=(Y*0x14000).from_buffer_copy(b'\xa5'*0x14000)
        rc=lib.txm_monitor_start_list(C.byref(o),read,view,mem,C.byref(mem,log.N),0xc000,
                                      C.byref(run),vector,None,C.byref(request))
        assert rc==run.memory_status==0 and run.inventory.used_pages==used_pages
        assert run.cold.config[0]==1 and run.rows==11 and not request.waiting
        if not count:
            assert run.stage==4 and run.cold.stop==0x20894 and run.model.identity==1
            assert not accesses and bytes(mem)[log.N:]==bytes(0x8000)+b'\xa5'*0x4000
            first=run.cold.log.base+0x100000+9*PAGE
        else:
            assert run.stage==5 and run.cold.stop==0x22890 and not run.model.stop
            assert accesses==[(o.list,8)] and request.call.record==first
            assert request.kind==0x23 and request.physical==run.cold.pages[0]+0x100000+9*PAGE
            assert bytes(mem)[log.N:]==b'\xa5'*0xc000
        cases[count]=(run,request,bytes(mem))
    return list(out),cases


def oracle(ordered,events,pub,outputs):
    references=[load(caller.OUT/(stage+'-target.json')) for stage in ('args','shared')]
    expected=[]
    for ref in references:
        for row,path in zip(ref['accesses'],ref['translated_accesses'],strict=True):
            mode,pc,va,n,raw=row
            expected.append((mode=='w',pc,va,path['PA'],n,raw))
    assert ordered==expected,next((i for i,(a,b) in enumerate(zip(ordered,expected)) if a!=b),None)
    assert events==sum((ref['architecture_events'] for ref in references),[])
    assert pub.stores==sum(x[0] for x in expected)
    saved_slots,cases=outputs
    reference,o,_=install('caller','target')
    with closing(reference):
        independent=slots.independent(reference,o)
        for a,b in zip(saved_slots,independent['rows'],strict=True):
            assert all(getattr(a,k)==int(b[k],16) for k,_ in slots.Slot._fields_)
    shared=caller.shared_input('target')
    for state,_,_ in cases.values():
        assert bytes(state.input)[0x68:]==shared
    totals=load(handoff.LIVE/'monitor-start/checks.json')['phases']['caller']['empty']
    empty=cases[0][0]
    assert empty.cold.log.tickets==totals['messages'] and empty.inventory.count==totals['images']
    first=load(handoff.LIVE/'txm-caller-records/checks.json')['actors']['target']['records']['items'][0]
    assert cases[10][1].physical==int(first['physical'],16)
    return dict(original_instructions=sum(ref['instructions'] for ref in references),
                ordered_accesses=len(expected),external_actions=len(events),stores=pub.stores,
                stored_bytes=pub.stored_bytes,shared_bytes=len(shared),slots=len(saved_slots),
                regions=pub.regions,images=empty.inventory.count,
                calls={str(n):dict(cold_stop=hex(r.cold.stop),model_stop=hex(r.model.stop),
                       page_requests=r.cold.page_count,record_kind=p.kind,caller_records=n,
                       messages=r.cold.log.tickets) for n,(r,p,_) in cases.items()})


def experiment(lib):
    case=load(caller.preamble.PUBLISHER/'input.json.gz')
    case['helper_ranges']+=[[caller.ENTRY,caller.SHARED_END],[0x72858,0x72924],
                            [0x726a0,0x727c4],[0x6dc94,0x6dc9c],[0x6be10,0x6bef8]]
    saved,_=caller.prepare(case,'C')
    domain=cpu.prior.restore(case,saved,caller.ENTRY)
    base=cpu.f.base(case)
    entry=cpu.prior.regions.state_from(saved['final_state'],caller.State)
    view=P()
    pub=Publication()
    ordered,events,errors=[],[],[]
    try:
        @MonitorRead
        def physical(_,a,out,n):
            try:
                data=domain.main_reader.read(a,n)
                if len(data)!=n: return 0
                C.memmove(out,data,n)
                return 1
            except Exception as exc:
                errors.append((type(exc).__name__,n))
                return 0
        @Observe
        def observe(_,mode,pc,va,pa,n,value):
            ordered.append((bool(mode),pc,va,pa,n,value.to_bytes(8,'little')[:n].hex()))
        anchors=[cpu.prior.translate(domain,base+off)[0] for off in (0xa5a58,0xa5a60)]
        action=caller.observed_actions(domain,events,errors)
        source=Source(base,*anchors,physical,action,observe,None)
        rc=lib.vm_monitor_publish(C.byref(source),C.byref(entry),C.byref(pub),C.byref(view))
        assert not errors and rc==0 and pub.stage==4 and view.value,(
            rc,pub.stage,pub.memory_status,pub.width,len(ordered),errors[:1])
        assert pub.args.stop==base+0x76024 and pub.shared.stop==base+0x760f0
        assert pub.args.query_count==3 and pub.address==base+0xa5018
        results=consume(lib,view,source,pub)
        assert not errors
        return oracle(ordered,events,pub,results)
    finally:
        lib.vm_monitor_publication_release(view)
        domain.main_reader.close()


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        result=experiment(build(tmp))
    out=handoff.LIVE/'monitor-publication'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_LIVE_SOFTWARE_PUBLICATION',**result,producer_stores_replayed=0,
                native_boot_admission=False,source=str(caller.preamble.PUBLISHER),
                scope='Two ordinary SPTM fragments from the saved current CPU ABI. '
                      'External architecture provider. C byte view for slots and TXM. '
                      'Explicit TXM list and arena. No timer, service or device effects.')
    write(out/'checks.json',report)
    print(report['status'],result)
