"""Two saved 75D50 inputs through the normal constructor and live consumers."""
import ctypes as C
from contextlib import closing
from pathlib import Path
import tempfile

from monitor_publication_check import (P,U,Source,Observe,MonitorRead,Publication,
                                       caller,build,consume,load,write,handoff)
from cold_check import LoaderBacking
from monitor_constructor_input import ConstructorPhase,ROOT
from monitor_ap_input_check import ROOT as HANDOFF
import sptm_boot_args_state_check as body


class Prefix(C.Structure):
    _fields_=[('result',body.dispatch.prior.parse.Result),('entry',caller.State)]


def run(lib,root,extra=None):
    case=load(root/'input.json.gz')
    saved=load(root/'C-v1/input-state.json.gz')
    base=body.f.base(case)
    assert saved['result']['stop']==base+body.START
    domain=body.stacks.restore(case,saved,body.START)
    entry=body.stacks.live.regions.state_from(saved['final_state'],caller.State)
    events,ordered,errors=[],[],[]
    view=P()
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
        bank=body.Reads(saved)
        action=caller.observed_actions(domain,events,errors,bank.read)
        anchors=[body.stacks.live.translate(domain,base+off)[0] for off in (0xa5a58,0xa5a60)]
        source=Source(base,*anchors,physical,action,observe,None)
        prefix,pub=Prefix(),Publication()
        fn=lib.vm_monitor_publish_constructor
        fn.argtypes=[C.POINTER(Source),C.POINTER(caller.State),C.POINTER(Prefix),
                     C.POINTER(Publication),C.POINTER(P)]
        rc=fn(C.byref(source),C.byref(entry),C.byref(prefix),C.byref(pub),C.byref(view))
        assert not errors and rc==0 and view.value and pub.stage==4,(
            rc,pub.stage,pub.memory_status,pub.width,len(ordered),errors[:1])
        assert prefix.result.stop==base+caller.ENTRY and prefix.result.writes==8
        assert pub.args.stop==base+caller.ARGS_END and pub.shared.stop==base+caller.SHARED_END
        assert pub.args.query_count==3 and pub.address==base+0xa5018
        slots,cases=consume(lib,view,source,pub,used_pages=133)
        more=extra(lib,view,source,pub,cases) if extra else {}
        assert not errors
        # The target material is first opened here. The C side did not consume
        # any target bytes, saved write arrays, or completed constructor state.
        target=load(root/'target.json.gz')
        expected=[]
        for row,path in zip(target['accesses'],target['translated_accesses'],strict=True):
            mode,pc,va,n,raw=row
            expected.append((mode=='w',pc,va,path['PA'],n,raw))
        assert ordered==expected,next((i for i,(a,b) in enumerate(zip(ordered,expected)) if a!=b),None)
        assert events==target['architecture_events']
        known=[i for i in range(31) if pub.exit.known_mask>>i&1]
        assert all(pub.exit.x[i]==target['frame']['x'][i] for i in known)
        assert pub.exit.sp_known and pub.exit.sp==target['frame']['sp']
        if pub.exit.nzcv_known: assert pub.exit.nzcv==target['frame']['nzcv']
        with closing(LoaderBacking(case['plan'])) as compare:
            ram=ConstructorPhase(case,'target',compare,root=root)
            for result,pending,mem in cases.values():
                assert bytes(result.input)[0x68:]==ram.shared
                assert result.cold.log.dt==ram.tree and result.cold.log.dt_length==ram.length
                assert result.cold.log.bootargs==ram.boot_va+108 and ram.used==result.inventory.used_pages
                assert result.inventory.count==len(ram.images)
            assert cases[10][1].physical==ram.pa(cases[10][1].call.record,0x4000)
            # Check all 392 bytes, including untouched fields and padding.
            read=MonitorRead(('vm_monitor_published_read',lib))
            buf=(C.c_ubyte*len(ram.args))()
            assert read(view,ram.pa(pub.address,len(buf)),buf,len(buf)) and bytes(buf)==ram.args
            summary=dict(input=str(root),original_instructions=target['instructions'],
                         ordered_accesses=len(ordered),external_actions=len(events),stores=pub.stores,
                         stack_stores=prefix.result.writes,stored_bytes=pub.stored_bytes,
                         known_registers=len(known),args_bytes=len(buf),shared_bytes=len(ram.shared),
                         written_shared_bytes=ram.written,regions=pub.regions,images=len(ram.images),
                         tree_bytes=len(ram.serialized),used_pages=ram.used,preallocated_slots=len(slots),
                         empty_list_stop=hex(cases[0][0].cold.stop),model_stop=hex(cases[0][0].model.stop),
                         first_record_stop=hex(cases[10][0].cold.stop),**more)
            print(root.name,summary,flush=True)
            return summary
    finally:
        lib.vm_monitor_publication_release(view)
        domain.main_reader.close()


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        lib=build(tmp)
        cases={name:run(lib,root) for name,root in [('constructor',ROOT),('handoff',HANDOFF/'constructor')]}
    out=handoff.LIVE/'monitor-constructor-publication'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_SPTM_CONSTRUCTOR_VIEW_TO_TXM',cases=cases,producer_stores_replayed=0,
                caller_registers_replaced=0,native_boot_admission=False,
                scope='Saved 75D50 ABI through the ordinary shared publication. The earlier caller, '
                      'timer, service side effects and native boot are outside these runs.')
    write(out/'checks.json',report)
    print(report['status'])
