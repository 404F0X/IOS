"""Observe only ordinary diagnostic numeric stores, through the device table.

All store values stay in memory. The compact report contains counts and
equality flags; this separate diagnostic branch is not a startup continuation.
"""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile

from cold_check import U,I,Y,log,arm,uc,write,handoff
from model_bus_check import Result as Model
from model_layout_check import Layout

P=C.c_void_p
Observer=C.CFUNCTYPE(None,P,I,I,I,U)
WINDOWS=((0x5c364,8),(0x1042d,1),(0x10550,64),(0x10590,8),(0x105a0,8))


class Result(C.Structure):
    _fields_=[('log',log.State),('table_link',U),('related_link',U),
              ('writes',I),('bytes_stored',I),('table_bytes',I),('link_writes',I),
              ('stop',I),('status',C.c_int),('identity',Y),('identity_written',Y),
              ('table_written',Y*64),('bytes',Y*64),
              ('table_link_written',Y),('related_link_written',Y)]


def build(tmp):
    source=Path(__file__).with_name('monitor_diagnostic_writes.c')
    target=Path(tmp)/'diagnostic-writes.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    str(source),'-o',str(target)],check=True)
    fn=C.CDLL(str(target)).txm_monitor_diagnostic_writes
    fn.argtypes=[C.POINTER(log.State),C.POINTER(Model),C.POINTER(Layout),
                 Observer,P,C.POINTER(Result)]
    return fn


def byte_stream(rows):
    return [(pc,off+i,b) for pc,off,data in rows for i,b in enumerate(data)]


def observe(fn,state,firmware,results):
    def begin(u,image,baseline,diagnostic,identity,layout):
        model=state.txm.model if identity==state.txm.model.identity else firmware.model
        expected=[]
        @Observer
        def collect(_,pc,off,n,value):
            expected.append((pc,off,value.to_bytes(n,'little')))
        result=Result()
        rc=fn(C.byref(baseline.log),C.byref(model),C.byref(layout),collect,None,C.byref(result))
        assert rc==result.status==0
        actual,pending=[],[]
        def flush():
            # Unicorn vector write hooks provide only a scalar value.
            # Read each store at the next retired instruction instead.
            for pc,off,n in pending:
                actual.append((pc,off,bytes(u.mem_read(image+off,n))))
            pending.clear()
        def code(m,pc,n,_):
            flush()
        def store(m,kind,a,n,value,_):
            off=a-image
            if not any(start<=off and off+n<=start+size for start,size in WINDOWS):
                return
            pending.append((m.reg_read(arm.UC_ARM64_REG_PC)-image,off,n))
        code_hook=u.hook_add(uc.UC_HOOK_CODE,code)
        store_hook=u.hook_add(uc.UC_HOOK_MEM_WRITE,store)
        def finish():
            flush()
            u.hook_del(code_hook)
            u.hook_del(store_hook)
            assert byte_stream(actual)==byte_stream(expected), 'diagnostic ordered stores differ'
            for field in log.FIELDS:
                assert getattr(result.log,field)==getattr(diagnostic.state,field),field
            assert result.identity==identity and result.identity_written
            assert bytes(result.bytes)==bytes(layout.bytes) and all(result.table_written)
            assert result.table_link==layout.table_link and result.table_link_written
            assert result.related_link==layout.related_link and result.related_link_written
            assert result.table_bytes==64 and result.link_writes==2 and result.stop==0x1b324
            # Inputs from a different boundary must emit no partial stream.
            rejected=0
            for wrong_model,wrong_layout in ((True,False),(False,True)):
                bad_model=Model.from_buffer_copy(model)
                bad_layout=Layout.from_buffer_copy(layout)
                if wrong_model: bad_model.stop=0x1b254
                if wrong_layout: bad_layout.count=32
                before=len(expected)
                invalid=Result()
                assert fn(C.byref(baseline.log),C.byref(bad_model),C.byref(bad_layout),
                          collect,None,C.byref(invalid))==-1
                assert invalid.status==-1 and not invalid.writes and len(expected)==before
                rejected+=1
            results.append(dict(view='runtime-tree' if not model.found else 'file-projection',
                                ordinary_diagnostic_branch=True,
                                log_messages=(result.log.completed-baseline.log.completed)&0xffffffff,
                                observed_stores=len(actual),projected_lanes=result.writes,
                                stored_bytes=result.bytes_stored,table_bytes=result.table_bytes,
                                link_writes=result.link_writes,identity_writes=result.identity_written,
                                ordered_bytes_equal=True,final_fields_equal=True,
                                invalid_boundaries_rejected=rejected))
        return finish
    return begin


def main():
    # Keep the ABI types importable by monitor_session without a cycle.
    from monitor_session import Return,Firmware,BootRecipient,compile_session,execute
    from monitor_compare_check import compare
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        fn=build(tmp)
        tail,firmware,ap=Return(),Firmware(),BootRecipient()
        state,space,_,_=execute(compile_session(tmp),'handoff',tail=tail,firmware=firmware,ap=ap)
        compare(state,space,firmware,ap,observe_diagnostic=observe(fn,state,firmware,results))
    assert len(results)==2 and [r['log_messages'] for r in results]==[2,1]
    out=handoff.LIVE/'monitor-diagnostic-writes'
    out.mkdir(exist_ok=True)
    write(out/'compact.json',dict(status='PASS_MONITOR_DIAGNOSTIC_WRITES',cases=results,
          scope='Offline ordinary diagnostic branches from one restored cold guest; numeric log counters, '
                'model identity, 64-byte device table and its two links only. Stops before the next helper. '
                'The two views are independent branches, not startup continuations.'))
    print('PASS_MONITOR_DIAGNOSTIC_WRITES',results,flush=True)


if __name__=='__main__':
    main()
