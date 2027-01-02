"""Rehydrate each saved monitor's slot records via the actual shared publication."""
from contextlib import closing
import ctypes as C
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'txm_log'))
from records_check import load, write, STACKS, LoaderBacking, handoff, late_phase

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.POINTER(U))
class Slot(C.Structure):
    _fields_=[(k,U) for k in ('record','stack','monitor_sp','context')]


def main():
    case=load(handoff.ROOT/'input.json.gz')
    proof=load(handoff.LIVE/'txm-boot-range/checks.json')
    assert proof['status']=='PASS_TXM_BOOT_RANGE'
    # These events were identical for both publishers. Never read a table
    # address from the expected allocation results.
    tail=[r for r in proof['shared_events'] if r[0]=='w' and r[1] in (0x760e4,0x760ec)]
    assert [(r[2],r[3]) for r in tail]==[(0xa5160,8),(0xa5168,8),(0xa5170,4)]
    publication=bytes.fromhex(tail[1][4]+tail[2][4])
    expected=load(STACKS/'C-v1/checks.json')['cpu_rows']
    evidence=load(handoff.LIVE/'monitor-topology/checks.json')
    results={}
    with tempfile.TemporaryDirectory() as tmp:
        so=Path(tmp)/'slots.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
                        str(HERE/'monitor_slots.c'),'-o',str(so)],check=True)
        fn=C.CDLL(str(so)).vm_monitor_slots
        fn.argtypes=[C.c_void_p,Read,C.c_void_p,C.POINTER(Slot),C.c_size_t,C.POINTER(C.c_size_t)]
        for actor in ('target','C'):
            with closing(LoaderBacking(case['plan'])) as loader:
                ram=late_phase(actor,case,loader)
                rows=(Slot*len(expected))()
                done=C.c_size_t()
                trace=[]
                @Read
                def read(_,addr,out):
                    try:
                        raw=ram.read(addr,8)
                    except (KeyError,RuntimeError):
                        return 0
                    if len(raw)!=8: return 0
                    out[0]=int.from_bytes(raw,'little')
                    trace.append((hex(addr),hex(out[0])))
                    return 1
                rc=fn(publication,read,None,rows,len(rows),C.byref(done))
                assert rc==0 and done.value==len(rows),(rc,done.value,trace[-1:])
                decoded=[dict(index=i,**{k:hex(getattr(r,k)) for k,_ in Slot._fields_})
                         for i,r in enumerate(rows)]
                assert decoded==expected
                pubs=evidence['actors'][actor]['publications']
                assert trace[::4]==[(p['table_VA'],p['published_value']) for p in pubs]
                assert len(trace)==4*len(decoded)
                results[actor]=dict(rows=decoded,reads=trace)
                print(actor,len(decoded),len(trace),flush=True)
    assert results['target']==results['C']
    out=handoff.LIVE/'monitor-slots'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_MONITOR_SLOTS',actors=results,source=str(STACKS/'debug-publish'),
          publication=tail[1:],scope='Decoder of the shared slot inventory, independent of TXM startup list.'))
    print('PASS_MONITOR_SLOTS')


if __name__=='__main__':
    main()
