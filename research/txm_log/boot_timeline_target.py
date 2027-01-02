"""Interleave global stores, ADT reads and ordinary request returns in one guest."""
import ctypes as C
from pathlib import Path
import tempfile

import cold_check as cold
from cold_check import uc,arm,Read,U,PAGE,write,handoff,load
from boot_globals_target import WINDOWS
from boot_metadata_target import capture,SOURCES
from boot_account_target import after

OUT=handoff.LIVE/'txm-boot-timeline'


def timeline(entry,resolve):
    events=[]
    def install(u,ram):
        image=ram.images['TXM-ro'][1]-PAGE
        def observe(m,kind,a,n,value,_):
            pc=m.reg_read(arm.UC_ARM64_REG_PC)-image
            if kind==uc.UC_MEM_WRITE:
                events.append(('store',pc,a-image,n))
            elif ram.tree<=a<ram.tree+ram.length:
                events.append(('tree',pc,a-ram.tree,n))
        for start,end in WINDOWS:
            u.hook_add(uc.UC_HOOK_MEM_WRITE,observe,begin=image+start,end=image+end-1)
        u.hook_add(uc.UC_HOOK_MEM_READ,observe,begin=ram.tree,end=ram.tree+ram.length-1)
        def returned(m,pc,n,_):
            events.append(('return',pc-image,0,0))
        u.hook_add(uc.UC_HOOK_CODE,returned,begin=image+0x222ac,end=image+0x222ac)
    capture(entry,'handoff',SOURCES['handoff'],after(resolve),install)
    saved=load(handoff.LIVE/'txm-boot-globals/handoff-local.json')['stores']
    assert [list(e[1:]) for e in events if e[0]=='store']==[row[:3] for row in saved]
    runs=[]
    for kind,pc,offset,width in events:
        if runs and runs[-1]['kind']==kind:
            runs[-1]['count']+=1
        else:
            runs.append(dict(kind=kind,count=1))
    return dict(status='PASS_TXM_BOOT_TIMELINE',phase='handoff',
                stores=sum(e[0]=='store' for e in events),
                tree_reads=sum(e[0]=='tree' for e in events),
                request_returns=sum(e[0]=='return' for e in events),
                runs=runs,service_effects=False,native_boot=False)


if __name__=='__main__':
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        entry=cold.build(tmp)
        resolve=C.CDLL(str(Path(tmp)/'cold.so')).txm_cold_resolve
        resolve.argtypes=[C.POINTER(cold.Cold),Read,C.c_void_p,U,C.POINTER(U)]
        result=timeline(entry,resolve)
    write(OUT/'compact.json',result)
    print(result,flush=True)
