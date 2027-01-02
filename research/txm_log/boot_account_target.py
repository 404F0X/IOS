"""Original TXM caller-side accounting after the sparse ADT query.

The existing external request observer has no monitor-side effects. The
referenced file is never mapped. Only the ordinary caller runs to 1CFA0.
"""
import ctypes as C
from pathlib import Path
import struct
import tempfile

import cold_check as cold
from cold_check import arm,uc,U,Read,load,write,handoff,PAGE
from boot_metadata_target import capture,SOURCES,OUT as META

OUT=handoff.LIVE/'txm-startup-account'


def after(resolve):
    def observe(u,image,s,data,ram,calls,read,queries,requests):
        at=lambda index:u.reg_read(arm.UC_ARM64_REG_X0+index)
        sp=u.reg_read(arm.UC_ARM64_REG_SP)
        descriptor=at(8)
        assert descriptor==sp+0x28
        pa,va,pages=ram.images['TrustCache']
        assert (at(0),at(1))==(pa,pages*PAGE)
        initial_calls=len(calls)
        count=image+0x5cc30
        number=lambda:int.from_bytes(u.mem_read(count,4),'little')
        initial=number()
        assert initial==int.from_bytes(ram.read(count,4),'little')
        writes=[]
        def store(m,access,a,n,v,_):
            writes.append((m.reg_read(arm.UC_ARM64_REG_PC)-image,n,v&0xffffffff))
        u.hook_add(uc.UC_HOOK_MEM_WRITE,store,begin=count,end=count+3)
        u.emu_start(image+0x1cf9c,image+0x1cfa0,count=16000)
        assert u.reg_read(arm.UC_ARM64_REG_PC)==image+0x1cfa0
        assert u.reg_read(arm.UC_ARM64_REG_SP)==sp
        assert bytes(u.mem_read(s.log.base,len(data)))==bytes(data)
        observed=calls[initial_calls:]
        assert [c[1] for c in observed]==[pa+j*PAGE for j in range(pages)]
        assert len(writes)==len(observed)==pages
        assert writes==[(0x222b4,4,(initial+(j+1)*PAGE)&0xffffffff) for j in range(pages)]
        assert number()==writes[-1][2]
        actual=struct.unpack('<3Q',u.mem_read(descriptor,24))
        assert actual==(va,pages*PAGE,pages*PAGE)
        # cold.run also compares the exact sequence of shared-row reads.
        check=cold.Cold.from_buffer_copy(s)
        check.query_count=0
        translated=U()
        assert resolve(C.byref(check),read,None,pa,C.byref(translated))==0
        assert translated.value==actual[0] and check.query_count==1
        return dict(stop='0x1cfa0',account_before=initial,account_after=number(),
                    events=writes,calls=observed,descriptor=actual,stack_restored=True,
                    log_and_arena_unchanged=True)
    return observe


if __name__=='__main__':
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        entry=cold.build(tmp)
        resolve=C.CDLL(str(Path(tmp)/'cold.so')).txm_cold_resolve
        resolve.argtypes=[C.POINTER(cold.Cold),Read,C.c_void_p,U,C.POINTER(U)]
        for name,root in SOURCES.items():
            dest=OUT/(name+'.json')
            if dest.exists(): continue
            row=capture(entry,name,root,after(resolve))['target']
            row['extra_instructions']=row['instructions']-load(META/(name+'.json'))['target']['instructions']
            print(name,row['extra_instructions'],len(row['events']),row['account_before'],row['account_after'],
                  len(row['row_reads']),flush=True)
            write(dest,row)
