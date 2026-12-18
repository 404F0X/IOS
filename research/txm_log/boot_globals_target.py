"""Trace selected numeric TXM globals, without reading strings or file contents."""
import ctypes as C
from pathlib import Path
import tempfile

import cold_check as cold
from cold_check import arm,uc,U,Read,write,handoff,PAGE
from boot_account_target import after
from boot_metadata_target import capture,SOURCES

OUT=handoff.LIVE/'txm-boot-globals'
WINDOWS=((0x10428,0x104e8),(0x10670,0x10680),(0x12500,0x12590),
         (0x5c364,0x5c36c),(0x5cb90,0x5cb98),(0x5cc28,0x5cc34))


def run(entry,resolve,name):
    stores=[]
    def install(u,ram):
        image=ram.images['TXM-ro'][1]-PAGE
        def observe(m,access,a,n,v,_):
            off=a-image
            assert n in (1,2,4,8) and any(lo<=off<=hi-n for lo,hi in WINDOWS)
            pc=m.reg_read(arm.UC_ARM64_REG_PC)-image
            stores.append([pc,off,n,v&((1<<(8*n))-1)])
        for start,end in WINDOWS:
            u.hook_add(uc.UC_HOOK_MEM_WRITE,observe,begin=image+start,end=image+end-1)
    guest=capture(entry,name,SOURCES[name],after(resolve),install)
    touched={i for _,off,n,_ in stores for i in range(off,off+n)}
    return dict(stores=stores,unique_bytes=len(touched),cold_instructions=guest['startup'],
                following_instructions=guest['target']['instructions'])


def main():
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        entry=cold.build(tmp)
        resolve=C.CDLL(str(Path(tmp)/'cold.so')).txm_cold_resolve
        resolve.argtypes=[C.POINTER(cold.Cold),Read,C.c_void_p,U,C.POINTER(U)]
        for name in SOURCES:
            dest=OUT/(name+'-local.json')
            if dest.exists(): continue
            row=run(entry,resolve,name)
            write(dest,row)
            print(name,len(row['stores']),row['unique_bytes'],flush=True)


if __name__=='__main__':
    main()
