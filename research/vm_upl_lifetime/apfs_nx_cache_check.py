"""Compare the cache size function to original nx_mount instructions.

Use independent ABI samples at the memory-size load, including both sides
of the small-memory and 1024-entry rounding thresholds.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_media_return_check import B,HERE,KC,LIVE,ctor,parent,save,select
from apfs_device_caller_check import add_words
from apfs_name_select_check import put

ENTRY=B+0xa7eb6f4
END=B+0xa7eb7d4
SP=0x9e00800


def run(args,fn):
    k=KC(args.kernel);words=add_words(k,({},{}),[(0xa7eb6f4,0xa7eb738),(0xa7eb7c4,0xa7eb7d4)])
    fn.argtypes=[C.c_uint64,C.c_uint32];fn.restype=C.c_uint32
    threshold=3<<28
    samples=[(threshold-1,4096),(threshold,4096),(512<<20,4096),
             (4096*4096*57,4096),(4097*4096*57-1,4096),(4097*4096*57,4096),
             (8<<30,4096),(16<<30,4096),(8<<30,16384)]
    reports=[]
    for size,block in samples:
        x=[0]*31;x[27]=block
        c=dict(entry=ENTRY,registers=x,sp=SP,blocks=[],profile=1,
               initial_q=bytes(512).hex(),initial_nzcv=0,architecture={},
               return_sentinel=END,unicorn_cpu_model=3)
        ctor.add(c,SP+0xd0,8);put(c,SP+0xd0,size)
        row=parent.actual(c,*words)
        assert row['stop']==END and not row['strict']
        assert row['accesses']==[['r',ENTRY,SP+0xd0,8,size.to_bytes(8,'little').hex()]]
        actual=row['frame']['x'][26]&0xffffffff
        assert actual==fn(size,block),(size,block,actual,fn(size,block))
        reports.append(dict(memory_bytes=size,block_size=block,entries=actual,words=row['instructions']))
    assert [r['entries'] for r in reports[:6]]==[2500,4096,2500,4096,4096,5120]
    status='PASS_APFS_NX_CACHE'
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'compact.json',dict(status=status,reports=reports,hardware_input=False))
    print(status,[r['entries'] for r in reports],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-cache')
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        so=Path(tmp)/'cache.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC',
                        '-shared',str(HERE/'apfs_nx_cache.c'),'-o',str(so)],check=True)
        run(args,C.CDLL(str(so)).apfs_nx_initial_cache_limit)
