"""Compare the new-volume initializer against target words and the restore image."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import apfs_resource_caller_check as caller
from apfs_name_select_check import B, ctor, value, save, memory, HERE
from apfs_query_decode_check import declare
from apfs_hash_setup_check import KC, ACTORS, LIVE, select

START, END, CONST = B+0xa7cbeac, ctor.END, B+0x7956230
HEADER = caller.INFO


def run(args):
    root = args.output
    root.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,root,[(0xa7cbeac,0xa7cbef8)])
    disk = args.header.read_bytes()
    assert len(disk)==4096 and disk[32:36]==b'APSB'
    with TemporaryDirectory() as tmp:
        so = Path(tmp)/'volume_header.so'
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-fPIC','-shared','-O2',
                        str(HERE/'apfs_volume_header.c'),'-o',str(so)],check=True)
        lib = C.CDLL(str(so))
        execute = caller.joined_reference(words,lib.apfs_volume_header_reference)
        for name, supplied in [('defaults',True),('missing-table',False)]:
            cases = {}
            for a in ACTORS:
                c = dict(entry=START,sp=ctor.SP,registers=[HEADER]+[0]*29+[END],
                         initial_q=bytes(512).hex(),initial_nzcv=0x20000000,architecture={},
                         blocks=[],profile=1,boundaries=[],unicorn_cpu_model=3,
                         cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False))
                ctor.add(c,HEADER,len(disk),0xcc)
                if supplied:
                    declare(c,k,CONST,8)
                cases[a] = c
            pair,m = caller.outer.stage(root,name,cases,words,lib,execute,
                         END if supplied else B+0xa7cbec8,missing=None if supplied else (CONST,8))
            data = bytes(m[HEADER+i] for i in range(len(disk)))
            assert data[32:36]==b'APSB' and data[0x28:0x40]==bytes(24)
            assert data[0x108:0x110]==b'\xcc'*8
            if supplied:
                assert pair['C']['result']['returned']
                assert all(row['frame']['x'][0]==0 and row['frame']['x'][8]==2 for row in pair.values())
                assert data[0x74:0x80]==disk[0x74:0x80] and data[0x410:0x418]==disk[0x410:0x418]
                assert value(m,HEADER+0x42c,4)==value(m,HEADER+0x450,4)==2
                save(root/'fields.json',dict(default_types=data[0x74:0x80].hex(),
                    fs_flags_written=False,image_flags=int.from_bytes(disk[0x108:0x110],'little'),
                    image_incompatible=int.from_bytes(disk[0x38:0x40],'little')))
            else:
                assert data[0x40:]==b'\xcc'*(len(disk)-0x40)


if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,default=select.KERNEL)
    p.add_argument('--header',type=Path,default=LIVE/'apfs-volume-image/21G101-APSB.bin')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-volume-header')
    run(p.parse_args())
