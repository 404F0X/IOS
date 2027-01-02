"""Compare active ledger creation against an independent C implementation."""
import argparse
import ctypes as C
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from apfs_nx_ledger_check import ACTORS,ARENA,COUNT,LIVE,SLOT,load,memory,save,value


def reference(build):
    so=build/'ledger.so'
    subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
        str(Path(__file__).with_name('apfs_nx_ledger_reference.c')),
        '-o',str(so)],check=True)
    fn=C.CDLL(str(so)).instantiate_active
    fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64,C.c_void_p,C.c_size_t]
    fn.restype=C.c_size_t
    return fn


def compare(root,fn):
    rows={}
    for a in ACTORS:
        before=memory(load(root/f'enter-{a}.json.gz')['blocks'])
        after=memory(load(root/f'{a}.json.gz')['blocks'])
        count=value(before,ARENA+44,2);base=value(before,ARENA+48)
        length=value(before,ARENA+42,2)+24
        assert count==62 and length==2072
        items=bytes(before[base+i] for i in range(112*count))
        index=value(before,COUNT,4)
        expected=C.create_string_buffer(length)
        # Fill with a nonzero byte so the test also checks clearing of
        # balances and refill fields, not just the initialized constants.
        C.memset(expected,0xa5,length)
        assert fn(expected,length,index,ARENA,items,count)==length
        actual=bytes(after[SLOT+i] for i in range(length))
        if actual!=expected.raw:
            first=next(i for i in range(length) if actual[i]!=expected.raw[i])
            raise AssertionError((a,first,actual[first],expected.raw[first]))
        assert value(after,COUNT,4)==index+1
        assert value(after,ARENA+8,4)==value(before,ARENA+8,4)+1
        rows[a]=dict(bytes=length,entries=count,differences=0,
            active_callbacks=sum(bool(value(before,base+112*i+104)) for i in range(count)))
    return rows


def run(args):
    with TemporaryDirectory() as d:
        fn=reference(Path(d))
        reports={name:compare(args.parent/name,fn) for name in ('vm','8g')}
    status='PASS_APFS_NX_LEDGER_REFERENCE'
    args.output.mkdir(parents=True,exist_ok=True)
    save(args.output/'compact.json',dict(status=status,reports=reports,
        inputs='pre-call template and ledger counter, zeroed detached stock',
        scope='active entry creation, header and every byte of the object',hardware_input=False))
    print(status,reports,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-ledger')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-ledger-reference')
    run(p.parse_args())
