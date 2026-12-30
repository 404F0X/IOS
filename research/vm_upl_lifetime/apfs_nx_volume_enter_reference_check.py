"""Readable cached-volume apfs_mount and its immediate EBUSY repeat.

Only entry-{target,C} supplies state. Other phase files are comparison oracles.
The clock calculation independently uses the producer's explicit zero-epoch,
no-adjustment policy and the saved architectural counter, CPU offset and Hz.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_name_select_check import B,load,memory,save,value
from apfs_hash_setup_check import LIVE

HERE=Path(__file__).resolve().parent
ENTRY,RETURN=B+0xa7c7e84,B+0xa780bb0
STAGES=('held','clocked','success','retry','busy')
PCS=(B+0xa7c7ef4,B+0xa7c8024,RETURN,ENTRY,RETURN)
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_size_t)
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_size_t)
EVENT=C.CFUNCTYPE(None,C.c_void_p,C.c_uint,C.POINTER(C.c_uint64))
U=C.c_uint64


class Inputs(C.Structure):
    _fields_=[(n,U) for n in ('nx','oid','options','output','sp','thread','counter','frequency_address')]


class Outputs(C.Structure):
    _fields_=[(n,U) for n in ('volume','apsb','reference_word','reference_before','reference_held',
        'ticks','seconds','nanoseconds','stamp','first_errno','retry_errno')]


def read(m,a,n):return bytes(m[a+j] for j in range(n))


def run_case(lib,path,expected_root,actor,smoke=False):
    c=load(path);before=memory(c['blocks']);x=c['registers'];sp=c['sp']
    assert c['entry']==ENTRY
    nx,oid,options,output=x[:4]
    assert not options and x[30]==RETURN
    cache=value(before,nx+0xd0);table=value(before,cache+0x2b8)
    volume=value(before,table+(oid&value(before,cache+0x2b4,4))*8)
    visited=set()
    while value(before,volume+0x70)!=oid:
        assert volume not in visited;visited.add(volume);volume=value(before,volume+0x48)
    apsb=value(before,volume+0xc0);ref=value(before,volume+0x18)
    thread=c['architecture']['tpidr_el1']
    config=Inputs(nx,oid,options,output,sp,thread,c['architecture']['cntvctss_el0'],B+0xab28000)
    regions=[('volume',volume,0x22e8),('NX',nx,0x370),('cache',cache,0x510),
        ('buckets',table,(value(before,cache+0x2b4,4)+1)*8),
        ('APSB',apsb,4096),('NXSB',value(before,nx+0xc0),4096),
        ('reference',ref,8),('output',output,8),('thread_depth',thread+0x1a8,4)]
    state=dict(before);events={};errors=[]

    @READ
    def rd(_context,address,dest,size):
        try:C.memmove(dest,read(state,address,size),size);return 1
        except Exception as e:errors.append(('read',hex(address),size,repr(e)));return 0

    @WRITE
    def wr(_context,address,src,size):
        try:
            assert all(address+j in state for j in range(size))
            state.update((address+j,b) for j,b in enumerate(C.string_at(src,size)));return 1
        except Exception as e:errors.append(('write',hex(address),size,repr(e)));return 0

    @EVENT
    def event(_context,phase,args):
        try:
            assert phase not in events
            events[phase]=dict(arguments=list(args[:4]),
                regions={name:read(state,address,size) for name,address,size in regions})
        except Exception as e:errors.append(('event',phase,repr(e)))

    out=Outputs()
    status=lib.apfs_nx_volume_enter_reference(C.byref(config),rd,wr,event,None,C.byref(out))
    assert status==0 and not errors,(status,errors)
    assert len(events)==5 and out.first_errno==0 and out.retry_errno==16
    assert value(state,ref)==out.reference_held==out.reference_before+(1<<40)
    assert value(state,output)==0 and value(state,volume+0x148)==out.stamp
    comparisons={}
    if not smoke:
        # Expected files are deliberately opened only after C has finished.
        for phase,(name,pc) in enumerate(zip(STAGES,PCS),1):
            target_path=expected_root/f'{name}-{actor}.json.gz'
            expected=load(target_path);e=memory(expected['blocks']);y=expected['registers']
            assert expected['entry']==pc
            snap=events[phase];result,model_sp,model_vol,model_out=snap['arguments']
            assert (expected['sp'],model_vol,model_out)==(model_sp,volume,output)
            if name!='retry':assert y[0]==result,(name,'X0',y[0],result)
            else:assert y[:4]==[nx,oid,0,output]
            if name in ('success','busy'):assert y[19:31]==x[19:31]
            for role,address,size in regions:
                raw=snap['regions'][role];want=read(e,address,size)
                mismatch=[hex(j) for j,(a,b) in enumerate(zip(raw,want)) if a!=b]
                assert not mismatch,(name,role,mismatch[:24])
            comparisons[name]=dict(expected=str(target_path),bytes=sum(n for _,_,n in regions),
                errno=result if name in ('success','busy') else None,
                output=hex(int.from_bytes(snap['regions']['output'],'little')))
    return dict(input=str(path),volume=hex(volume),oid=oid,block=65537,output=hex(output),
        ticks=out.ticks,seconds=out.seconds,nanoseconds=out.nanoseconds,stamp_ns=out.stamp,
        reference_before=hex(out.reference_before),reference_after=hex(value(state,ref)),
        first_errno=out.first_errno,retry_errno=out.retry_errno,
        volume_fields={hex(o):hex(value(state,volume+o,4 if o==0x18c else 8))
            for o in (0x120,0x140,0x148,0x150,0xd8,0x18c)},comparisons=comparisons)


def run(args):
    reports={}
    with TemporaryDirectory(prefix='apfs-volume-enter-reference-') as tmp:
        so=Path(tmp)/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            str(HERE/'apfs_nx_volume_enter_reference.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so))
        lib.apfs_nx_volume_enter_reference.argtypes=[C.POINTER(Inputs),READ,WRITE,EVENT,
            C.c_void_p,C.POINTER(Outputs)]
        lib.apfs_nx_volume_enter_reference.restype=C.c_int
        for sample in ('vm','8g'):
            reports[sample]={actor:run_case(lib,args.parent/sample/f'entry-{actor}.json.gz',
                args.expected/sample,actor,args.smoke) for actor in ('target','C')}
            r=reports[sample]['target'];print(sample,r['stamp_ns'],r['first_errno'],r['retry_errno'],flush=True)
    result=dict(status=('SMOKE' if args.smoke else 'PASS')+'_APFS_NX_VOLUME_ENTER_REFERENCE',
        reports=reports,original_words_reexecuted=0,
        input='entry state only; zero calendar epoch, zero tick base and no adjustment are explicit software policy',
        model='cached hash lookup, retained reference, uncontended volume mutex, independent bintime clock, mount fields, success and immediate EBUSY',
        boundaries=['upstream VFS mode-2 selection/device lookup/slot selection are entry preconditions',
            'private nested stack, volatile registers, calendar lock bookkeeping and concurrent scheduling',
            'other fs_flags/root trees, nonempty notices, snapshots, optional mount arguments and cache misses'],
        comparison='whole volume, NX prefix, cache and buckets, APSB/NXSB, reference, output, thread depth, stage ABI and preserved return registers')
    args.output.mkdir(parents=True,exist_ok=True);save(args.output/'compact.json',result)
    print(result['status'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-enter')
    p.add_argument('--expected',type=Path,default=LIVE/'apfs-nx-volume-enter')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-enter-reference')
    p.add_argument('--smoke',action='store_true',help='run real entry inputs without loading phase oracles')
    run(p.parse_args())
