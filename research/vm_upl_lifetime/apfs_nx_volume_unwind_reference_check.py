"""Compare a hand-written failed APFS volume eligibility unwind to saved stages.

Only volume-log/{actor}.json.gz supplies object state. A null media lookup is
an explicit external callback result. IORegistry and diagnostic side effects
are excluded; APFS storage, counts, magazine return and defined ABI are checked.
"""
import argparse
import ctypes as C
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from apfs_name_select_check import B,load,memory,save,value
from apfs_hash_setup_check import LIVE

HERE=Path(__file__).resolve().parent
ENTRY=B+0xa781580
STAGES=('eligibility','device','lookup','rejected','diagnostics','flags','decremented','freed','cleanup')
PCS=tuple(B+n for n in (0xa72e110,0xa71d880,0xa72e210,0xa7815a0,0xa781a58,
    0xa7754b0,0xa781a90,0xa781aac,0xa77989c))
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_size_t)
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_size_t)
EVENT=C.CFUNCTYPE(None,C.c_void_p,C.c_uint,C.POINTER(C.c_uint64))
U=C.c_uint64


class Inputs(C.Structure):
    _fields_=[(n,U) for n in ('volume','arguments','sp','thread','accounting','media_result',
        'metadata_pointer','zone_array','data_heap','magazine_capacity')]


class Outputs(C.Structure):
    _fields_=[(n,U) for n in ('nx','device_context','vnode','device','eligibility_errno',
        'flags_before','flags_after','mount_before','mount_after','accounting_before',
        'accounting_after','slot_bytes','zone','cache','free_before','free_after',
        'heap_freed_before','heap_freed_after','cleanup_nx','cleanup_volume','cleanup_option')]


def read(m,a,n):return bytes(m[a+j] for j in range(n))


def run_case(lib,path,expected_root,actor):
    c=load(path);before=memory(c['blocks']);x=c['registers'];sp=c['sp']
    assert c['entry']==ENTRY
    volume,args,accounting=x[23],x[19],x[28]
    nx=value(before,volume+0xd0);thread=c['architecture']['tpidr_el1']
    config=Inputs(volume,args,sp,thread,accounting,0,B+0x79d3b18,B+0xab60f40,
        B+0x7ad5e60,B+0x79d67b8)
    meta=value(before,config.metadata_pointer)+((args>>14)&0xffffffff)*16
    zone=config.zone_array+(value(before,meta,2)&0x3ff)*192
    cache=value(before,zone+0x40);stats=value(before,config.data_heap)
    selected=value(before,volume+0x380) or nx+0xc8
    device_context=value(before,selected);vnode=value(before,device_context)
    spec=value(before,vnode+0x78)
    regions=[('volume',volume,0x22e8),('NX',nx,0x370),
        ('APSB',value(before,volume+0xc0),4096),('NXSB',value(before,nx+0xc0),4096),
        ('device',device_context,0x568),('vnode',vnode,0x100),('dev',spec+0x18,4),
        ('arguments',args,384),('zone',zone,192),('cache',cache,192),
        ('APFS_accounting',accounting,8),('heap_byte_counters',stats,16),
        ('zone_metadata',meta,16),('thread_depth',thread+0x1a8,4)]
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
    def event(_context,phase,arguments):
        try:
            assert phase not in events
            events[phase]=dict(arguments=list(arguments[:5]),
                regions={name:read(state,address,size) for name,address,size in regions})
        except Exception as e:errors.append(('event',phase,repr(e)))

    out=Outputs()
    status=lib.apfs_nx_volume_unwind_reference(C.byref(config),rd,wr,event,None,C.byref(out))
    assert status==0 and not errors,(status,errors)
    assert len(events)==9 and out.eligibility_errno==1
    comparisons={}
    # No expected memory or call output is read until the C run has finished.
    for phase,(name,pc) in enumerate(zip(STAGES,PCS),1):
        target_path=expected_root/f'{name}-{actor}.json.gz';expected=load(target_path)
        e=memory(expected['blocks']);y=expected['registers'];snap=events[phase]
        assert expected['entry']==pc and expected['sp']==snap['arguments'][0]
        abi=snap['arguments'][1:]
        if name in ('eligibility','lookup','rejected','flags','decremented'):assert y[0]==abi[0],(name,y[0],abi[0])
        if name=='device':assert y[:4]==abi
        if name=='freed':assert y[:4]==abi
        if name=='cleanup':assert y[:3]==abi[:3] and y[30]==B+0xa781abc
        if name=='eligibility':assert y[30]==B+0xa7815a0
        if name=='device':assert y[30]==B+0xa72e210
        if phase>=5:assert y[27]==out.eligibility_errno
        if name=='decremented':assert y[19]==args and y[28]==accounting
        for role,address,size in regions:
            raw=snap['regions'][role];want=read(e,address,size)
            mismatch=[hex(j) for j,(a,b) in enumerate(zip(raw,want)) if a!=b]
            assert not mismatch,(name,role,mismatch[:24])
        comparisons[name]=dict(expected=str(target_path),bytes=sum(n for _,_,n in regions))
    assert not any(read(state,args,384))
    return dict(input=str(path),volume=hex(volume),container=hex(out.nx),
        fallback_device_context=hex(out.device_context),borrowed_vnode=hex(out.vnode),device=hex(out.device),
        external_media_result=config.media_result,eligibility_errno=out.eligibility_errno,
        flags=[hex(out.flags_before),hex(out.flags_after)],mount_count=[out.mount_before,out.mount_after],
        APFS_requested_bytes=[out.accounting_before,out.accounting_after],requested_bytes_freed=0x144,
        slot_bytes_freed=out.slot_bytes,slot_zone=hex(out.zone),slot_cache=hex(out.cache),
        free_count=[out.free_before,out.free_after],heap_freed_bytes=[out.heap_freed_before,out.heap_freed_after],
        next_cleanup_arguments=[hex(out.cleanup_nx),hex(out.cleanup_volume),out.cleanup_option],
        comparisons=comparisons,vfs_returned=False)


def run(args):
    reports={}
    with TemporaryDirectory(prefix='apfs-volume-unwind-reference-') as tmp:
        so=Path(tmp)/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            str(HERE/'apfs_nx_volume_unwind_reference.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so))
        lib.apfs_nx_volume_unwind_reference.argtypes=[C.POINTER(Inputs),READ,WRITE,EVENT,C.c_void_p,C.POINTER(Outputs)]
        lib.apfs_nx_volume_unwind_reference.restype=C.c_int
        for sample in args.samples:
            reports[sample]={actor:run_case(lib,args.parent/sample/f'{actor}.json.gz',
                args.expected/sample,actor) for actor in ('target','C')}
            r=reports[sample]['target'];print(sample,r['flags'],r['mount_count'],r['APFS_requested_bytes'],flush=True)
    result=dict(status='PASS_APFS_NX_VOLUME_UNWIND_REFERENCE',reports=reports,
        input='volume-log saved NEXT stack/objects; explicit null media callback only',
        original_words_reexecuted=0,stop=hex(B+0xa77989c),
        model='fallback vnode/dev, null-media EPERM, volume flags, NX count, 324-byte accounting, actual 384-byte zone slot and per-CPU free bytes',
        boundaries=['IORegistry/symbol allocations and diagnostic text are external services',
            'shared allocator operation counts from the omitted registry service; heap byte counters are compared',
            'private nested stack, volatile registers and lock scheduling',
            'media-present eligibility callbacks, contention, full magazines and later cleanup/unmount/VFS return'],
        comparison='nine stage projections, whole modeled objects and owned allocator state plus defined ABI')
    args.output.mkdir(parents=True,exist_ok=True);save(args.output/'compact.json',result)
    print(result['status'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=LIVE/'apfs-nx-volume-log')
    p.add_argument('--expected',type=Path,default=LIVE/'apfs-nx-volume-unwind')
    p.add_argument('--output',type=Path,default=LIVE/'apfs-nx-volume-unwind-reference')
    p.add_argument('--samples',nargs='+',choices=('vm','8g'),default=['vm','8g'])
    run(p.parse_args())
