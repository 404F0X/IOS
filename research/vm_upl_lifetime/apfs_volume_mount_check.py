"""Drive the APFS existing-container branch through mount publication."""
import argparse
import ctypes as C
from pathlib import Path
import subprocess

import apfs_name_select_check as select
import apfs_outer_lookup_check as outer
from apfs_hash_setup_check import ACTORS, B, Bus, HERE, KC, LIVE, Result, U
from apfs_name_select_check import THREAD, ctor, load, memory, prepare, put, save, value
from apfs_query_check import free, data
from apfs_query_decode_check import declare
from vnode_mount_handoff_check import MP

SP = ctor.STACK+0x2000
ENTRY, END = B+0xa780e94, B+0xa7811d0
VOLUME = prepare.VOLUME
BASE = B+0x19100000
BACKING, CONTAINER, DEV, ALT = [BASE+n for n in (0x4000,0x8000,0xc000,0x10000)]
INFO, SLOT, CREDENTIAL = CONTAINER+0x200,ALT+0x200,BASE+0x14000
VIEW = B+0x7f6d4b0
ALLOCATIONS = [(VIEW,VOLUME,0x22e8,0x22f0),(VIEW+64,BACKING,0x150,0x150)]
SPANS = [(0xa780e94,0xa780ec8),(0x8422f88,0x8422f9c),(0x81a57b8,0x81a57c8),
         (0x81a4c3c,0x81a4e48),(0xa781004,0xa7811d0),(0x85eccdc,0x85eccf8),(0x8027108,0x802716c),
         (0x8088eb0,0x8089050),(0x7fc6720,0x7fc67f0),(0x85cb150,0x85cb160),
         (0x81d10c8,0x81d10e4),(0x81ad0ec,0x81ad1ac),(0x802ca00,0x802cb98),
         (0x819d8b0,0x819d938),(0x819de1c,0x819de78),(0x81cff58,0x81cffb8),
         (0x81cf3d4,0x81cf444),(0x81cf388,0x81cf3a4)]


def build(out):
    path = out/'volume.so'
    units = ['apfs_volume_mount','page_release','delayed_queue','delayed_work',
             '../typed_heap/iomalloc_type','../typed_heap/iomalloc_allocator']
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                    *[str(HERE/(n+'.c')) for n in units],'-o',str(path)],check=True)
    lib = C.CDLL(str(path.resolve()))
    lib.apfs_volume_mount_reference.argtypes = [
        C.POINTER(Bus),C.POINTER(U),U,C.c_uint,C.POINTER(Result)]
    return lib


def reference(lib,c):
    def component(bus):
        r = Result()
        lib.apfs_volume_mount_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],7,C.byref(r))
        return r
    return prepare.reference(lib,c,component=component)


def inventory(c,k):
    for i,(view,storage,requested,size) in enumerate(ALLOCATIONS):
        raw = declare(c,k,view+0x28,8)
        assert int.from_bytes(raw[4:],'little')&0xffffff==requested
        zone = free.ZBASE+(204+i)*0xc0
        stats = BASE+i*0x1000
        cache,slots = stats+0x100,stats+0x200
        for address,n in [(view,16),(zone,0xc0),(stats,32),(cache,64),(slots,8),(storage,size)]:
            ctor.add(c,address,n)
        for address,width,v in [(view,8,zone),(view+8,8,stats),(stats+0x1c,4,1),(zone,8,zone),
                                (zone+8,8,stats),(zone+0x34,2,size),(zone+0x40,8,cache),
                                (cache+4,2,1),(cache+8,8,slots),(slots,8,storage)]:
            put(c,address,v,width)


def inputs(args,a,k,direct):
    parent = load(args.parent/f'{a}.json.gz')
    assert parent['stop']==B+0x81a2370 and not parent['status']
    m = memory(parent['blocks'])
    vfstable = value(m,MP+0x30)
    addresses = {MP,vfstable,THREAD,value(m,THREAD+0x1a0)}
    blocks = [b for b in parent['blocks'] if b['address'] in addresses]
    assert {b['address'] for b in blocks}==addresses and value(m,MP+0x8f8)==value(m,MP+0x40)==0
    x = [0]*31
    x[0],x[20],x[21],x[22],x[27] = CONTAINER,MP,1,DEV if direct else 0,CREDENTIAL
    x[24],x[28],x[29] = SP+0x200,SP+0xe8,SP+0x860
    c = dict(blocks=blocks,entry=ENTRY,sp=SP,registers=x,profile=1,initial_q=bytes(512).hex(),
             initial_nzcv=0,architecture=dict(tpidr_el1=THREAD),mount_source=str(args.parent),
             explicit_container=True,explicit_devices=True,native_zone_inventory=False,
             account_baseline=0,selected_device='X22' if direct else 'SP+350')
    ctor.add(c,ctor.STACK,0x4000)
    ctor.add(c,data.ACCOUNT,8)
    ctor.add(c,CONTAINER,0x200)
    ctor.add(c,INFO,0x30)
    ctor.add(c,SLOT,8)
    ctor.add(c,CREDENTIAL,0x20)
    put(c,INFO+0x24,4096,4)
    for address,v in [(SP+0x68,MP+0x84),(CONTAINER+0xc0,INFO),(SLOT,ALT),
                      (CONTAINER+0xc8,SLOT),(CONTAINER+0x1c0,BASE+0x18000),
                      (SP+0x310,0x51)]:
        put(c,address,v)
    for offset in range(0,0x40,8):
        put(c,SP+0x2c0+offset,0x100+offset)
    put(c,x[29]-0x78,0x102030405060708)
    put(c,x[29]-0x70,0x1112131415161718)
    for device,rdev in [(DEV,0x12345678),(ALT,0x22446688)]:
        ctor.add(c,device,0x100)
        ctor.add(c,device+0x100,0x20)
        put(c,device+0x70,3,2)
        put(c,device+0x64,1,4)
        put(c,device+0x78,device+0x100)
        put(c,device+0x118,rdev,4)
    inventory(c,k)
    return c


def check(args,k,words,lib,direct):
    cases = {a:inputs(args,a,k,direct) for a in ACTORS}
    name = 'direct' if direct else 'fallback'
    pair,m = outer.stage(args.output,name,cases,words,lib,reference,END,private_end=SP)
    before = memory(cases['C']['blocks'])
    assert pair['target']['frame']['sp']==SP
    assert value(before,SP+0x350)==value(before,SP+0x60)==value(before,SP+0x50)==0
    assert value(m,SP+0x350)==ALT and value(m,SP+0x60)==CONTAINER
    assert value(m,SP+0x50)==value(m,INFO+0x24,4)==4096
    assert value(before,ALT+0x60,4)==0 and value(m,ALT+0x60,4)==1
    assert value(m,DEV+0x60,4)==value(m,ALT+8)==0 and value(m,ALT+0x64,4)==1
    assert pair['target']['frame']['x'][26]==value(m,SP+0x358)==VOLUME
    assert value(m,VOLUME+0xd0)==CONTAINER and value(m,VOLUME+0x380)==BACKING
    assert value(m,BACKING)==value(m,CONTAINER+0xc8) and value(m,BACKING+8)==value(m,CONTAINER+0x1c0)
    assert value(m,BACKING+0x20,16)==value(m,SP+0x860-0x78,16)
    assert value(m,VOLUME+0x1a0)==VOLUME and value(m,VOLUME+0x1a8)==0x51
    assert value(m,VOLUME+0x370)==MP and value(m,MP+0x8f8)==VOLUME
    assert value(m,MP+0x20)==value(m,MP+0xa08)==value(m,THREAD+0x1a8,4)==0
    assert value(m,MP+0x7c,4)==value(before,MP+0x7c,4) and value(m,MP+0x40)==0
    assert value(m,MP+0x70,4)==value(before,MP+0x70,4)|0x800000
    assert value(m,MP+0x74,4)==value(before,MP+0x74,4)|0x100000
    expected = 0x12345678 if direct else 0x22446688
    assert value(m,VOLUME+0x3a8,4)==value(m,MP+0x84+0x3c,4)==expected
    assert pair['target']['frame']['x'][0]==pair['C']['result']['value']==value(m,MP+0x84+0x40,4)
    assert value(m,data.ACCOUNT)==0x22e8+0x150
    for i,(_,_,_,size) in enumerate(ALLOCATIONS):
        stats = BASE+i*0x1000
        assert value(m,stats)==size and value(m,stats+0x104,2)==value(m,stats+0x200)==0
    return dict(device=name,rdev=hex(expected),volume=hex(VOLUME),mount=hex(MP),
                referenced_device=hex(ALT),usecount=value(m,ALT+0x60,4),
                account=value(m,data.ACCOUNT),flags=hex(value(m,MP+0x70,4)))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=select.KERNEL)
    parser.add_argument('--parent',type=Path,default=LIVE/'vnode-mount-handoff/mount')
    parser.add_argument('--output',type=Path,default=LIVE/'apfs-container-mount')
    args = parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    k = KC(args.kernel)
    words = select.source(k,args.output,SPANS)
    lib = build(args.output)
    rows = [check(args,k,words,lib,direct) for direct in (True,False)]
    save(args.output/'checks.json',dict(cases=rows,stop=hex(END),native_inventory=False))
