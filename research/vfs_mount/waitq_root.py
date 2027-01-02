"""Fresh root producer ABIs on retained allocator/thread input bytes.

The lost EROFS checkpoint is not restored. Every new object/producer is
identified independently and all new target instructions have one raw run.
"""
import pathlib,sys,gc,os
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'research/vm_bootstrap'))
from model import *

VFSTABLE,DEVNAME,OPS,MOUNT=0x140000,0x141000,0x142000,0x144000
VNODE,FSNODE,VOLUME,ARGS=0xb0000,0x100000,0x104000,0x10b000
ROOT_STACK,HELPER_STACK=0x370000,0x3b0000
ROOT_ENTRY,ALLOCATOR,POST_ALLOC=B+0x81a21fc,B+0x80275fc,B+0x81a222c

def put(bus,address,value,width=8):
    bus.write_backing(address,int(value).to_bytes(width,'little'))
    bus.uninitialized.difference_update(range(address,address+width))

def serialize(state):
    b,a,f=state
    return dict(frame=regs(f),memory={hex(k):bytes(v).hex()for k,v in b.regions.items()},
        image_overlay={hex(k):v for k,v in b.image.overlay.items()},uninitialized=sorted(b.uninitialized),
        software_pac_tokens=[list(k)+[v]for k,v in a.pac.tokens.items()],architecture_registers=a.registers,
        stop=dict(pc=hex(f.pc),error=f.error,detail=hex(f.detail)))

def save_root(name,state,**extra):
    data={k:v for k,v in saved.items()if k not in('frame','memory','image_overlay','uninitialized',
        'software_pac_tokens','architecture_registers','stop')}
    data.update(serialize(state),reconstruction='NEW_RECONSTRUCTION',source_checkpoint=str(SOURCE),
        historical_root_checkpoint_restored=False,complete_mount_creation=False,
        explicit_root_inputs=dict(vfstable=hex(VFSTABLE),vfc_flags=hex(0x00200080),ops=hex(OPS),
            device_name=hex(DEVNAME),root_stack=hex(ROOT_STACK),mount_storage=hex(MOUNT),mount_bytes=0xa20,
            source='root_alloc.py entry/post_allocation ABI; fresh addresses avoid ancestor objects'),**extra)
    path=OUT/(name+'.json.gz')
    with gzip.open(path,'wt')as stream:json.dump(data,stream,separators=(',',':'))
    return path

def load_root(name):
    with gzip.open(OUT/(name+'.json.gz'),'rt')as stream:data=json.load(stream)
    return restore(data),data

def compare_root(label,n,o,end):
    row=compare(label,n,o,end);gc.collect();return row

def root_entry():
    state=restore();b,a,f=state
    assert val(b,THREAD+0x1a8,4)==3
    for base,width in((VFSTABLE,0x48),(OPS,0x100),(ROOT_STACK,0x10000)):
        b.declare(base,bytes(width)if base!=ROOT_STACK else b'\xcc'*width)
    b.declare(DEVNAME,b'root_device\0');put(b,VFSTABLE,OPS)
    b.write_backing(VFSTABLE+8,b'apfs\0');put(b,VFSTABLE+0x20,0x00200080,4)
    f.pc=ROOT_ENTRY;f.sp=ROOT_STACK+0xff00;f.x[0]=VFSTABLE;f.x[1]=DEVNAME;f.x[30]=RETURN
    return state

def post_allocation():
    state,data=load_root('root-allocation-call');b,a,f=state
    assert f.pc==ALLOCATOR
    b.declare(MOUNT,bytes(0xa20));f.pc=POST_ALLOC;f.x[0]=MOUNT
    return state

def root_fields(b):
    return dict(mount=hex(MOUNT),flags=hex(val(b,MOUNT+0x70,4)),
        queues=[[hex(val(b,MOUNT+x)),hex(val(b,MOUNT+x+8))]for x in(0x40,0x50,0x60)],
        preemption=val(b,THREAD+0x1a8,4),mount_reference=val(b,MOUNT+0x10,4))

def request_fields(b):
    return dict(upl=hex(0x50000),upl_refcount=val(b,0x50010,4),bitmap=val(b,0xb2000,1),
        file_used=val(b,0xb1038,4),swap_io=val(b,0xb1048,4),vnode_iocount=val(b,VNODE+0x64,4),
        cseg_slot=hex(val(b,0xb3010)),swap_mutex_owner=hex(val(b,B+0xab9a2d0)),
        preemption=val(b,THREAD+0x1a8,4))


def association_input():
    state,data=load_root('root-produced-mount');b,a,f=state
    # NEW input lifecycle, sourced exactly from io_fixture plus the explicit
    # pageout VREG/UBC/vector contract. Never pretend the old staged vnode
    # was on a real mount list or detach it by injecting successful writes.
    vector=val(b,VNODE+0xd0);ubc=val(b,VNODE+0x78)
    assert vector==B+0x80400 and a.pac.auth(ubc,(VNODE+0x78)|(0x22de<<48),'da')==0xd1000
    assert len(b.regions[VNODE])==0x300
    b.regions[VNODE][:]=bytes(0x300)
    for off,value,width in[(0,0x22000000,4),(0x60,1,4),(0x64,2,4),(0x70,1,2),
            (0x78,ubc,8),(0xd0,vector,8)]:put(b,VNODE+off,value,width)
    b.declare(HELPER_STACK,b'\xcc'*0x10000)
    f.pc=B+0x81a03e8;f.sp=HELPER_STACK+0xff00
    f.x[0]=VNODE;f.x[1]=MOUNT;f.x[30]=RETURN
    return state,data

def new_swap_request(state):
    b,a,f=state
    # The old request actually freed these resources. The new call must
    # acquire its UPL/header/bitmap through the real allocator again.
    assert val(b,0xb2000,1)==2 and val(b,0xb1048,4)==0
    assert val(b,0x50010,4)==0 and val(b,0x75070)==0x80000
    assert b.regions[0x50000]==bytes(0xa0)
    # Explicit enclosing context-writer caller/stack ABI, unchanged values
    # from vm_upl_lifetime/check.py:fixture. No I/O return/UPL is supplied.
    b.regions[0x30000][:]=b'\xa5'*0x8000
    for address,value,width in[(0x34014,0x4000,4),(0x3401c,0x4000,4),
            (0x34030,0x50000,8),(0x3403c,0,4)]:put(b,address,value,width)
    for j in range(31):f.x[j]=0xabc000+j*0x100
    for j in range(32):f.q[j][:]=bytes([j])*16
    f.pc=B+0x80b8d48;f.sp=0x34000;f.x[28]=0x55000;f.x[21]=0x75000
    f.x[29]=f.sp+0x70;f.x[30]=RETURN;f.nzcv=9;f.error=f.detail=0
    return state
