"""Real rootmount defaults, locks and queues on an explicit allocation ABI.

The true entry retains its blocked allocator. A separate post-allocation
component consumes caller-supplied zero storage; it supplies no allocator
return and makes no complete mounted-filesystem claim.
"""
from association import *

ROOT_ENTRY=B+0x81A21FC
ALLOCATOR=B+0x80275FC
POST_ALLOC=B+0x81A222C
VFSTABLE,DEVNAME,OPS=0x140000,0x141000,0x142000
CALL_STACK=0x370000
MOUNT_SIZE=0xA20
VFC_FLAGS=0x00200080

def entry():
    b,a,f=fixture()
    b.declare(VFSTABLE,bytes(0x48));b.declare(DEVNAME,b'root_device\0');b.declare(OPS,bytes(0x100))
    put(b,VFSTABLE,OPS);b.write_backing(VFSTABLE+8,b'apfs\0')
    put(b,VFSTABLE+0x20,VFC_FLAGS,4)
    b.declare(CALL_STACK,b'\xCC'*0x10000)
    f.pc=ROOT_ENTRY;f.sp=CALL_STACK+0xFF00;f.x[0]=VFSTABLE;f.x[1]=DEVNAME;f.x[30]=RETURN
    f.error=f.detail=0
    return b,a,f

def restore(name):
    saved=json.loads((OUT/(name+'-state.json')).read_text());b,a,f=fixture()
    b.regions={int(k,16):bytearray.fromhex(v) for k,v in saved['memory'].items()}
    b.image.overlay={int(k,16):v for k,v in saved['image_overlay'].items()}
    a.pac.tokens={(k,m,t):p for k,m,t,p in saved['software_pac_tokens']}
    a.registers=dict(saved['architecture_registers']);r=saved['frame']
    f.x[:]=r['x']
    for n,v in enumerate(r['q']):f.q[n][:]=bytes.fromhex(v)
    f.sp=r['sp'];f.pc=r['pc'];f.nzcv=r['nzcv']
    return b,a,f

def post_allocation():
    b,a,f=restore('root-entry-allocation-call')
    assert f.pc==ALLOCATOR and f.x[0]==B+0x7AD8FE0 and f.x[1]==4
    b.declare(MOUNT,bytes(MOUNT_SIZE))
    f.pc=POST_ALLOC;f.x[0]=MOUNT
    return b,a,f

def fields(b,a):
    result=dict(mount=hex(MOUNT),queues={hex(off):[hex(val(b,MOUNT+off)),hex(val(b,MOUNT+off+8))] for off in (0x40,0x50,0x60)},
        io=b.read_backing(MOUNT+0x900,0x30).hex(),mutex=b.read_backing(MOUNT+0x18,16).hex(),
        rwlock=b.read_backing(MOUNT+0x960,16).hex(),flags=hex(val(b,MOUNT+0x70,4)),
        fsname=b.read_backing(MOUNT+0xD4,16).hex(),device=b.read_backing(MOUNT+0x4E4,12).hex(),
        vfc_refcount=val(b,VFSTABLE+0x1C,4),preemption=val(b,THREAD+0x1A8,4))
    for field,discriminator in ((0x30,0xFB4A),(0x28,0x5942)):
        value=val(b,MOUNT+field)
        result[hex(field)]=dict(encoded=hex(value),decoded=hex(a.pac.auth(value,(MOUNT+field)|(discriminator<<48),'da'))) if value else None
    return result

def exercise():
    rows=[];n=entry();o=entry()
    rows.append(compare('root-entry-allocation-call',n,o,ALLOCATOR));dump('root-entry-allocation-call-state',*n)
    assert n[2].x[0]==B+0x7AD8FE0 and n[2].x[1]==4
    rows.append(compare('root-entry-missing-zone',n,o,RETURN));dump('root-entry-missing-zone-state',*n)
    n=post_allocation();o=post_allocation();dump('post-allocation-input-state',*n)
    start=len(n[0].log)
    rows.append(compare('post-allocation-production',n,o,RETURN));dump('post-allocation-production-state',*n)
    (OUT/'post-allocation-effects.json').write_text(json.dumps(n[0].log[start:],indent=2)+'\n')
    report=dict(result='PASS',new_cases=len(rows),checks=rows,fields=fields(n[0],n[1]),
        true_entry=hex(ROOT_ENTRY),post_allocation_ABI=hex(POST_ALLOC),pending_constructor=str(OUT/'root-entry-missing-zone-state.json'),
        post_allocation_stop=hex(n[2].pc),post_allocation_error=n[2].error,post_allocation_detail=hex(n[2].detail),
        explicit_inputs=['allocated zero mount storage0xa20B','finite vfstable(name apfs, raw vfsops pointer, flags0x00200080, refcount0)',
            'finite devname root_device and ops storage','independent64KiB LAB stack; actual root prologue save area',
            'inherited APFS component thread/SoftwarePAC identity ABI'],
        scope='separate post-allocation function ABI fork; blocked real allocator Frame retained; complete mount creation pending',
        allocator_return_stubbed=False,prior_checks_reexecuted=False)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('result','new_cases','post_allocation_stop','post_allocation_detail','fields')}))

if __name__=='__main__':exercise()
