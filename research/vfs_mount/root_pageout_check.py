"""Connect actual root-mount output to the finite APFS pageout profile.

Only filesystem-private objects and decoded inode data are entry inputs. The
mount, its queue heads/locks/flags and vnode association remain target output.
The root constructor's pending label allocation is archived independently.
"""
from root_alloc import *

SOURCE=ROOT/'runs/vfs-root-alloc/root-produced-head-association-state.json'
PRIVATE_REGIONS=(FSNODE,VOLUME,GROUP,ARGS,0x10c000,0x10d000)
PRIVATE_GLOBALS=((B+0xae14ce0,24),(B+0xae14de0,8))


def initial_pageout():
    b,a,f=restore('root-produced-head-association')
    profile=json.loads(STAGED.read_text())
    mount_before=bytes(b.regions[MOUNT])
    for base in PRIVATE_REGIONS:
        assert base not in b.regions,hex(base)
        b.declare(base,bytes.fromhex(profile['memory'][hex(base)]))
    # These APFS lock-group/accounting globals belong to the declared finite
    # private-object profile. No kernel/root-mount globals are replaced.
    for address,size in PRIVATE_GLOBALS:
        for k in range(size):
            b.image.overlay[address+k]=profile['image_overlay'][hex(address+k)]
    assert bytes(b.regions[MOUNT])==mount_before
    assert val(b,MOUNT+0x70,4)==0x204081 and val(b,MOUNT+0x8f8)==0
    assert val(b,MOUNT+0x40)==VNODE and val(b,MOUNT+0x10,4)==1
    assert val(b,VNODE+0xe0)==0 and val(b,THREAD+0x1a8,4)==4
    # The prior helper has returned; its independent stack is reusable.
    f.pc=B+0x81a3f7c;f.x[21]=VNODE
    put(b,f.sp+0x60,ARGS)
    return b,a,f


def restore_pageout_frame(state):
    b,a,f=state;r=json.loads(STAGED.read_text())['frame']
    f.x[:]=r['x']
    for i,v in enumerate(r['q']):f.q[i][:]=bytes.fromhex(v)
    f.pc=r['pc'];f.sp=r['sp'];f.nzcv=r['nzcv'];f.error=f.detail=0


def exercise():
    source=json.loads(SOURCE.read_text());n=initial_pageout();o=initial_pageout();rows=[]
    rows.append(compare('root-pageout-vnode-private',n,o,B+0x81a3fa0))
    for b,a,f in (n,o):
        f.pc=B+0x81cff58;f.x[0]=MOUNT;f.x[1]=VOLUME;f.x[30]=RETURN
    rows.append(compare('root-pageout-mount-private',n,o,RETURN))
    assert val(n[0],MOUNT+0x8f8)==VOLUME
    for state in (n,o):restore_pageout_frame(state)
    rows.append(compare('root-mount-produced-pageout',n,o,RETURN))
    b,a,f=n
    assert val(b,MOUNT+0x70,4)==0x204081
    assert val(b,MOUNT+0x40)==VNODE and val(b,MOUNT+0x48)==VNODE+0x20
    assert val(b,MOUNT+0x10,4)==val(b,VNODE+0xb4,4)==1
    assert val(b,THREAD+0x1a8,4)==4
    dump('root-mount-pageout-state',*n)
    path=OUT/'root-mount-pageout-state.json';saved=json.loads(path.read_text())
    saved.update(pending_constructor=source['pending_constructor'],source_checkpoint=str(SOURCE),
        component_abi=dict(kind='root-mount-post-allocation-and-finite-filesystem',
            private_object_input=str(STAGED),imported_regions=[hex(a) for a in PRIVATE_REGIONS],
            mount_and_vnode_imported=False,source_pac_tokens_imported=False,
            complete_mount_creation=False))
    path.write_text(json.dumps(saved,indent=2)+'\n')
    report=dict(result='PASS',new_cases=len(rows),checks=rows,source_checkpoint=str(SOURCE),
        mount_flags=hex(val(b,MOUNT+0x70,4)),preemption=4,pc=hex(f.pc),
        pending_constructor=source['pending_constructor'],
        root_mount_fields_and_same_association_consumed=True,
        old_checks_reexecuted=False,complete_mount_creation=False)
    (OUT/'root-pageout-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('result','new_cases','mount_flags','preemption','pc')}))


if __name__=='__main__':exercise()
