"""Let APFS consume an association produced by the real insmntque body."""
from association import *

HELPER_STACK=0x350000


def staged_filesystem():
    data=json.loads(STAGED.read_text());b,a,f=fixture()
    b.regions={int(k,16):bytearray.fromhex(v) for k,v in data['memory'].items()}
    b.image.overlay={int(k,16):v for k,v in data['image_overlay'].items()}
    a.pac.tokens={(k,m,t):p for k,m,t,p in data['software_pac_tokens']}
    a.registers=dict(data['architecture_registers'])
    # Fork the finite filesystem profile before its old hand-written mount
    # association. The original VM vnode bytes and held UPL remain the source;
    # target code will republish vector/type/fsnode and then v_mount itself.
    old_link=val(b,VNODE+0xd8)
    modifier=((VNODE+0xd8)&0xffffffffffff)|(0xd6ef<<48)
    a.pac.tokens.pop(('da',modifier,old_link),None)
    b.regions[VNODE]=bytearray.fromhex(snapshot['memory'][hex(VNODE)])
    assert val(b,VNODE+0xd8)==val(b,VNODE+0xe0)==0
    assert val(b,MOUNT+0x10,4)==0
    for off in (0x40,0x50,0x60):
        assert val(b,MOUNT+off)==0
        put(b,MOUNT+off+8,MOUNT+off)
    b.declare(HELPER_STACK,bytes(0x10000))
    f.sp=HELPER_STACK+0xff00;f.pc=B+0x81a3f7c;f.x[21]=VNODE
    put(b,f.sp+0x60,ARGS)
    return b,a,f


def restore_consumer(state):
    b,a,f=state;r=json.loads(STAGED.read_text())['frame']
    for i,value in enumerate(r['x']):f.x[i]=value
    for i,value in enumerate(r['q']):f.q[i][:]=bytes.fromhex(value)
    f.pc=r['pc'];f.sp=r['sp'];f.nzcv=r['nzcv'];f.error=f.detail=0


def run_integration():
    n=staged_filesystem();o=staged_filesystem();results=[]
    results.append(compare('filesystem-vnode-private-producer',n,o,B+0x81a3fa0))
    assert val(n[0],VNODE+0xe0)==FSNODE
    for state in (n,o):enter(state,MOUNT)
    first=len(n[0].log)
    results.append(compare('filesystem-real-mount-association',n,o,RETURN))
    b,a,f=n;modifier=((VNODE+0xd8)&0xffffffffffff)|(0xd6ef<<48)
    assert a.pac.auth(val(b,VNODE+0xd8),modifier,'da')==MOUNT
    writes=[r for r in b.log[first:] if r[0]=='w' and r[2]==VNODE+0xd8]
    assert len(writes)==1 and writes[0][1]==B+0x81a0448
    assert val(b,MOUNT+0x40)==VNODE and val(b,VNODE+0x28)==MOUNT+0x40
    assert val(b,VNODE+0xb4,4)==val(b,MOUNT+0x10,4)==1
    dump('filesystem-produced-association',*n)
    for state in (n,o):restore_consumer(state)
    results.append(compare('filesystem-produced-link-pageout-consumer',n,o,RETURN))
    assert n[2].pc==B+0xa739968,(hex(n[2].pc),n[2].error,hex(n[2].detail))
    dump('filesystem-produced-link-pageout',*n)
    report=dict(result='PASS',new_cases=len(results),checks=results,
        association_writer=hex(B+0x81a0448),vnode_hold=1,mount_count=1,
        consumer_boundary=hex(n[2].pc),
        reused_filesystem_profile=str(STAGED),original_vm_vnode=str(ROOT/'runs/vm-upl-pageout/pageout-state.json'),
        manual_authenticated_association_removed=True,
        explicit_inputs=['existing finite mount/volume/fsnode storage and inode xfield profile',
                         'empty mount queue headers','independent 64KiB producer call stack'],
        complete_mount_creation=False,prior_checks_reexecuted=False)
    (OUT/'integration-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('result','new_cases','association_writer','consumer_boundary')}))


if __name__=='__main__':run_integration()
