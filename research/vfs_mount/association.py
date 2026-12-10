"""Actual insmntque on explicit vnode/mount component entry state.

The mount and empty queue headers are inputs. The target function publishes
v_mount authentication, mount-list links and reference counts itself.
"""
import ast,pathlib,copy

ROOT=pathlib.Path(__file__).resolve().parents[2]
setup=ROOT/'research/apfs_pageout/check.py';nodes=[]
for node in ast.parse(setup.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='results' for t in node.targets):break
    nodes.append(node)
own_file=__file__;__file__=str(setup)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
__file__=own_file

ENTRY=B+0x81a03e8
STAGED=ROOT/'runs/apfs-pageout/staged-input.json'


def initial(*,iterating=False):
    b,a,f=fixture()
    staged=json.loads(STAGED.read_text())
    b.declare(MOUNT,bytes.fromhex(staged['memory'][hex(MOUNT)]))
    # The old staged association is deliberately not imported. These queue
    # heads are an explicit empty-mount call-entry ABI, not mounted-disk data.
    assert val(b,VNODE+0xd8)==0
    assert val(b,VNODE+0x20)==val(b,VNODE+0x28)==0
    for off in (0x40,0x50,0x60):
        assert val(b,MOUNT+off)==0
        put(b,MOUNT+off+8,MOUNT+off)
    put(b,MOUNT+0x7c,0x10 if iterating else 0,4)
    assert not val(b,VNODE+0x58,2)&0x4000
    f.pc=ENTRY;f.x[0]=VNODE;f.x[1]=MOUNT;f.x[30]=RETURN
    return b,a,f


def enter(state,mount):
    b,a,f=state
    f.pc=ENTRY;f.x[0]=VNODE;f.x[1]=mount;f.x[30]=RETURN
    return state


def association_state(b):
    return dict(mount_link=hex(val(b,VNODE+0xd8)),
        vnode_next=hex(val(b,VNODE+0x20)),vnode_prev=hex(val(b,VNODE+0x28)),
        vnode_lflag=hex(val(b,VNODE+0x58,2)),vnode_hold=val(b,VNODE+0xb4,4),
        mount_count=val(b,MOUNT+0x10,4),preemption=val(b,THREAD+0x1a8,4),
        queues={hex(off):[hex(val(b,MOUNT+off)),hex(val(b,MOUNT+off+8))] for off in (0x40,0x50,0x60)})
