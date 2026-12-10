"""Independent readable C consumes saved NEW target outputs; no raw replay."""
from waitq_root import *

# Reuse only the established generic callback/byte-comparison definitions.
# Importing the original checker would execute its old fixture import chain.
source=pathlib.Path(__file__).with_name('root_alloc_check.py')
nodes=[]
for node in ast.parse(source.read_text()).body:
    if isinstance(node,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='HELPER_STACK'for t in node.targets):break
    if isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.Assign)):nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+':callbacks-only','exec'))

def exercise():
    output=OUT/'readable-checks.json';assert not output.exists(),'saved C comparison already exists'
    labels={'NEW-root-post-allocation-real-fields','NEW-real-same-mount-insmntque','NEW-real-public-owner-unlock-API'}
    effects={}
    with gzip.open(OUT/'native-effects.jsonl.gz','rt')as stream:
        for line in stream:
            row=json.loads(line)
            if row['label']in labels:
                assert row['label']not in effects;effects[row['label']]=row['effects']
    lib=C.CDLL(str(OUT/'root_readable.so'));checks=[]
    lib.vfs_root_post_alloc.argtypes=[C.POINTER(Services)]+[U]*5+[C.POINTER(Result)]
    state,_=load_root('root-post-allocation-input');target,tdata=load_root('root-produced-mount');del target
    b,a,f=state;r=Result()
    rc,row=readable_model(b,a,lib.vfs_root_post_alloc,[B,THREAD,MOUNT,VFSTABLE,DEVNAME],tdata,
        effects['NEW-root-post-allocation-real-fields'],ROOT_STACK,0x10000,r)
    assert rc==1 and r.stop_pc==B+0x8089564 and r.label_zone==r.label_flags==4
    row.update(function='root post-allocation producer',stop=hex(r.stop_pc));checks.append(row)
    del state,b,a,f,tdata;gc.collect()
    lib.vfs_insmntque.argtypes=[C.POINTER(Services)]+[U]*4+[C.POINTER(AssocResult)]
    state,_=association_input();target,tdata=load_root('NEW-real-same-mount-insmntque');del target
    b,a,f=state;r=AssocResult()
    rc,row=readable_model(b,a,lib.vfs_insmntque,[B,THREAD,VNODE,MOUNT],tdata,
        effects['NEW-real-same-mount-insmntque'],HELPER_STACK,0x10000,r)
    assert rc==0 and r.mount==MOUNT and r.queue==MOUNT+0x40
    row.update(function='same-mount insmntque');checks.append(row)
    del state,b,a,f,tdata;gc.collect()
    lib.vfs_owner_unlock.argtypes=[C.POINTER(Services)]+[U]*3+[C.POINTER(Result)]
    state,_=load_root('NEW-inherited-owner-lock-input');target,tdata=load_root('NEW-real-public-owner-unlock-API');del target
    b,a,f=state;r=Result()
    rc,row=readable_model(b,a,lib.vfs_owner_unlock,[B,THREAD,B+0xab9a2c8],tdata,
        effects['NEW-real-public-owner-unlock-API'],HELPER_STACK,0x10000,r)
    assert rc==0 and val(b,B+0xab9a2d0)==0
    row.update(function='explicit owner unlock public fast path');checks.append(row)
    report=dict(result='PASS',scope='NEW_RECONSTRUCTION',checks=checks,original_instructions_reexecuted=0)
    output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))

if __name__=='__main__':exercise()
