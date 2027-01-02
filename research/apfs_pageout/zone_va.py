"""Continue the returned real early_random caller; no prior path is replayed."""
from zone_random_seed import *

VA_SOURCE=pathlib.Path('runs/apfs-zone-random-seed/lab-early-random-return-state.json')
va_saved=json.loads(VA_SOURCE.read_text())
INITIALIZER_STACK=0x390000


def resume_va():
    b,a,f=restore(va_saved)
    assert f.pc==B+0x808571c and f.sp==0x28fb70
    assert val(b,THREAD+0x1a8,4)==3 and val(b,THREAD+0xc0,2)&4
    assert val(b,ENTRY_ZONE+0x20)==0x28fc60
    return b,a,f


def save_va(name,state,*,observed_stop=None,**extra):
    b,a,f=state;dump(name,b,a,f);path=OUT/(name+'.json');d=json.loads(path.read_text())
    for key,value in va_saved.items():
        if key not in d and key not in('accesses','stop'):d[key]=value
    d.update(source_checkpoint=str(VA_SOURCE),uninitialized=sorted(b.uninitialized),
        stop=({key:observed_stop[key]for key in('pc','error','detail')}if observed_stop is not None
            else dict(pc=hex(f.pc),error=f.error,detail=hex(f.detail))),**extra)
    selected=OUT/'zone-va-selected-state.json'
    if selected.exists() and f.sp>=INITIALIZER_STACK:
        d.update(paused_zone_va_frame=json.loads(selected.read_text())['frame'],
            initializer_component_abi=dict(caller='explicit zone_set_map_sizes then zone_init',
                stack=hex(INITIALIZER_STACK),size=0x10000,
                unexecuted_upstream=['enclosing kmem startup','zone-map VA reservation/assignment']))
    path.write_text(json.dumps(d,indent=2)+'\n');return path


def initializer_abi(state):
    """Separate function-level startup invocation; no submap is supplied."""
    b,a,f=state
    b.declare(INITIALIZER_STACK,bytes(0x10000))
    f.pc=B+0x87320c0;f.sp=INITIALIZER_STACK+0xf000;f.x[30]=RETURN
    return state
