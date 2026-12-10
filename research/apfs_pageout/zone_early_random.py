"""Restore the actual pending early_random call without a random/seed result."""
from map_entry_zone import *

RANDOM_SOURCE=pathlib.Path('runs/apfs-map-entry-zone/map-entry-zone-random-request-state.json')
random_saved=json.loads(RANDOM_SOURCE.read_text())


def resume():
    state=restore(random_saved);b,a,f=state
    assert f.pc==B+0x81383c4 and f.x[30]==B+0x808571c
    assert val(b,THREAD+0x1a8,4)==3 and val(b,THREAD+0xc0,2)&4
    assert val(b,ENTRY_ZONE+0x20)==0x28fc60
    assert b.read_backing(0x28fc60,24).hex()=='000000000000000000000600000000000101010000000000'
    # The old anonymous fixture page still holds the immutable descriptor's
    # chained encoding. Resolve the firmware's real initial-state relocation.
    field=B+0x79d8418;record=fixups[field]
    assert not record['auth'] and val(b,field)==record['raw']
    b.write_backing(field,b.image.read(field,8))
    return state


def save_random(name,state):
    b,a,f=state;dump(name,b,a,f);path=OUT/(name+'.json');data=json.loads(path.read_text())
    for key in ('scope','caller','unmet_boot','boot_flags','enclosing75cc8_executed',
        'post_gate_boot_checkpoint','retained_caller_checkpoint','continuation','initializer_caller',
        'explicit_inputs','paused_map_entry_frame','paused_map_entry_normal_memory_ordering',
        'paused_map_entry_error','paused_wakeup_frame','retained_page_wait_frame',
        'original_boot_panic_checkpoint','producer_checkpoint'):
        data[key]=random_saved[key]
    data.update(source_checkpoint=str(RANDOM_SOURCE),uninitialized=sorted(b.uninitialized),
        stop=dict(pc=hex(f.pc),error=f.error,detail=hex(f.detail)))
    data['explicit_inputs']=list(data['explicit_inputs'])+[
        'firmware chained rebase at sha256 descriptor initial-state field kernel+79d8418']
    path.write_text(json.dumps(data,indent=2)+'\n');return path


def args_copy_abi(*,source):
    """Explicit arm_init copy-slice ABI; source is a full readable 0x188B Args.

    The actual enclosing arm_init entry/preflight is outside this component.
    A null source remains null and faults through the actual memcpy load.
    The partial shared-export object is not substituted for a full input.
    """
    b,a,f=resume();b.declare(0x360000,bytes(0x10000))
    f.pc=B+0x814f6f8;f.sp=0x36f000;f.x[21]=source;f.x[30]=RETURN
    return b,a,f
