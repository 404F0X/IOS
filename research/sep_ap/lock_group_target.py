"""Actual IOLibInit lock-group publisher and its dependency prefixes."""
import json
from target import B, DEFAULT_KERNEL
import mapping_target as prior

INIT, GROUP_INIT, STRLCPY = (B+x for x in (0x85ebfb4,0x802b5d0,0x8125fcc))
GROUP, GUARD, VIEW = (B+x for x in (0xaba20b8,0xabf7a00,0x7ad6f20))


def build(kernel,artifacts,output):
    old=prior.WINDOWS
    prior.WINDOWS=[
        ('IOLibInit_to_actual_lock_group_publication',INIT,B+0x85ec008),
        ('typed_lock_group_view_allocation',B+0x80275fc,B+0x802764c),
        ('lck_grp_init_flags_zero_refcount_and_name',GROUP_INIT,B+0x802b61c),
        ('strlcpy_through_actual_strlen_call',STRLCPY,B+0x8125ff4),
    ]
    try:source=prior.build(kernel,artifacts,output)
    finally:prior.WINDOWS=old
    raw,outer,image,fixups=prior.image_binding(kernel)
    assert bytes(image.raw_byte(B+0x70a3687+n) for n in range(6))==b'IOKit\0'
    source['lock_group_publisher']=dict(initializer=hex(INIT),
        guard=hex(GUARD),typed_view=hex(VIEW),typed_allocator=hex(B+0x80275fc),
        init_flags=hex(GROUP_INIT),group_name=hex(B+0x70a3687),
        store_pc=hex(B+0x85ec004),global_address=hex(GROUP))
    source['scope']='new dependency prefixes only; gIOLockGroup not published, no allocation return injected'
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    return source
