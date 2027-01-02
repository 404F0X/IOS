"""Real work-buffer allocation protocol; legacy free elements stay unavailable.

Use the same Bus ancestor before its get_ctx allocation. The pending c4000
free remains a separate saved branch, never given new slab metadata.
"""
from waitq_root import *
PRIOR=P/'runs/vfs-root-new-reconstruction'
INPUT=PRIOR/'NEW-explicit-io-clock-input.json.gz'
OLD_FREE=PRIOR/'NEW-clocked-request-through-UPL-acquisition.json.gz'
VIEW=B+0x7ad7d60
BOOTSTRAP=B+0x872d778
ALLOCATION_SLICE=B+0x80fe604
CALLER_STACK=0x3d0000

def initial():
    with gzip.open(INPUT,'rt')as stream:data=json.load(stream)
    state=restore(data);b,a,f=state
    assert f.pc==B+0x80b762c and val(b,0x50010,4)==0
    assert val(b,VIEW)==B+0xab65a40 and val(b,VIEW+8)==0xc6000
    # Definedness annotation only. These two bindings were assigned by the
    # old acquisition_fixture, never by the real typed-view startup writer.
    # Their bytes and all old fixture storage remain intact and archived.
    b.uninitialized.update(range(VIEW,VIEW+16))
    b.declare(CALLER_STACK,b'\xcc'*0x10000)
    return state,data

def allocation_caller():
    state,data=initial();b,a,f=state
    f.pc=ALLOCATION_SLICE;f.sp=CALLER_STACK+0xff00;f.x[30]=RETURN
    return state,data

def bootstrap():
    state,data=initial();b,a,f=state
    f.pc=BOOTSTRAP;f.sp=CALLER_STACK+0xff00;f.x[30]=RETURN
    return state,data

def save(name,state,data,**extra):
    out=dict(data);out.update(serialize(state),**extra)
    out.update(reconstruction='NEW_RECONSTRUCTION',source_checkpoint=str(INPUT),
        historical_root_checkpoint_restored=False,old_wakeup_returned=False,
        pending_request=data.get('pending_request',dict(frame=data['frame'],stop=data['stop'],checkpoint=str(INPUT))),
        pending_legacy_work_free=str(OLD_FREE),
        unavailable_fixture_bindings=dict(address=hex(VIEW),bytes=16,
            reason='acquisition_fixture assigned zone100/stats; startup publisher unexecuted'))
    path=OUT/(name+'.json.gz')
    with gzip.open(path,'wt')as stream:json.dump(out,stream,separators=(',',':'))
    return path

def protocol():
    cold=read(VIEW,0x30)
    return dict(view=hex(VIEW),logical_bytes=int.from_bytes(cold[0x2c:0x30],'little'),
        cold_type_flags=hex(int.from_bytes(cold[0x28:0x2c],'little')),
        legacy_fixture_element_bytes=0x210,owner_offset=0x200,
        allocation=dict(caller=hex(ALLOCATION_SLICE),call='0xfffffe00080fe610',
            function='0xfffffe00080275fc',x0=hex(VIEW),w1=5,
            semantics='Z_ZERO | Z_NOWAIT; NULL selects actual stack fallback'),
        free=dict(caller='0xfffffe00080ffab0',call='0xfffffe00080ffac0',
            function='0xfffffe000808d6a0',x0=hex(VIEW),
            x1='actual saved work allocation, not a replacement for c4000'),
        producer=dict(startup='STARTUP(ZALLOC, THIRD)',entry=hex(BOOTSTRAP),arguments=[],
            chain=['kalloc_zones_init','kalloc_type_view_init_fixed','kalloc_type_assign_zone_fixed'],
            heap_initializer='0xfffffe000872f704',fixed_initializer='0xfffffe000872f07c',
            fixed_initializer_call='0xfffffe000872d858',
            required='real heap zones + private per-CPU stats + slab-backed inventory'),
        fixture_origin='vm_upl_lifetime/acquisition_check.py:acquisition_fixture',
        scope='function ABI on own retained Bus; full allocator startup not returned')
