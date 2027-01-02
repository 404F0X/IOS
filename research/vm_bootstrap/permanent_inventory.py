"""Own-VFS-Bus permanent-zone producers, with legacy inventory quarantined."""
import pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/'vfs_mount'))
from work_buffer import *
INPUT=P/'runs/vfs-work-buffer/first-heap-name-ready.json.gz'
ZONE=B+0xab61000
PRODUCER_STACK=0x3e0000

def initial():
    with gzip.open(INPUT,'rt')as stream:data=json.load(stream)
    state=restore(data);b,a,f=state
    assert f.pc==B+0x8085140 and val(b,THREAD+0x1a8,4)==4
    assert val(b,ZONE)==0 and val(b,ZONE+0x20)==0
    ticket=val(b,ZONE+0x80,4)
    assert ticket>>24==(ticket>>16)&255,'own permanent-zone lock must be free'
    # spec_check supplied these three fields without real zone/page creation.
    # Keep all bytes, but require actual producers before they can be read.
    for off,n in((8,8),(0x9c,4),(0xa8,4)):b.uninitialized.update(range(ZONE+off,ZONE+off+n))
    b.declare(PRODUCER_STACK,b'\xcc'*0x10000)
    return state,data

def constructor():
    state,data=initial();b,a,f=state
    contract=json.loads((OUT/'producer-contract.json').read_text());r=contract['callback'];field=int(contract['callback_field'],16)
    assert val(b,field)==r['raw']
    put(b,field,a.pac.sign(r['target'],field,'ia'))
    f.pc=B+0x8731b5c;f.sp=PRODUCER_STACK+0xff00;f.x[30]=RETURN
    return state,data

def metadata_entry():
    state,data=initial();b,a,f=state
    assert val(b,B+0x79d3b40)==0
    # This storage has no completed submap publisher. Do not admit BSS0 as a map.
    b.uninitialized.update(range(B+0x79d3b40,B+0x79d3b48))
    f.pc=B+0x8731cc8;f.sp=PRODUCER_STACK+0xff00;f.x[30]=RETURN
    return state,data

def save(name,state,data,**extra):
    out=dict(data);out.update(serialize(state),**extra)
    out.update(reconstruction='NEW_RECONSTRUCTION',source_checkpoint=str(INPUT),old_wakeup_returned=False,
        paused_permanent_allocator=data.get('paused_permanent_allocator',dict(frame=data['frame'],stop=data['stop'],checkpoint=str(INPUT))),
        legacy_inventory_unproduced=['zone1+8 stats (until actual constructor store)','zone1+9c partial head','zone1+a8 free inventory'],
        producer_component_abi='explicit actual zone_init permanent-call block; prior submaps/metadata stage remains unmet')
    path=OUT/(name+'.json.gz')
    with gzip.open(path,'wt')as stream:json.dump(out,stream,separators=(',',':'))
    return path

def load(name):
    with gzip.open(OUT/(name+'.json.gz'),'rt')as stream:data=json.load(stream)
    state=restore(data)
    # The profile is a lazy immutable-image view, not bytes materialized into
    # RAM. Empty relocation edits still require the saved provider on reload.
    if 'loader_relocations'in data:crypto_loader(state)
    return state,data

def fields(b):
    return dict(self=hex(val(b,ZONE)),stats=hex(val(b,ZONE+8)),name=hex(val(b,ZONE+0x10)),
        elem_size=val(b,ZONE+0x34,2),flags=hex(val(b,ZONE+0x3c,4)),chunk_pages=val(b,ZONE+0x38,2),
        ticket=hex(val(b,ZONE+0x80,4)),expander=hex(val(b,ZONE+0x20)),
        preemption=val(b,THREAD+0x1a8,4),old_zone16_expander=hex(val(b,B+0xab61b60)))

def crypto_loader(state):
    """Restore immutable chained relocation semantics lost by the old capsule.

    No seed/DRBG/output state is copied. Anonymous image pages require the
    same recipient-local field rebases already used by the seed component.
    """
    b,a,f=state;path=D.parent/'sep-ap-request-r58/fixups.py'
    scope=dict(struct=struct,source=types.SimpleNamespace(data=raw,
        read=lambda address,n:raw[address-B-0x7004000:address-B-0x7004000+n]))
    exec(compile(ast.Module(body=[node for node in ast.parse(path.read_text()).body
        if isinstance(node,ast.FunctionDef)and node.name=='members'],type_ignores=[]),str(path),'exec'),scope)
    records=scope['members']();b.image.fixups=records
    b.image.fixup_bytes={address+j:address for address in records for j in range(8)}
    changes=[]
    for field in(B+0xab2f6d0,B+0x79d8418,B+0x79d8420,B+0x79d8428,B+0x79c4000):
        record=records[field];value=val(b,field)
        modifier=(field&0xffffffffffff)|(record['diversity']<<48)if record['addrdiv']else record['diversity']
        if field==B+0x79c4000:modifier=field # __chkstk BLRAA full-field modifier
        if value==record['raw']:
            value=record['target']
            if record['auth']:value=a.pac.sign(value,modifier,('ia','ib','da','db')[record['key']])
            put(b,field,value)
            changes.append(dict(field=hex(field),record=record,relocated=hex(value)))
        elif record['auth']:
            assert a.pac.auth(value,modifier,('ia','ib','da','db')[record['key']])==record['target']
        else:assert value==record['target']
    return changes
