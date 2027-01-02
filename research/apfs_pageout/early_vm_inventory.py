"""Real startup inventory over the retained same-domain VM component Bus."""
from zone_va import *

INVENTORY_SOURCE=pathlib.Path('runs/apfs-zone-va/zone-va-kmem-suballoc-entry-state.json')
FAULT_SOURCE=pathlib.Path('runs/apfs-zone-va/zone-va-map-constructor-boundary-state.json')
inventory_saved=json.loads(INVENTORY_SOURCE.read_text())
MAP_INIT_SOURCE=pathlib.Path('runs/apfs-map-entry-zone/map-entry-zone-published-state.json')
map_init_saved=json.loads(MAP_INIT_SOURCE.read_text())
EARLY_STACK=0x3a0000

def inventory_entry():
    state=restore(inventory_saved);b,a,f=state
    assert f.pc==B+0x80c8e84 and not val(b,B+0xab61aa0)
    b.declare(EARLY_STACK,bytes(0x10000))
    f.pc=B+0x873539c;f.sp=EARLY_STACK+0xf000;f.x[30]=RETURN
    return state

def save_inventory(name,state,**extra):
    """One necessary continuation, without embedding its ordered trace again."""
    b,a,f=state
    data=dict(frame=regs(f),memory={hex(k):bytes(v).hex()for k,v in b.regions.items()},
        image_overlay={hex(k):v for k,v in b.image.overlay.items()},
        software_pac_tokens=[list(k)+[v]for k,v in a.pac.tokens.items()],
        architecture_registers=a.registers,uninitialized=sorted(b.uninitialized))
    for key,value in inventory_saved.items():
        if key not in data and key not in('accesses','stop'):data[key]=value
    data.update(source_checkpoint=str(INVENTORY_SOURCE),retained_zone15_fault_checkpoint=str(FAULT_SOURCE),
        paused_submap_constructor_frame=inventory_saved['frame'],
        initializer_component_abi=dict(caller='explicit vm_map_steal_memory then vm_map_init',
            stack=hex(EARLY_STACK),size=0x10000,upstream_bootstrap_not_executed=True),
        stop=dict(pc=hex(f.pc),error=f.error,detail=hex(f.detail)),**extra)
    path=OUT/(name+'.json.gz')
    with gzip.open(path,'wt')as stream:json.dump(data,stream,separators=(',',':'))
    return path

def load_inventory(name):
    with gzip.open(OUT/(name+'.json.gz'),'rt')as stream:return restore(json.load(stream))

def compare_inventory(label,n,o,end):
    """New target segment only; retain one compressed cumulative trace."""
    nb,na,nf=n;ob,oa,of=o
    old=ns['Original'](ob,oa,of,code)
    stop=run(nb,na,nf,end,artifact_root=P,run_root=OUT)
    ost=old.run({int(nf.pc)},limit=1000000)
    native=[v for v in nb.log if v[0]in('r','w')]
    original=[v for v in ob.log if v[0]in('r','w')]
    assert regs(nf)==regs(of),('Frame',label,stop,ost,hex(of.pc))
    assert nb.regions==ob.regions and nb.image.overlay==ob.image.overlay,('RAM',label)
    assert native==original,('ordered effects',label)
    assert nb.uninitialized==ob.uninitialized
    with gzip.open(OUT/'native-effects.jsonl.gz','at')as stream:
        stream.write(json.dumps(dict(label=label,effects=native),separators=(',',':'))+'\n')
    return dict(label=label,native=stop,original=ost,original_instructions=old.instruction_counter,
        full_frame_ram_ordered_beats_equal=True,last_access=nb.raw_access[-5:])

def map_init_continuation(state):
    """Resume the actual archived vm_map_init Frame on its retained same Bus.

    This avoids calling zone_create_reserved twice for zones15/16. Its saved
    stack and PAC identities already descend into the current checkpoint;
    no RAM or token table is imported from the ancestor.
    """
    b,a,f=state
    original=map_init_saved['frame'];sp=original['sp']
    assert original['pc']==B+0x87350ec and sp==0x34efd0
    row=next((int(k,16),bytes.fromhex(v))for k,v in map_init_saved['memory'].items()
        if int(k,16)<=sp<int(k,16)+len(v)//2)
    assert b.read_backing(sp,0x30)==row[1][sp-row[0]:sp-row[0]+0x30]
    restore_frame(f,original);f.error=f.detail=0
    return state

def submap_continuation(state):
    b,a,f=state;original=inventory_saved['frame'];sp=original['sp']
    row=next((int(k,16),bytes.fromhex(v))for k,v in inventory_saved['memory'].items()
        if int(k,16)<=sp<int(k,16)+len(v)//2)
    assert b.read_backing(sp,0x110)==row[1][sp-row[0]:sp-row[0]+0x110]
    restore_frame(f,original);f.error=f.detail=0
    return state

