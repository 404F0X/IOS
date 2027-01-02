"""Own-VFS-Bus continuation and prerequisite forks, never a boot substitute.

The archived caller has already registered zone_submaps[0]. Re-enter only
its global-load/argument block, retaining that caller's stack/PAC identity.
The prerequisite initializer calls use fresh explicit stacks and preserve
the permanent expander, old wait/wakeup and original fault Frames.
"""
import functools
from model import *
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]))
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'recovery'))
from rebind_data_21g93 import Image
from research.kernelcache_image import format8_members

INPUT=P/'runs/vfs-permanent-inventory/permanent-expander-real-vm-boundary.json.gz'
TARGET=P/'firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'
INIT_STACK=0x400000
PMAP_STACK=0x410000
SPTM_ARGS=0xfffffff0270a5018

@functools.lru_cache(maxsize=1)
def target_image():
    image=Image(TARGET)
    fixups=format8_members(image)
    # Immutable index shared by recipient-local views; PAC and overlays
    # remain local. Four million identical index entries per fork would
    # needlessly exhaust the accepted 2GiB lab limit.
    index={address+j:address for address in fixups for j in range(8)}
    return image,fixups,index

def load_source():
    with gzip.open(INPUT,'rt')as stream:return json.load(stream)

def restore_vfs(data=None):
    if data is None:data=load_source()
    state=restore(data);b,a,f=state;source,fixups,index=target_image()
    image=ns['StrictImage'](source.data,source.members['com.apple.kernel']['header'],{},a.pac)
    image.fixups=fixups;image.fixup_bytes=index
    for member in('com.apple.filesystems.apfs','com.apple.iokit.IOStorageFamily'):
        other=ns['StrictImage'](source.data,source.members[member]['header'],{},a.pac)
        image.segments.extend(s for s in other.segments if s not in image.segments)
    image.overlay=dict(b.image.overlay);b.image=image
    return state

def save_vfs(name,state,**extra):
    b,a,f=state;data=load_source()
    data.update(frame=regs(f),memory={hex(k):bytes(v).hex()for k,v in b.regions.items()},
        image_overlay={hex(k):v for k,v in b.image.overlay.items()},uninitialized=sorted(b.uninitialized),
        software_pac_tokens=[list(k)+[v]for k,v in a.pac.tokens.items()],architecture_registers=a.registers,
        stop=dict(pc=hex(f.pc),error=f.error,detail=hex(f.detail)),
        zone_submap_source_checkpoint=str(INPUT),target_image=str(TARGET),
        zone_submap_scope='NEW_RECONSTRUCTION; explicit component prerequisite forks',
        preserved_permanent_expander_frame=load_source()['frame'],
        old_wakeup_returned=False,zone_submap_initializer_returned=False,**extra)
    path=OUT/(name+'.json.gz')
    with gzip.open(path,'wt')as stream:json.dump(data,stream,separators=(',',':'))
    return str(path)

def caller_entry():
    state=restore_vfs();b,a,f=state;source=load_source()
    assert f.pc==B+0x802dc30 and val(b,THREAD+0x1a8,4)==4
    assert val(b,B+0xac68db8,4)==1 and val(b,B+0xac68dc0)==B+0x79d3b40
    restore_frame(f,source['paused_submap_constructor_frame']);f.pc=B+0x8732308
    return state

def kernel_map_entry():
    b,a,f=state=restore_vfs()
    b.declare(INIT_STACK,bytes(0x10000))
    f.pc=B+0x8733e94;f.sp=INIT_STACK+0xf000
    f.x[0]=f.x[1]=0;f.x[30]=RETURN
    return state

def pmap_entry():
    b,a,f=state=restore_vfs()
    assert val(b,SPTM_ARGS+0x108)==0x800024000
    missing=B+0xab9bfb0
    assert not any(missing+j in b.image.overlay for j in range(8))
    assert b.locate(missing,8)[0]is None
    b.uninitialized.update(range(missing,missing+8))
    b.declare(PMAP_STACK,bytes(0x10000))
    f.pc=B+0x814f6f8;f.sp=PMAP_STACK+0xf000;f.x[21]=SPTM_ARGS
    return state

def compare_vfs(label,n,o,end):
    nb,na,nf=n;ob,oa,of=o;ni=len(nb.log);oi=len(ob.log)
    old=ns['Original'](ob,oa,of,code)
    native=run(nb,na,nf,end,artifact_root=P,run_root=OUT)
    # Save unique current result before the independently interpreted words.
    checkpoint=save_vfs(label,n)
    original=old.run({end},limit=1000000)
    assert regs(nf)==regs(of),('Frame',native,original)
    assert(nf.error,nf.detail)==(of.error,of.detail),('stop',native,original)
    assert nb.regions==ob.regions and nb.image.overlay==ob.image.overlay,'RAM'
    assert nb.uninitialized==ob.uninitialized,'defined bytes'
    ne=[r for r in nb.log[ni:]if r[0]in('r','w')]
    oe=[r for r in ob.log[oi:]if r[0]in('r','w')]
    assert ne==oe,'ordered IO'
    with gzip.open(OUT/'native-effects.jsonl.gz','at')as stream:
        stream.write(json.dumps(dict(label=label,effects=ne),separators=(',',':'))+'\n')
    return dict(label=label,native=native,original=original,checkpoint=checkpoint,
        original_instructions=old.instruction_counter,full_frame_ram_ordered_io_equal=True,
        last_access=nb.raw_access[-6:])

def persistent_equal(reference,native,stacks=()):
    b,_,_=reference;nb,_,_=native
    for base,region in nb.regions.items():
        if any(lo<=base<hi for lo,hi in stacks):continue
        assert b.regions[base]==region,('C RAM',hex(base),
            [(hex(base+j),x,y)for j,(x,y)in enumerate(zip(b.regions[base],region))if x!=y][:16])
    assert b.image.overlay==nb.image.overlay,('C image',
        [(hex(k),b.image.overlay.get(k),nb.image.overlay.get(k))for k in b.image.overlay.keys()|nb.image.overlay.keys()
         if b.image.overlay.get(k)!=nb.image.overlay.get(k)][:16])
    assert b.uninitialized==nb.uninitialized,'C defined bytes'

def invariants(state):
    b,a,f=state;source=load_source()
    assert val(b,B+0xab61020)==0x3efe20,'permanent expander stays active'
    assert val(b,B+0xab61b60)==0x28fc60,'old zone16 expander stays active'
    assert val(b,THREAD+0x1a8,4)==4
    assert val(b,B+0x79d3b40)==0,'no submap publication'
    return dict(preemption=4,permanent_expander='0x3efe20',zone16_expander='0x28fc60',
        retained_fault_pc=hex(source['frame']['pc']),zone_submaps_0='0x0')
