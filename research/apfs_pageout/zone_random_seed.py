"""New seed component ABIs over the retained real early_random digest.

Loader-owned entropy is explicit input, never a successful loader result.
The real arm_init copy/publisher and PE seed consumer operate on those bytes.
"""
from zone_early_random import *

SEED_SOURCE=pathlib.Path('runs/apfs-zone-early-random/zone-early-random-missing-args-state.json')
seed_saved=json.loads(SEED_SOURCE.read_text())
LAB_ARGS=0x380000
LAB_STACK=0x360000
LAB_ENTROPY=bytes(range(1,65))
LAB_COUNTER=0x123456789abc


def pending():
    state=restore(seed_saved)
    assert state[2].pc==B+0x8701d58
    return state


def lab_publisher(entropy=LAB_ENTROPY):
    if not isinstance(entropy,bytes) or len(entropy)!=64:raise ValueError('explicit64B entropy ABI')
    b,a,f=pending()
    # A new CNTVCTSS operation needs its own finite component input. Earlier
    # timer samples in the inherited allocator experiment are not this nonce.
    a.registers.pop('cntvctss_el0',None)
    for field in (B+0x79d8420,B+0x79d8428):
        assert val(b,field)==fixups[field]['raw']
        b.write_backing(field,b.image.read(field,8))
    field=B+0x79c4000;record=fixups[field]
    assert(record['auth'],record['addrdiv'],record['key'],record['diversity'])==(1,1,0,0)
    put(b,field,a.pac.sign(record['target'],field,'ia'))
    source=bytearray(0x188);source[0x6c:0xb4]=b'randseed'+entropy
    source[0xb8:0xc0]=(72).to_bytes(8,'little')
    b.declare(LAB_ARGS,source);b.declare(LAB_STACK,bytes(0x10000))
    f.pc=B+0x814f6f8;f.sp=LAB_STACK+0xf000;f.x[21]=LAB_ARGS
    return b,a,f


def retry_seed(state):
    b,a,f=state
    assert f.pc==B+0x814f718 and val(b,B+0x7ad54b0)==B+0x79d8e68
    restore_frame(f,seed_saved['frame'])
    # Retry the actual global load immediately before the faulting load. Its
    # original X8 still names the global page; the cached null X21 is not fixed.
    assert f.x[8]==B+0x7ad5000 and f.x[21]==0
    f.pc=B+0x8701d54
    return state


def counter_abi(state,sample):
    """One explicitly supplied architectural nonce sample, no host clock."""
    import types
    b,a,f=state;old=a.operation
    if f.pc!=B+0x8138544 or sample is None or not 0<=sample<1<<64:
        raise ValueError('pending8138544 and one uint64 LAB counter sample required')
    a.counter_input=dict(scope='component-ABI-experiment',provenance='LAB-counter-ABI',
        pc=hex(B+0x8138544),word='d53be0ca',samples=[sample],consumed=0)
    def operation(self,pc,word,left,right):
        if pc==B+0x8138544 and word==0xd53be0ca:
            if self.counter_input['consumed']:raise KeyError('LAB-counter-ABI exhausted')
            self.counter_input['consumed']+=1;return sample
        return old(pc,word,left,right)
    a.operation=types.MethodType(operation,a)
    return state


def compare(label,n,o,end):
    nb,na,nf=n;ob,oa,of=o
    old=ns['Original'](ob,oa,of,code)
    stop=run(nb,na,nf,end,artifact_root=P,run_root=OUT)
    ost=old.run({int(nf.pc)},limit=1000000)
    native=[v for v in nb.log if v[0]in('r','w')]
    original=[v for v in ob.log if v[0]in('r','w')]
    (OUT/(label+'-native-effects.json')).write_text(json.dumps(native)+'\n')
    (OUT/(label+'-original-effects.json')).write_text(json.dumps(original)+'\n')
    row=dict(label=label,pc=hex(nf.pc),native=stop,original=ost,
        original_instructions=old.instruction_counter,last_access=nb.raw_access[-12:],events=nb.log[-12:])
    (OUT/(label+'-boundary.json')).write_text(json.dumps(row,indent=2)+'\n')
    assert regs(nf)==regs(of),('regs',label,stop,ost,hex(of.pc))
    assert nb.regions==ob.regions,('memory',label)
    assert nb.image.overlay==ob.image.overlay,('overlay',label)
    first=next((j for j,(l,r)in enumerate(zip(native,original))if l!=r),min(len(native),len(original)))
    assert native==original,('beats',label,first,native[max(0,first-1):first+2],original[max(0,first-1):first+2])
    row['registers_simd_memory_overlay_ordered_beats_equal']=True
    return row


def save_seed(name,state,**extra):
    b,a,f=state;dump(name,b,a,f);path=OUT/(name+'.json')
    d=json.loads(path.read_text())
    for k,v in seed_saved.items():
        if k not in d and k not in ('accesses','stop'):d[k]=v
    d.update(source_checkpoint=str(SEED_SOURCE),uninitialized=sorted(b.uninitialized),
        original_missing_seed_frame=seed_saved['frame'],
        stop=dict(pc=hex(f.pc),error=f.error,detail=hex(f.detail)),
        seed_component_abi=dict(scope='component-ABI-experiment',
            caller='explicit arm_init Args-copy slice then original pending PE_get_random_seed',
            entropy=LAB_ENTROPY.hex(),source=hex(LAB_ARGS),source_size=0x188,
            unexecuted_upstream=['SPTM loader seed DT production','enclosing arm_init preflight']),
        counter_component_abi=getattr(a,'counter_input',None),**extra)
    path.write_text(json.dumps(d,indent=2)+'\n');return path
