"""Resume the new read-only-root pageout error through real swap rollback.

Restore the already proven outstanding caller PAC identity as metadata, not
guest bytes. Accepted earlier pageout/constructor checks are not executed.
"""
from root_alloc import *
import sys
sys.path.insert(0,str(ROOT))
from research.kernelcache_image import format8_members
from types import SimpleNamespace

PANIC=B+0x873166c
PRIOR=ROOT/'runs/apfs-swap-error/swap-error-state.json'
SWAP_MAP=ROOT/'runs/apfs-swap-error'
ROOT_MAP_PCS=set(code)
receipt=json.loads((SWAP_MAP/'source-receipt.json').read_text())
swap_code={int(w[0],16):bytes.fromhex(w[1]) for fn in receipt['functions'] for w in fn['words']}
for pc,word in swap_code.items():
    if pc in code:assert code[pc]==word
code.update(swap_code)


def pending():
    b,a,f=restore('root-mount-pageout')
    assert f.pc==B+0x8500cc4 and f.sp==0x33f90 and f.x[0]==30
    # This identity was independently recovered from the actual BL/PACIBSP
    # producer in apfs-swap-error. The same archived stack token is live here.
    prior=json.loads(PRIOR.read_text())
    rows=[r for r in prior['software_pac_tokens'] if r[0]=='ib' and r[1]==f.sp and r[2]==f.x[30]]
    assert len(rows)==1 and rows[0][3]==B+0x80b773c
    assert val(b,f.sp-8)==f.x[30]
    assert code[B+0x80b7738]==bytes.fromhex('26251194')
    assert code[B+0x8500bd0]==bytes.fromhex('7f2303d5')
    key,modifier,token,pointer=rows[0]
    a.pac.tokens[key,modifier,token]=pointer
    # Rebase the same untouched image pointer already identified in the
    # accepted rollback. Resolve from this image's immutable fixup record.
    source=SimpleNamespace(data=raw,read=lambda address,n:raw[address-(B+0x7004000):address-(B+0x7004000)+n])
    record=format8_members(source)[B+0x79d3a60]
    assert not record['auth'] and val(b,B+0x79d3a60)==record['raw']
    put(b,B+0x79d3a60,record['target'])
    assert record['target']==B+0xac165f0
    f.error=f.detail=0
    return b,a,f


def exercise():
    n=pending();o=pending();b,a,f=n;old=ns['Original'](o[0],o[1],o[2],code)
    engines=[(ROOT_MAP_PCS,ABI.Native(b,a,f,OUT/'map.so')),
             (set(swap_code),ABI.Native(b,a,f,SWAP_MAP/'map.so'))]
    visits=[]
    for _ in range(8):
        engine=next((e for pcs,e in engines if f.pc in pcs),None)
        assert engine is not None,hex(f.pc)
        entry=f.pc;stop=engine.run(PANIC)
        visits.append(dict(entry=hex(entry),pc=hex(f.pc),error=int(f.error),stop=stop))
        if f.pc==PANIC or f.error!=2:break
    original=old.run({int(f.pc)},limit=100000)
    assert regs(f)==regs(o[2]),('Frame',visits,original)
    assert b.regions==o[0].regions and b.image.overlay==o[0].image.overlay
    assert [r for r in b.log if r[0]in('r','w')]==[r for r in o[0].log if r[0]in('r','w')]
    assert f.pc==PANIC,visits
    assert val(b,0xb2000,1)==2 and val(b,0xb3010)==0
    assert val(b,0xb1048,4)==0 and val(b,0xb1038,4)==1 and val(b,B+0xab5b2cc,4)==1
    assert val(b,VNODE+0x64,4)==2 and val(b,MOUNT+0x10,4)==1
    assert val(b,MOUNT+0x70,4)==0x204081 and val(b,THREAD+0x1a8,4)==4
    dump('root-pageout-swap-rollback-state',*n)
    path=OUT/'root-pageout-swap-rollback-state.json';saved=json.loads(path.read_text())
    source=json.loads((OUT/'root-mount-pageout-state.json').read_text())
    saved.update(pending_constructor=source['pending_constructor'],component_abi=source['component_abi'],
        outstanding_caller_pac_proof=str(PRIOR))
    path.write_text(json.dumps(saved,indent=2)+'\n')
    report=dict(result='PASS',errno=30,errno_name='EROFS',pc=hex(f.pc),visits=visits,original=original,
        full_frame_memory_overlay_ordered_beats_equal=True,preemption=4,mount_reference=1,
        vnode_iocount=2,bitmap=2,file_used=1,global_used=1,
        outstanding_caller_pac_proof=str(PRIOR),previous_checks_reexecuted=False)
    (OUT/'root-pageout-finish-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('result','errno_name','pc','bitmap','vnode_iocount')}))


if __name__=='__main__':exercise()
