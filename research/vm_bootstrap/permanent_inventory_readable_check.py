"""Independent C against saved new target effects; no target execution."""
from permanent_inventory import *
import subprocess

class VaResult(C.Structure):
    _fields_=[(name,U)for name in('runs','pages','guards','mask','lead','bytes','random_calls','counter')]+[
        ('samples',U*64),('key',C.c_ubyte*32),('value',C.c_ubyte*32)]
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class API(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write)]

def services(state):
    b,a,f=state;writes=[];faults=[];errors=[]
    @Read
    def rd(context,address,dst,n):
        try:
            if any(address+i in b.uninitialized for i in range(n)):
                faults.append((address,n));return 1
            C.memmove(dst,b.read_backing(address,n),n);return 0
        except KeyError:faults.append((address,n));return 1
        except Exception as error:errors.append(repr(error));return -1
    @Write
    def wr(context,address,source,n):
        try:
            value=C.string_at(source,n);b.write_backing(address,value)
            b.uninitialized.difference_update(range(address,address+n))
            writes.extend((address+i,v)for i,v in enumerate(value));return 0
        except Exception as error:errors.append(repr(error));return -1
    return API(None,rd,wr),writes,faults,errors

def inside(address,excluded):return any(lo<=address<hi for lo,hi in excluded)

def persistent_equal(state,target,excluded):
    b,a,f=state;t=target[0]
    assert set(b.regions)==set(t.regions),'region inventory'
    for base,contents in b.regions.items():
        if inside(base,excluded):continue
        assert bytes(contents)==bytes(t.regions[base]),('region',hex(base))
    assert b.image.overlay==t.image.overlay,'image overlay'
    assert b.uninitialized==t.uninitialized,'definedness'

def ordered_equal(writes,label,excluded):
    expected=[]
    with gzip.open(OUT/'native-effects.jsonl.gz','rt')as stream:
        for line in stream:
            row=json.loads(line)
            if row['label']==label:
                expected.extend((effect[2]+i,v)for effect in row['effects']if effect[0]=='w'
                    and not inside(effect[2],excluded)for i,v in enumerate(bytes.fromhex(effect[3])))
    actual=[(address,value)for address,value in writes if not inside(address,excluded)]
    assert actual==expected,('ordered persistent bytes',actual[:20],expected[:20])
    return len(actual)

def exercise():
    path=OUT/'readable-checks.json';assert not path.exists(),'saved independent C checks exist'
    source=pathlib.Path(__file__).with_name('permanent_inventory_readable.c')
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(OUT/'readable.so'),str(source)],check=True)
    lib=C.CDLL(str(OUT/'readable.so'));rows=[]
    for function,argc in(('permanent_constructor',2),('permanent_allocation_head',2),
            ('permanent_metadata_entry',1),('permanent_expander',3)):
        getattr(lib,function).argtypes=[C.POINTER(API)]+[U]*argc
    excluded=[(PRODUCER_STACK,PRODUCER_STACK+0x10000)]

    state,data=load('constructor-input');target,_=load('constructed-permanent-zone')
    api,writes,faults,errors=services(state)
    assert lib.permanent_constructor(C.byref(api),B,THREAD)==0 and not faults and not errors,(faults,errors)
    persistent_equal(state,target,excluded)
    count=ordered_equal(writes,'real-permanent-zone-constructor-call',excluded)
    rows.append(dict(case='actual-constructor',persistent_ram_overlay_definedness_equal=True,
        ordered_persistent_write_bytes_equal=True,write_bytes=count,fields=fields(state[0])))
    del state,target;gc.collect()

    state,data=load('constructed-permanent-zone');target,_=load('permanent-allocation-needs-real-head')
    api,writes,faults,errors=services(state)
    assert lib.permanent_allocation_head(C.byref(api),B,THREAD)==1 and not errors,errors
    assert faults==[(ZONE+0x9c,4)],faults
    stacks=excluded+[(CALLER_STACK,CALLER_STACK+0x10000)]
    persistent_equal(state,target,stacks)
    count=ordered_equal(writes,'actual-permanent-allocation-needs-inventory-producer',stacks)
    rows.append(dict(case='actual-allocation-unknown-head',persistent_ram_overlay_definedness_equal=True,
        ordered_persistent_write_bytes_equal=True,write_bytes=count,missing_address=hex(faults[0][0]),missing_width=4))
    del state,target;gc.collect()

    state,data=metadata_entry();target,_=load('metadata-needs-zone-submap')
    api,writes,faults,errors=services(state)
    assert lib.permanent_metadata_entry(C.byref(api),B)==1 and not errors,errors
    assert faults==[(B+0x79d3b40,8)],faults
    persistent_equal(state,target,excluded)
    count=ordered_equal(writes,'real-zone-metadata-init-needs-produced-submap',excluded)
    rows.append(dict(case='actual-metadata-entry',persistent_ram_overlay_definedness_equal=True,
        ordered_persistent_write_bytes_equal=True,write_bytes=count,missing_address=hex(faults[0][0]),missing_width=8))
    del state,target;gc.collect()

    state,data=load('explicit-expander-input');target,_=load('permanent-expander-random-entry')
    api,writes,faults,errors=services(state);entry_sp=state[2].sp;context=entry_sp-0xe0
    assert lib.permanent_expander(C.byref(api),B,THREAD,entry_sp)==0 and not faults and not errors,(faults,errors)
    persistent_equal(state,target,excluded)
    assert state[0].read_backing(context,24)==target[0].read_backing(context,24),'actual expander context'
    count=ordered_equal(writes,'actual-permanent-expander-to-random-entry',excluded)
    rows.append(dict(case='explicit-expansion-component',persistent_ram_overlay_definedness_equal=True,
        expander_context_24_bytes_equal=True,ordered_persistent_write_bytes_equal=True,write_bytes=count,
        expander=hex(context),fields=fields(state[0])))
    del state,target;gc.collect()

    # First generate had not written persistent DRBG bytes at the relocation
    # fault. The saved resolved input supplies the actual immutable loader view.
    state,data=load('permanent-expander-resolved-crypto-input');target,_=load('permanent-expander-real-vm-boundary')
    api,writes,faults,errors=services(state);result=VaResult();first=U();map_value=U();kma=U()
    lib.permanent_va.argtypes=[C.POINTER(API),U,C.POINTER(VaResult),C.POINTER(U),C.POINTER(U),C.POINTER(U)]
    assert lib.permanent_va(C.byref(api),B,C.byref(result),C.byref(first),C.byref(map_value),C.byref(kma))==1 and not errors,errors
    assert faults==[(10,2)] and map_value.value==0,faults
    persistent_equal(state,target,excluded)
    zone_sp=target[2].sp+0x30
    for offset,value in((0x84,kma.value),(0x94,result.lead),(0x98,result.pages),(0xa0,result.guards),(0xc0,result.runs)):
        assert val(target[0],zone_sp+offset,4)==value,('geometry',hex(offset),value)
    assert target[2].x[26]==result.mask
    geometry=dict(runs=result.runs,pages=result.pages,guards=result.guards,mask=hex(result.mask),
        lead=result.lead,bytes=hex(result.bytes),counter=result.counter,first=hex(first.value),
        subsequent_random_calls=result.random_calls,kma=hex(kma.value))
    rows.append(dict(case='real-DRBG-and-VA-resource-boundary',persistent_ram_overlay_definedness_equal=True,
        independent_hmac_drbg_geometry_equal=True,geometry=geometry,missing_address='0xa',missing_width=2))
    output=dict(result='PASS',original_instructions_reexecuted=0,cases=rows,
        old_checks_reexecuted=False,permanent_pages_supplied=False,
        exclusion='producer compiler stack only; explicit 24-byte expander checked separately; old callee stack excluded for allocation-head projection')
    path.write_text(json.dumps(output,indent=2)+'\n')
    report=json.loads((OUT/'checks.json').read_text())
    report.update(independent_readable_c=str(path),independent_readable_c_result='PASS')
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(output,indent=2))

if __name__=='__main__':exercise()
