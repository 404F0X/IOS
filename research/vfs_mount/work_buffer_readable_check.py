"""C-only projection of saved new allocator prefix; no original-word rerun."""
from work_buffer import *

def resource():
    path=OUT/'resource-readable-checks.json';assert not path.exists(),'saved resource C comparison exists'
    report=json.loads((OUT/'checks.json').read_text())
    with gzip.open(report['first_name_request']['checkpoint'],'rt')as stream:initial=json.load(stream)
    with gzip.open(report['checkpoint'],'rt')as stream:target=json.load(stream)
    b,a,f=restore(initial);writes=[];unexpected=[];missing=[]
    Read=C.CFUNCTYPE(C.c_int,U,C.c_void_p,U);Write=C.CFUNCTYPE(C.c_int,U,C.c_void_p,U)
    @Read
    def rd(address,dst,n):
        try:
            if any(address+i in b.uninitialized for i in range(n)):missing.append(address);return 1
            C.memmove(dst,b.read_backing(address,n),n);return 0
        except KeyError:missing.append(address);return 1
        except Exception as error:unexpected.append(repr(error));return -1
    @Write
    def wr(address,source,n):
        try:
            value=C.string_at(source,n);b.write_backing(address,value)
            b.uninitialized.difference_update(range(address,address+n))
            writes.extend((address+i,v)for i,v in enumerate(value));return 0
        except Exception as error:unexpected.append(repr(error));return -1
    class Result(C.Structure):_fields_=[(name,U)for name in('pc','address','bytes','preemption','ticket','head')]
    lib=C.CDLL(str(OUT/'readable.so'));lib.work_permanent_resource_prefix.argtypes=[Read,Write]+[U]*5+[C.POINTER(Result)]
    r=Result();args=initial['frame']['x'][:3]
    assert lib.work_permanent_resource_prefix(rd,wr,B,THREAD,*args,C.byref(r))==1 and not unexpected,unexpected
    assert hex(r.pc)==report['endpoint'] and hex(r.address)==report['detail'] and missing==[r.address]
    effects=[]
    with gzip.open(OUT/'native-effects.jsonl.gz','rt')as stream:
        for line in stream:
            row=json.loads(line)
            if row['label']=='real-first-heap-name-allocation-resource':effects.extend(row['effects'])
    expected=[(e[2]+i,v)for e in effects if e[0]=='w'and not CALLER_STACK<=e[2]<CALLER_STACK+0x10000
        for i,v in enumerate(bytes.fromhex(e[3]))]
    assert writes==expected
    for base,contents in b.regions.items():
        if base!=CALLER_STACK:assert bytes(contents)==bytes.fromhex(target['memory'][hex(base)]),hex(base)
    assert b.image.overlay=={int(k,16):v for k,v in target['image_overlay'].items()}
    assert b.uninitialized==set(target['uninitialized'])
    result=dict(result='PASS',original_instructions_reexecuted=0,
        all_persistent_regions_overlay_definedness_equal=True,ordered_persistent_write_bytes_equal=True,
        stop_pc=hex(r.pc),missing_address=hex(r.address),permanent_head=hex(r.head),
        preemption=r.preemption,ticket=hex(r.ticket),requested_bytes=r.bytes,allocation_success_supplied=False)
    path.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))

def exercise():
    path=OUT/'readable-checks.json';assert not path.exists(),'saved C comparison exists'
    report=json.loads((OUT/'checks.json').read_text())
    with gzip.open(report['producer_input'],'rt')as stream:initial=json.load(stream)
    with gzip.open(report['first_name_request']['checkpoint'],'rt')as stream:target=json.load(stream)
    assert int(target['frame']['pc'])==B+0x8085140
    b,a,f=restore(initial);errors=[];writes=[]
    Write=C.CFUNCTYPE(C.c_int,U,C.c_void_p,U)
    @Write
    def wr(address,source,n):
        try:
            value=C.string_at(source,n);b.write_backing(address,value)
            b.uninitialized.difference_update(range(address,address+n))
            writes.extend((address+i,v)for i,v in enumerate(value));return 0
        except Exception as error:errors.append(repr(error));return -1
    lib=C.CDLL(str(OUT/'readable.so'))
    lib.work_allocator_prefix.argtypes=[Write,U,C.c_void_p,C.POINTER(U)]
    name=C.create_string_buffer(32);request=(U*3)()
    assert lib.work_allocator_prefix(wr,B,name,request)==0 and not errors,errors
    effects=[]
    labels={'real-kalloc-startup-to-first-name-allocation','real-formatter-putc-to-first-name-allocation'}
    with gzip.open(OUT/'native-effects.jsonl.gz','rt')as stream:
        for line in stream:
            row=json.loads(line)
            if row['label']in labels:effects.extend(row['effects'])
    expected=[(r[2]+i,v)for r in effects if r[0]=='w'and not CALLER_STACK<=r[2]<CALLER_STACK+0x10000
        for i,v in enumerate(bytes.fromhex(r[3]))]
    assert writes==expected,'ordered global stores'
    for base,contents in b.regions.items():
        if base==CALLER_STACK:continue
        assert bytes(contents)==bytes.fromhex(target['memory'][hex(base)]),hex(base)
    assert b.image.overlay=={int(k,16):v for k,v in target['image_overlay'].items()}
    assert b.uninitialized==set(target['uninitialized'])
    requested=target['frame']['x'][:3]
    assert list(request)==requested and name.value+b'\0'==bytes.fromhex(report['first_name_request']['name'])
    result=dict(result='PASS',original_instructions_reexecuted=0,
        all_persistent_regions_overlay_definedness_equal=True,ordered_persistent_write_bytes_equal=True,
        write_bytes=len(writes),compiler_stack_excluded=hex(CALLER_STACK),
        size_classes=22,first_heap_name=name.value.decode(),actual_request=[hex(v)for v in request],
        allocation_success_supplied=False)
    path.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))

if __name__=='__main__':
    if os.environ.get('WORK_BUFFER_REFERENCE')=='resource':resource()
    else:exercise()
