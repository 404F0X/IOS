"""One uninterrupted swap-put -> map acquisition -> resident UPL case."""
import ast
import pathlib
setup_path=pathlib.Path(__file__).with_name('io_caller_check.py')
nodes=[]
for node in ast.parse(setup_path.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Tuple) and
        any(isinstance(e,ast.Name) and e.id=='nb' for e in t.elts) for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup_path)+':setup-only','exec'))

MAP_ENTRY=0xc1000
OBJECT=B+0x40000
PAGE=0xc2000
WORK=0xc4000
WORK_CACHE,WORK_STATS,WORK_SLOTS=0xc5000,0xc6000,0xc7000

def acquisition_fixture():
    bus,arch,frame=io_fixture()
    for base,size in ((KERNEL_MAP,0x100),(MAP_ENTRY,0x100),(OBJECT,0x1000),
                      (PAGE,0x30),(WORK,0x210),(WORK_CACHE,0x100),
                      (WORK_STATS,0x100),(WORK_SLOTS,0x100),(BUFFER,0x4000)):
        bus.declare(base,bytes(size))
    # Explicit legal map/resident object input; all output resources are zero
    # free zone elements, not prepared UPLs or callee results.
    bus.regions[UPL][:]=bytes(len(bus.regions[UPL]))
    bus.regions[BITMAP][:]=bytes(len(bus.regions[BITMAP]))
    put(bus,KERNEL_MAP+0x34,14,2)
    put(bus,KERNEL_MAP+0x38,MAP_ENTRY+0x20)
    put(bus,KERNEL_MAP+0x70,3,4)
    put(bus,MAP_ENTRY+0x10,BUFFER);put(bus,MAP_ENTRY+0x18,BUFFER+0x4000)
    put(bus,MAP_ENTRY+0x38,((OBJECT>>6)&0xffffffff)<<32)
    put(bus,MAP_ENTRY+0x48,0x100,4)
    put(bus,OBJECT,0x80000000,4);put(bus,OBJECT+0x18,0x4000)
    put(bus,OBJECT+0x20,PAGE);put(bus,OBJECT+0x28,7,4)
    put(bus,OBJECT+0x2c,1,4);put(bus,OBJECT+0x70,2,4)
    put(bus,OBJECT+0x7c,0x8000,4)
    put(bus,PAGE+8,(OBJECT>>6)&0xffffffff,4)
    put(bus,PAGE+12,(OBJECT>>6)&0xffffffff,4)
    put(bus,PAGE+0x20,(OBJECT>>6)&0xffffffff,4)
    put(bus,PAGE+0x24,0x20000,4)
    put(bus,B+0x79d68f8,PAGE);put(bus,B+0x79d88e0,PAGE)
    put(bus,B+0xab81af0,PAGE+0x30);put(bus,B+0xab81af8,0x1234,4)
    put(bus,B+0xab35440,32,4)
    put(bus,B+0xab5dbd0,0,4);put(bus,B+0xab5daf0,0,4)
    put(bus,B+0xab5d048,0)
    put(bus,B+0xaba0950,0,4)
    # Real allocator magazine pops select work buffer, UPL and bitmap.
    work_zone=ZONE_BASE+100*0xc0
    put(bus,work_zone+0x34,0x210,2);put(bus,work_zone+0x40,WORK_CACHE)
    put(bus,work_zone+8,WORK_STATS)
    put(bus,WORK_CACHE+0x10,WORK_SLOTS+0x80)
    put(bus,B+0x7ad7d60,work_zone);put(bus,B+0x7ad7d68,WORK_STATS)
    for cache,stats,slots,element in ((WORK_CACHE,WORK_STATS,WORK_SLOTS,WORK),
             (HCACHE,HSTATS,HSLOTS,UPL),(BCACHE,BSTATS,BSLOTS,BITMAP)):
        put(bus,cache+4,1,2);put(bus,cache+8,slots);put(bus,slots,element)
        put(bus,stats+0x1c,1,4)
    put(bus,B+0x7aeb180+0x48,0,4)
    put(bus,B+0x7aeb180+0x20,101-6,2)
    put(bus,B+0x79d6988,0);put(bus,B+0x79d6998,2,1)
    put(bus,B+0x79d699e,0,2)
    put(bus,B+0x7ad5e70,2,1);put(bus,B+0x7ad5e76,102,2)
    put(bus,TABLE+(WORK>>14)*16,100,2);put(bus,work_zone+0x30,1,4)
    put(bus,B+0x79d69a8+100*4,0,4)
    return bus,arch,frame

nb,na,nf=acquisition_fixture();ob,oa,of=acquisition_fixture()
original=ns['Original'](ob,oa,of,code)
stop=run(nb,na,nf,RETURN,artifact_root=P,run_root=OUT)
original_stop=original.run([int(nf.pc)],limit=30000)
save('continuous-acquisition',nb,nf)
(OUT/'boundary.json').write_text(json.dumps(dict(pc=hex(nf.pc),sp=hex(nf.sp),
    x=[hex(x) for x in nf.x],native_stop=stop,original_stop=original_stop,
    last_access=nb.raw_access[-20:],last_events=nb.log[-20:]),indent=2))
assert regs(nf)==regs(of),('registers',stop,original_stop,hex(of.pc))
assert nb.regions==ob.regions,('memory',stop)
assert nb.image.overlay==ob.image.overlay,('overlay',stop)
assert beats(nb)==beats(ob),('ordered memory beats',stop)
assert nf.pc==B+0x84fbd4c,('next boundary',stop)
assert nf.sp==0x33f10 and nf.x[30]==B+0x8500c8c
assert list(nf.x[:6])==[VNODE,UPL,0,0x80000,0x4000,0]
assert value(nb,UPL+0x18,4)==0x10310
assert value(nb,UPL+0x38)==OBJECT and value(nb,UPL+0x20)==0
assert value(nb,UPL+0x28,4)==0x4000
assert value(nb,UPL+0x50)==SOC+0x28
assert value(nb,UPL+0x88)==BITMAP and value(nb,BITMAP)==1
assert value(nb,UPL+0x90,4)==value(nb,UPL+0x58,4)==0x1234
assert value(nb,PAGE+0x2c,4)==1 and value(nb,OBJECT+0x78,4)==1
assert value(nb,KERNEL_MAP+8,4)==0 and value(nb,OBJECT+0x28,4)==7
assert value(nb,HCACHE+4,2)==value(nb,BCACHE+4,2)==0
assert value(nb,WORK_CACHE+4,2)==0 and value(nb,WORK_CACHE+6,2)==1
assert value(nb,WORK_SLOTS+0x80)==WORK
assert nb.regions[WORK]==bytes(0x210)
assert value(nb,THREAD+0x1a8,4)==3
# Independent readable resident acquisition oracle over initial free resources.
pb,pa,pf=acquisition_fixture()
for a,v,n in ((0x33f2c,0x4000,4),(0x33f40,0,8),(0x33f3c,0,4),(0x33f30,0x441,8)):
    put(pb,a,v,n)
class Region(C.Structure):_fields_=[('base',U),('size',U),('data',C.c_void_p)]
model_buffers={b:C.create_string_buffer(bytes(d),len(d)) for b,d in pb.regions.items()}
model_regions=(Region*len(model_buffers))(*[Region(b,len(pb.regions[b]),C.addressof(d)) for b,d in model_buffers.items()])
model_args=(U*8)(KERNEL_MAP,BUFFER,0x33f2c,0x33f40,0,0x33f3c,0x33f30,1)
lib.vm_map_create_upl_resident_readable.argtypes=[C.POINTER(Region),C.c_size_t,C.POINTER(U),U,C.POINTER(U)]
lib.vm_map_create_upl_resident_readable.restype=C.c_int
model_ret=U(0xdead)
model_rc=lib.vm_map_create_upl_resident_readable(model_regions,len(model_regions),model_args,THREAD,C.byref(model_ret))
lib.acquisition_readable_missing.restype=U
assert model_rc==0,('readable boundary',model_rc,hex(lib.acquisition_readable_missing()))
assert model_ret.value==0
for b,d in model_buffers.items():pb.regions[b][:]=d.raw
# The subsequent real vm_swapfile_io publication is separately projected.
model_upl=C.create_string_buffer(bytes(pb.regions[UPL]),len(pb.regions[UPL]))
lib.swapfile_publish_iodone(model_upl,SOC+0x28);pb.regions[UPL][:]=model_upl.raw
compare=[KERNEL_MAP,OBJECT,PAGE,UPL,BITMAP,WORK,WORK_CACHE,WORK_STATS,WORK_SLOTS,
         HCACHE,HSTATS,HSLOTS,B+0xab41000,THREAD,B+0xab5c000]
for b in compare:
    assert nb.regions[b]==pb.regions[b],('readable persistent state',hex(b),
        [(hex(i),x,y) for i,(x,y) in enumerate(zip(nb.regions[b],pb.regions[b])) if x!=y][:16])

# Retained complete public baseline, independently of the newer target layout.
public=pathlib.Path(__file__).resolve().parents[2]/'runs/vm-upl-lifetime/public/osfmk/vm/vm_pageout.c'
public_bytes=public.read_bytes()
assert public_bytes==(P/'vm-vfs-upl/source/d8b80295118ef25ac3a784134bcf95cd8e88109f-vm_pageout.c').read_bytes()
source_text=public_bytes.decode()
concepts=('\nvm_map_create_upl(', '\nvm_object_iopl_request(', 'upl_create(UPL_CREATE_INTERNAL | UPL_CREATE_LITE', 'user_page_list = size ? upl->page_list : NULL;')
public_receipt=dict(version='xnu-10063.141.1',target_version='10063.142.1~1',
    sha256=hashlib.sha256(public_bytes).hexdigest(),path=str(public),
    lines={c.strip():source_text[:source_text.index(c)].count('\n')+(2 if c.startswith('\n') else 1) for c in concepts},
    target_layout_authority='original 21G101 instruction words, not public struct offsets')
(OUT/'public-source.json').write_text(json.dumps(public_receipt,indent=2))
report=dict(added_acquisition_words=json.loads((OUT/'acquisition-reuse.json').read_text())['added_words'],
    entry=hex(B+0x80b8d48),pc=hex(nf.pc),sp=hex(nf.sp),lr=hex(nf.x[30]),
    x=[hex(v) for v in nf.x[:8]],native_stop=stop,original_stop=original_stop,
    original_registers_simd_memory_overlay_ordered_beats_equal=True,
    readable_resident_persistent_state_equal=True,
    actual_sequence=['context writer','vm_swap_put','vnode_getwithref/vnode_getiocount',
        'vm_swapfile_io','vm_map_create_upl','map shared lock/tree lookup',
        'vm_object_iopl_request','work/header/bitmap magazine allocation',
        'resident lookup and busy/page-info/bitmap production',
        'work buffer zero/free','vm_object_deallocate','vm_map_create_upl return',
        'vm_swapfile_io publishes UPL I/O context','vnode_pageout boundary'],
    produced=dict(upl=hex(UPL),flags='0x10310',object=hex(OBJECT),offset=0,size=0x4000,
        lite_bitmap=hex(BITMAP),bitmap=1,physical_page='0x1234',page_info_flags=0,
        highest_page='0x1234',resident_page_busy=1,object_activity=1,
        object_references=7,map_readers=0,map_references=3,upl_references=1,
        io_context=hex(SOC+0x28),returned_upl=hex(value(nb,0x33f40)),returned_flags=value(nb,0x33f30),
        work_allocation_and_free_bytes=0x210,header_zone_bytes=0xa0,bitmap_zone_bytes=0x10,
        work_free_magazine_count=1,header_alloc_magazine_count=0,bitmap_alloc_magazine_count=0),
    fixture='explicit one-entry 16KiB map for buffer0x80000, normal object0xfffffe0000040000, one resident vm_page at0xc2000; three zero free elements in initialized magazines; buffer bytes explicitly resident; map/buffer/zone bootstrap not supplied by callees',
    boundary='vnode_pageout(vnode0xb0000,upl0x50000,0,file_offset0x80000,size0x4000,0); no callee return supplied',
    public_baseline=public_receipt)
(OUT/'result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
