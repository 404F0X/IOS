"""One new allocator lifecycle case, reusing setup without old case loops."""
import ast
import pathlib
setup_path=pathlib.Path(__file__).with_name('continue_check.py')
nodes=[]
for node in ast.parse(setup_path.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Tuple) for t in node.targets):
        break # nb,na,nf=...: start of the old executed case
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup_path)+':setup-only','exec'))

ZONE_BASE=B+0xab60f40
HEADER_ZONE=ZONE_BASE+101*0xc0;BITMAP_ZONE=ZONE_BASE+102*0xc0
HCACHE,BCACHE,HSTATS,BSTATS,HSLOTS,BSLOTS,CPU,TABLE=0x94000,0x94100,0x95000,0x95100,0x96000,0x96100,0x97000,0xa0000

def put(bus,address,v,width=8):
    data=int(v).to_bytes(width,'little')
    region,offset=bus.locate(address,width)
    if region is not None:region[offset:offset+width]=data
    else:bus.image.write(address,data)

def allocator_fixture():
    bus,arch,frame=continuation_fixture()
    arch.registers['dczva_bytes']=64 # explicit software architecture input
    # Accepted initial allocator global pages are explicit fixture input;
    # their address-dependent heap/cache/stat resources are rebound below.
    source=P/'vm-vfs-upl/evidence/target/r26-upl-complete/cases/matrix-2-0-0-False/fixture-a2.json'
    initial=json.loads(source.read_text())['regions']
    for base,data in initial.items():
        address=int(base,16)
        if address>=B and address!=B+0x40000 and address not in bus.regions:
            bus.declare(address,bytes.fromhex(data))
    bus.regions[UPL].extend(bytes(0xa0-len(bus.regions[UPL])))
    bus.regions[BITMAP].extend(bytes(0x10-len(bus.regions[BITMAP])))
    for base,size in ((HCACHE,0x200),(HSTATS,0x200),(HSLOTS,0x200),(CPU,0x100),(TABLE,0x400)):
        bus.declare(base,bytes(size))
    put(bus,THREAD+0x1a0,CPU)
    put(bus,B+0x79d3b18,TABLE)
    put(bus,B+0x79d3ab0,0x10000);put(bus,B+0x79d3ab8,0x100000)
    put(bus,TABLE+(UPL>>14)*16,101,2);put(bus,TABLE+(BITMAP>>14)*16,102,2)
    for zone,cache,stats,slots,size in ((HEADER_ZONE,HCACHE,HSTATS,HSLOTS,0xa0),
                                      (BITMAP_ZONE,BCACHE,BSTATS,BSLOTS,0x10)):
        put(bus,zone+0x34,size,2);put(bus,zone+0x36,0,2)
        put(bus,zone+0x30,1,4);put(bus,zone+0x40,cache)
        put(bus,zone+8,stats);put(bus,cache+0x10,slots)
    put(bus,B+0x7aeb180+8,HSTATS)
    put(bus,B+0x7ad5e60,BSTATS)
    put(bus,B+0x79d69a8+101*4,0x100,4);put(bus,B+0x79d69a8+102*4,0x200,4)
    put(bus,B+0x79d67b8,8,2)
    return bus,arch,frame

nb,na,nf=allocator_fixture();ob,oa,of=allocator_fixture()
original=ns['Original'](ob,oa,of,code)
phases=[]
for phase,boundary in [('context-writer',B+0x80b72c0),('upl-publisher',B+0x84fbd4c),
                       ('deallocate-through-bitmap-header-free',RETURN)]:
    if phase=='upl-publisher':
        for f in (nf,of):
            f.pc=B+0x8500c54;f.sp=SP;f.x[29]=SP+0x70
            f.x[0]=0;f.x[19]=0x10000;f.x[20]=0x4000;f.x[21]=0x70000
            f.x[22]=0;f.x[23]=SOC+0x28;f.x[24]=0
    elif phase.startswith('deallocate'):
        for f in (nf,of):f.pc=B+0x80f96a8;f.sp=SP;f.x[0]=UPL;f.x[30]=RETURN
    for f in (nf,of):f.error=f.detail=0
    entry_preserved={j:int(nf.x[j]) for j in range(19,30)}
    stop=run(nb,na,nf,RETURN,artifact_root=P,run_root=OUT)
    raw_boundaries=[boundary] if nf.error!=2 else [int(nf.pc)]
    original_stop=original.run(raw_boundaries,limit=20000)
    save('allocator-'+phase,nb,nf)
    assert regs(nf)==regs(of),(phase,'registers',stop,original_stop)
    assert nb.regions==ob.regions,(phase,'memory')
    assert nb.image.overlay==ob.image.overlay,(phase,'image overlay')
    assert beats(nb)==beats(ob),(phase,'ordered memory beats')
    phases.append(dict(phase=phase,pc=hex(nf.pc),sp=hex(nf.sp),native_stop=stop,
                       original_stop=original_stop,original_registers_memory_beats_equal=True))
    if nf.pc!=boundary:
        (OUT/'boundary.json').write_text(json.dumps(dict(phases=phases,last_access=nb.raw_access[-8:],
                                                       last_events=nb.log[-12:]),indent=2))
        raise AssertionError((phase,hex(nf.pc),stop,original_stop))

assert stop['returned'] and nf.sp==SP
assert all(nf.x[j]==v for j,v in entry_preserved.items())
assert bytes(nb.regions[UPL])==bytes(0xa0)
assert bytes(nb.regions[BITMAP])==bytes(0x10)
assert value(nb,HCACHE+6,2)==value(nb,BCACHE+6,2)==1
assert value(nb,HSLOTS)==UPL and value(nb,BSLOTS)==BITMAP
assert value(nb,HSTATS+8)==0xa0 and value(nb,BSTATS+8)==0x10
assert value(nb,THREAD+0x1a8,4)==3 and value(nb,LOCK)==0
projection_bus,_,_=allocator_fixture()
ReadZone=C.CFUNCTYPE(C.c_int,U,C.c_void_p,C.c_uint)
@ReadZone
def read_zone(a,d,n):
    try:C.memmove(d,projection_bus.read_backing(a,n),n);return 1
    except KeyError:return 0
@ReadZone
def write_zone(a,s,n):
    try:projection_bus.write_backing(a,C.string_at(s,n));return 1
    except KeyError:return 0
lib.small_zone_free_projection.argtypes=[ReadZone,ReadZone,U,U,U,U,C.c_uint32]
lib.small_zone_free_projection.restype=C.c_int
assert lib.small_zone_free_projection(read_zone,write_zone,BITMAP,8,BSTATS,THREAD,2)==0
assert lib.small_zone_free_projection(read_zone,write_zone,UPL,0x98,HSTATS,THREAD,1)==0
for a in (UPL,BITMAP,HCACHE,HSTATS,HSLOTS):
    assert nb.regions[a]==projection_bus.regions[a],('readable allocator projection',hex(a))
report=dict(added_allocator_words=json.loads((OUT/'allocator-reuse.json').read_text())['added_words'],
            phases=phases,returned_to=hex(nf.pc),sp=hex(nf.sp),
            state=dict(header_zeroed_bytes=0xa0,bitmap_zeroed_bytes=0x10,
                       header_magazine_count=1,bitmap_magazine_count=1,
                       header_slot=hex(value(nb,HSLOTS)),bitmap_slot=hex(value(nb,BSLOTS)),
                       header_freed_bytes=value(nb,HSTATS+8),bitmap_freed_bytes=value(nb,BSTATS+8),
                       preemption_count=value(nb,THREAD+0x1a8,4),spin_mutex=value(nb,LOCK)),
            fixture_source=str(P/'vm-vfs-upl/evidence/target/r26-upl-complete/cases/matrix-2-0-0-False/fixture-a2.json'),
            fixture='explicit zone101/102 metadata, heap identities1/2, element sizes160/16, '
                    'empty bounded magazines capacity8, CPU0, DC-ZVA granule64, rebound caches/stats/slots and arena; '
                    'three entry/I/O handoffs remain explicit',
            readable_allocator_projection_equal=True,
            boundary='upl_deallocate completed; no additional callee required in this finite path')
(OUT/'result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
