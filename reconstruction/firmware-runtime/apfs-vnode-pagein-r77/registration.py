"""READY namespace/allocator resources only; no inherited fixture imports."""
import ast,hashlib,json,pathlib,struct,types
from runtime import Frame,SoftwarePAC,StrictImage
from engine import Bus,Arch,Original,Native
D=pathlib.Path(__file__).resolve().parent
P=D.parents[2];B=0xfffffe0000000000

def create(native=False,relocate=False,lifecycle=False):
    raw=(P/'vm-vfs-upl/evidence/target/kernelcache.macho').read_bytes()
    assert hashlib.sha256(raw).hexdigest()=='6785c2b84d7a3ac536121f90376c5da57e625bf1af9ae3f83bcae7356f52b854'
    path=D.parent/'sep-ap-request-r58/fixups.py'
    nodes=[n for n in ast.parse(path.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='members']
    scope=dict(struct=struct,source=types.SimpleNamespace(data=raw,read=lambda a,n:raw[a-B-0x7004000:a-B-0x7004000+n]))
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(path),'exec'),scope)
    keys={key:hashlib.sha256(('R77 explicit software '+key).encode()).digest() for key in ('ia','ib','da','db')}
    pac=SoftwarePAC(keys);image=StrictImage(raw,0x8000,scope['members'](),pac)
    apfs=StrictImage(raw,0x951720,{},pac)
    image.segments.extend(s for s in apfs.segments if s not in image.segments)
    bus=Bus(image);manifest=[]
    def field(address,value,width,source):
        data=value.to_bytes(width,'little')
        if address>=B:image.write(address,data)
        else:bus.declare(address,data)
        manifest.append([hex(address),data.hex(),source])
    def anonymous(address,size,source):
        bus.declare(address,bytes(size));manifest.append([hex(address),'zero:'+hex(size),source])
    def set_anon(address,value,width):
        data,offset=bus.locate(address,width)
        assert data is not None
        data[offset:offset+width]=value.to_bytes(width,'little')
        manifest.append([hex(address),value.to_bytes(width,'little').hex(),'allocator-entry-resources section2 field inside declared anonymous resource'])
    # Caller-owned stack, not prebuilt kernel objects.
    anonymous(0x100000,0x20000,'declared caller stack')
    for address,value,width in [(0x2041a0,0x20c000,8),(0x2041a8,0,4),(0x2044a0,1,4),(0x204204,0,4),(0x20c000,0,2),(0x20c044,0,1)]:field(address,value,width,'allocator-entry-resources section2')
    # Root-bound narrow increment: ordinary unpromoted thread. Actual
    # thread_create806c7a8 copies template79d3488; +1e8 raw u32=0 at79d3670.
    field(0x2041e8,0,4,'thread_create806c7a8..7b8/template79d3670; Root source binding 2026-12-05')
    specs=[(160,0xc00,0x400,0x155556,0x80400,0x500000,0x50c000,0x518010,0x519010,0x18a0),(170,0x60,0x40,0x2aaaaab,0x84040,0x504000,0x510000,0x518110,0x519110,0x10aa),(171,0x50,0x40,0x3333334,0x88040,0x508000,0x514000,0x518210,0x519210,0x10ab)]
    for zid,size,offs,magic,element,cache,stats,allocmag,freemag,header in specs:
        element+=B
        if relocate:element+=size
        zone=B+0xab60f40+zid*0xc0
        for offset,value,width in [(0,zone,8),(8,stats,8),(0x28,magic,8),(0x30,magic,4),(0x34,size,2),(0x36,offs,2),(0x38,1,2),(0x3a,0x4000//size,2),(0x40,cache,8)]:field(zone+offset,value,width,'allocator-entry-resources section1')
        anonymous(cache,0x40,'defined zone_cache');anonymous(stats,0x20,'defined zone_stats')
        anonymous(allocmag-0x10,0x50,'allocation magazine');anonymous(freemag-0x10,0x50,'free magazine')
        anonymous(element,size,'allocator-owned unused free element')
        for address,value,width in [(cache+4,1,2),(cache+8,allocmag,8),(cache+0x10,freemag,8),(allocmag,element,8),(stats+0x1c,1,4)]:set_anon(address,value,width)
        field(0x400000+((element>>14)&0xffffffff)*16,header,2,'slab header only; remaining14 bytes unavailable')
    for address,value,width in [(B+0x79d3ab0,B+0x40000,8),(B+0x79d3ab8,B+0x90000,8),(B+0x79d3ac0,B+0x8c000,8),(B+0x79d3ac8,B+0x90000,8),(B+0x79d3b18,0x400000,8),(B+0x7aeb638,0x50c000,8),(B+0x7aeb650,146,2),(B+0x7ad9920,B+0xab68ec0,8),(B+0x7ad9928,0x510000,8),(B+0x7ad9960,B+0xab68ec0,8),(B+0x7ad9968,0x510000,8),(B+0x7ad8a20,B+0xab68f80,8),(B+0x7ad8a28,0x514000,8)]:field(address,value,width,'allocator-entry-resources sections2/3')
    for address,value,width in [(B+0xab30518,B+0xab30548,8),(B+0xab30578,B+0xab305a8,8),(B+0xab305d8,0,8),(B+0xab869b8,3,4),(B+0xab869bc,3,4),(B+0xab30c44,24,4)]:field(address,value,width,'vfs-namespace-prestate initialized static3')
    field(B+0xab4d000,0x9a8137c2b506d4ef,8,'explicit stack canary')
    f=Frame();f.pc=B+0x87303b4;f.x[0]=B+0xac6d0f8;f.sp=0x110000;f.x[30]=0x10000
    arch=Arch(pac,{'tpidr_el1':0x204000,'dczva_bytes':64})
    if lifecycle:
        from lifecycle import initialize
        initialize(bus,arch,manifest)
    receipt=json.loads((D/'source-receipt.json').read_text())
    code={int(w[0],16):bytes.fromhex(w[1]) for fn in receipt['functions'] for w in fn['words']}
    engine=Native(bus,arch,f,D/'map.so') if native else Original(bus,arch,f,code)
    return engine,manifest
