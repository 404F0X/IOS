"""Increment-II finite caller resources, installed once before any guest run.

Existing parent, context, pool and dead vector are declared lifetime-owned
inputs. Their upstream constructors are unexecuted; new child/UBC/object and
all registration outputs must be produced by guest instructions.
"""
B=0xfffffe0000000000
SOURCE='lifecycle-zone-entry-resources-ii-20261205.md'

def initialize(bus,arch,manifest):
    image=bus.image
    manifest.append(dict(phase='finite lifecycle caller resources become active only after actual registration and constructor-field association/reference slices',source='mount-vfsconf-entry-association-20261205.md#4',debt='complete mount construction and prior boot history unexecuted'))
    def blob(a,data,why):
        data=bytes(data);region,offset=bus.locate(a,len(data))
        if region is not None:region[offset:offset+len(data)]=data
        elif B+0x7000000<=a:image.write(a,data)
        else:bus.declare(a,data)
        origin='apfs-vnode-pagein-integration-20261205.md' if why.startswith('integration section4') else SOURCE
        manifest.append([hex(a),data.hex(),origin+': '+why])
    def put(a,v,n=8,why='declared finite entry field'):blob(a,v.to_bytes(n,'little'),why)
    def fields(base,rows,why):
        for off,v,n in rows:put(base+off,v,n,why)
    def mutex(a):blob(a,bytes.fromhex('00000022000000000000000000000000'),'initialized mutex record')
    def rw(a):blob(a,bytes.fromhex('00000033000000000000420000000000'),'initialized caller APFS RW lock')
    specs=[(180,0x100,0,0x1000000,0x40000,0x7a67140),(181,0x68,0x38,0x2762763,0x44038,0x7a852a8),(182,0x20,0,0x8000000,0x48000,0x79d6500),(183,0x100,0,0x1000000,0x4c000,0x79d68a0)]
    for j,(zid,size,offs,magic,element,slot) in enumerate(specs):
        zone=B+0xab60f40+zid*0xc0;cache=0x520000+j*0x4000;stats=0x530000+j*0x4000
        alloc=0x540010+j*0x100;free=0x541010+j*0x100;element+=B
        fields(zone,[(0,zone,8),(8,stats,8),(0x28,magic,8),(0x30,magic,4),(0x34,size,2),(0x36,offs,2),(0x38,1,2),(0x3a,0x4000//size,2),(0x40,cache,8)],'section1 global zone constructor projection')
        put(B+slot,zone);put(B+0x79d69a8+zid*4,[2,2,0x4002,0x4000][j],4,'section1 security constructor result')
        blob(cache,bytes(0x40),'section1 cache constructor allocation')
        fields(cache,[(0,0x144,4),(4,1,2),(8,alloc,8),(0x10,free,8),(0x28,cache+0x20,8)],'section1 complete cache record')
        blob(stats,bytes(0x20),'section1 independent stats');put(stats,0x100 if j==0 else 0)
        blob(alloc-0x10,bytes(0x50),'section1 allocation magazine');put(alloc,element)
        blob(free-0x10,bytes(0x50),'section1 free magazine excludes parent')
        blob(element,bytes(size),'section1 unused clean allocator element')
        put(0x400000+((element>>14)&0xffffffff)*16,0x1000+zid,2,'section1 sparse header only')
    R=B+0x8c040;parent=B+0x40100;mount=0x214000
    for a,v,n in [(0x2043e0,R,8),(R,0x204000,8),(R+0x18,0x210000,8),(0x210458,0,4),(0x204668,0x10000,4),(0x20c050,0,8),(0xf80400230,0x1003,2),(B+0x79d8850,0x2aaaaab,4),(B+0x79d8854,0x60,4)]:put(a,v,n,'section2 checked RO/context and ordinary process')
    for off,v,n in [(0xaba0e84,0x64,4),(0xab86a20,0x64,4),(0xab86a24,0xc8,4),(0xabed448,1,4),(0xab86a04,0x64,4),(0xab86a18,1,4),(0xab86a1c,2,4),(0xab9a3f0,1,8),(0xab86a28,1,8),(0xab41c3c,1,4),(0xab28000,0x16e3600,4),(0xab28004,0x18,4),(0xab28008,0x7d,4),(0xab2800c,3,4)]:put(B+off,v,n,'section3 default configured policy/parent history/finite24MHz clock')
    for h in (0xab86a38,0xab86a48,0xab86a58,0xab86a68):fields(B+h,[(0,0,8),(8,B+h,8)],'section3 empty queue constructor')
    mutex(parent)
    fields(parent,[(0x10,0,8),(0x18,0xdeadb,8),(0x20,0,8),(0x28,mount+0x40,8),(0x30,0,8),(0x38,parent+0x30,8),(0x54,0,4),(0x58,0x4000,2),(0x60,1,4),(0x64,1,4),(0x70,2,2)],'section3 existing referenced parent VDIR')
    put(parent+0xd8,arch.pac.sign(mount,((parent+0xd8)&0xffffffffffff)|(0xd6ef<<48),'da'),8,'section3 authenticated existing parent mount')
    mutex(mount+0x18)
    for offset in (0x28,0x30):
        bus.reserve_output(mount+offset,8)
        manifest.append([hex(mount+offset),'uninitialized-output:8','mount-vfsconf-entry-association-20261205.md#4 actual81a22a4..22d4 output'])
    fields(mount,[(0x10,1,4),(0x40,parent,8),(0x48,parent+0x20,8),(0x50,0,8),(0x58,mount+0x50,8),(0x60,0,8),(0x68,mount+0x60,8),(0x74,0,4),(0x7c,0,4),(0x8f8,0x220000,8),(0x928,0,1)],'section3 existing mount queue/association')
    put(0x220370,mount);put(0x2203a8,1,4)
    # Resolve all63 slots from actual image-authenticated descriptor pairs.
    def initial(a):return int.from_bytes(image.read(a,8),'little')
    descriptors=[initial(B+0xab30a40+i*8) for i in range(63)]
    assert initial(B+0xab30c38)==0
    slots={p:i for i,p in enumerate(descriptors)};pairs=initial(B+0x7a681d8);values={}
    for j in range(36):
        op=initial(pairs+j*16)
        if not op:break
        if not image.read(op+0x12,1)[0]&1:values[slots[op]]=initial(pairs+j*16+8)
    assert j==35
    default=values[slots[B+0xab37b30]]
    blob(0x246000,b''.join(values.get(i,default).to_bytes(8,'little') for i in range(63)),'section4 existing dead vector; producer8198188 unexecuted')
    put(B+0xab86b70,0x246000)
    fields(0x218000,[(4,0,4),(0x28,0x245000,8),(0x30,7,4),(0x34,0x6c203793,4)],'section5 componentname')
    blob(0x245000,b'r77file\0','section5 existing pool string')
    blob(0x240000,bytes(0x4000),'section5 initialized800bucket table');put(0x243c98,0x244000)
    fields(0x244000,[(0,0,8),(8,0x243c98,8),(0x10,0x245000,8),(0x18,8,4),(0x1c,1,4)],'section5 existing externally referenced pool entry')
    for off,v,n in [(0xabec7d8,0x7ff,8),(0xabec7e0,0x240000,8),(0xabec7e8,1,4),(0xab419d4,0x400,4)]:put(B+off,v,n,'section5 initialized full pool/mutexarray history')
    for i in range(1024):mutex(B+0xab82998+i*16)
    fields(0x216000,[(0x20,0,8),(0x28,1,4),(0x70,0,4),(0x7c,0x800000,4),(0x88,0x8000,2),(0x148,1,2),(0x150,0x227000,8),(0x158,0x228000,8)],'section6 caller inode/xfield reservation')
    fields(0x216000,[(0x74,0,4),(0x98,0,8)],'integration section4 finite ordinary inode flags/policy profile')
    fields(0x220000,[(0xc0,0x229000,8),(0x121,0,1),(0x138,0,8),(0x2170,0,8)],'integration section4 finite volume tracing/policy profile')
    put(0x220125,0,1,'apfs-v2-pagein-entry-prestate-20261205.md section2: typeD/size22e8 a7f5578 real clear; ctor no120 write; optional predicate-false history never enabled bit45; only this byte')
    blob(0x216180,bytes.fromhex('00000033000000000000420000000000'),'apfs-v2-pagein-entry-prestate-20261205.md sections1/4: existing complete rw_init record projection; producer not executed here')
    put(0x216190,0,8,'apfs-v2-pagein-entry-prestate-20261205.md sections1/4: a708e60 explicit zero writer; no ownership history, differs from current thread')
    put(0x229038,0,1,'apfs-v2-pagein-policy-prestate-20261205.md: a7cbec0 explicit zero; create request bit7 clear and no later low-byte feature enable; only this byte')
    put(0x229108,1,4,'integration section4 policy record bit0')
    for address,producer in [(0x2160e0,'a73d010 cached size'),(0x216018,'a742dbc hash prev'),(0x216030,'a742de4 reservation link')]:
        bus.reserve_output(address,8)
        manifest.append([hex(address),'uninitialized-output:8',SOURCE+': '+producer+' destination; reads forbidden before guest store'])
    rw(0x2160a0);rw(0x225000)
    for a,v,n in [(B+0xae14d44,0,4),(B+0xae14d08,1,4),(B+0xae14d00,0x224000,8),(0x224000,0x225000,8),(0x226000,0,8)]:put(a,v,n,'section6 initialized onebucket reservation')
    blob(0x227000,bytes.fromhex('08002800'),'section6 sole type8 descriptor')
    blob(0x228000,(0x8000).to_bytes(8,'little')+bytes(0x20),'section6 declared complete type8 payload')
    blob(0x200000,bytes(0x20),'caller-owned output cells, no vnode/UPL')
    arch.registers['cntvctss_el0']=0x1800000
