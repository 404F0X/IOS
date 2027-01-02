"""Zero-copy, source-bound m1n1@1c6e5d8 SPTM loader layout prefix.

This models descriptor construction, not payload relocation or a boot/MMU
transition.  Guest addresses are supplied by a separate explicit LAB allocator.
The source loader additionally requires runtime RTBuddySeg/preoslog boot blobs;
without those inputs the descriptor stream ends at its first missing blob.
"""
import struct
from pathlib import Path
from .ctrr_range import CTRRRangeArch,B
from .ctrr_range_words import WORDS

PIN='1c6e5d8914628250709350418546f6bdc426f8cd'
SOURCE=f'https://github.com/AsahiLinux/m1n1/blob/{PIN}/proxyclient/m1n1/hv/__init__.py'
ALIGN=0x4000
def align(n):return (n+ALIGN-1)&-ALIGN

def macho(path):
    """Parse commands only; describe prepare_image's sparse virtual image."""
    path=Path(path);size=path.stat().st_size
    with path.open('rb')as f:
        header=f.read(32);magic,_,_,_,count,command_bytes,_,_=struct.unpack('<8I',header)
        if magic!=0xfeedfacf or command_bytes>size-32:raise ValueError('Mach-O header')
        commands=f.read(command_bytes)
    segs={};entry=None;pos=0
    for _ in range(count):
        cmd,n=struct.unpack_from('<II',commands,pos)
        if n<8 or pos+n>len(commands):raise ValueError('Mach-O load-command bounds')
        if cmd==0x19:
            name=commands[pos+8:pos+24].split(b'\0',1)[0].decode()
            va,vs,off,fs=struct.unpack_from('<4Q',commands,pos+24)
            if fs>vs or off>size:raise ValueError('unsupported Mach-O segment geometry')
            segs[name]=dict(vmaddr=va,vmsize=vs,fileoff=off,filesize=fs)
        elif cmd==5:
            flavor,words=struct.unpack_from('<II',commands,pos+8)
            if flavor!=6 or words!=68 or n<288:raise ValueError('ARM_THREAD_STATE64')
            entry=struct.unpack_from('<Q',commands,pos+16+32*8)[0]
        pos+=n
    if pos!=len(commands)or not segs or entry is None:raise ValueError('incomplete Mach-O commands')
    vmin=min(s['vmaddr']for s in segs.values());vmax=max(s['vmaddr']+s['vmsize']for s in segs.values())
    extents=[dict(image_offset=s['vmaddr']-vmin,file_offset=s['fileoff'],
                  length=min(s['filesize'],size-s['fileoff']))for s in segs.values()if s['filesize']]
    return dict(path=str(path),file_size=size,vmin=vmin,image_size=vmax-vmin,entry=entry-vmin,segments=segs,extents=extents)

def image_slice(image,lo,hi):
    """Exact Python slice of pinned prepare_image, without materialization."""
    lo,hi,_=slice(lo,hi).indices(image['image_size']);hi=max(lo,hi)
    ext=[]
    for row in image['extents']:
        a=max(lo,row['image_offset']);z=min(hi,row['image_offset']+row['length'])
        if a<z:ext.append(dict(offset=a-lo,file_offset=row['file_offset']+a-row['image_offset'],length=z-a))
    return dict(length=hi-lo,source=image['path'],image_slice=[lo,hi],extents=ext,
                gaps='zero-fill from MachO.prepare_image',text_patching=False)

def macho_parts(image,kind):
    s=image['segments'];a=lambda n:s[n]['fileoff'];z=lambda n:a(n)+s[n]['filesize']
    if kind=='BootKC':cuts={'ro':(None,a('__DATA_SPTM')),'rs':(a('__DATA_SPTM'),z('__DATA_SPTM')),
        'rx':(a('__TEXT_EXEC'),z('__TEXT_EXEC')),'bx':(a('__TEXT_BOOT_EXEC'),z('__TEXT_BOOT_EXEC')),
        'rw':(a('__PRELINK_INFO'),z('__DATA')),'le':(a('__LINKEDIT'),None)}
    elif kind=='SPTM':cuts={'ro':(None,a('__TEXT_EXEC')),'rx':(a('__TEXT_EXEC'),z('__TEXT_EXEC')),
        'rw':(z('__TEXT_EXEC'),a('__LINKEDIT')),'le':(a('__LINKEDIT'),None)}
    elif kind=='TXM':cuts={'ro':(None,a('__TEXT_EXEC')),'rx':(a('__TEXT_EXEC'),z('__TEXT_EXEC')),
        'bx':(a('__TEXT_BOOT_EXEC'),z('__TEXT_BOOT_EXEC')),'rw':(z('__TEXT_BOOT_EXEC'),a('__LINKEDIT')),
        'le':(a('__LINKEDIT'),None)}
    else:raise ValueError(kind)
    return {kind+'-'+n:image_slice(image,*cut)for n,cut in cuts.items()}

def bundle(path):
    path=Path(path);total=path.stat().st_size
    with path.open('rb')as f:
        h=f.read(0x280);entry,magic,version=struct.unpack_from('<I4x4s2xH',h)
        if magic!=b'DNUB'or entry&0xfc000000!=0x14000000:raise ValueError('ExclaveBundle header')
        parts={n:dict(length=0,source=str(path),extents=[])for n in('CL4-rx','CL4-ro','CL4-rw','CL4-le')}
        if version==3:rows=[(*struct.unpack_from('<QQ',h,0x70),'CL4-rx'),(*struct.unpack_from('<QQ',h,0xe0),'CL4-rw')]
        elif version==4:
            count=struct.unpack_from('<I',h,0x14)[0]
            if count>(total-0x270)//24:raise ValueError('ExclaveBundle table bounds')
            f.seek(0x270);table=f.read(count*24);rows=[]
            for i in range(count):
                off,n,flags,name=struct.unpack_from('<QQI4s',table,i*24)
                if not flags&3:raise ValueError('unsupported ExclaveBundle flags')
                rows.append((off,n,'CL4-rx'if flags&2 else'CL4-rw'))
        else:raise ValueError('unsupported ExclaveBundle version')
        for off,n,name in rows:
            if off>total or n>total-off:raise ValueError('ExclaveBundle region exceeds source')
            p=parts[name];p['extents'].append(dict(offset=p['length'],file_offset=off,length=n));p['length']+=n
    return dict(path=str(path),version=version,file_size=total,entry_instruction=entry),parts

def im4p_payload(path):
    """DER IM4P's fourth element is the uncompressed TrustCache payload."""
    path=Path(path);data=path.read_bytes()
    def tlv(pos):
        tag=data[pos];n=data[pos+1];start=pos+2
        if n&128:
            k=n&127
            if not 1<=k<=8:raise ValueError('DER length')
            n=int.from_bytes(data[start:start+k],'big');start+=k
        if start+n>len(data):raise ValueError('DER bounds')
        return tag,start,n,start+n
    tag,p,n,end=tlv(0)
    if tag!=0x30 or end!=len(data):raise ValueError('IM4P sequence')
    fields=[]
    while p<end:
        t,a,n,p=tlv(p);fields.append((t,a,n))
    if len(fields)<4 or data[fields[0][1]:sum(fields[0][1:])]!=b'IM4P'or fields[3][0]!=4:raise ValueError('IM4P fields')
    _,off,n=fields[3]
    return dict(length=n,source=str(path),extents=[dict(offset=0,file_offset=off,length=n)],format='IM4P uncompressed payload')

ORDER=('TXM-ro','TXM-rx','TXM-bx','TrustCache','BootKC-rx','BootKC-bx','BootKC-ro','BootKC-rs',
       'CL4-rx','CL4-ro','DeviceTree','SPTM-ro','SPTM-rx','SPTM-rw','SPTM-le','CL4-rw','CL4-le',
       'TXM-rw','TXM-le','BootKC-rw','BootKC-le','RTBuddySeg','SEPFW','preoslog','BootArgs')

def layout(artifact,trustcache,dt_capacity,*,guest_base,capacity,physical_base,external=None):
    if any(type(x)is not int or x<0 or x%ALIGN for x in(guest_base,capacity,physical_base,dt_capacity)):
        raise ValueError('explicit aligned LAB allocation ABI')
    if guest_base<physical_base or guest_base+capacity>1<<64 or not capacity:
        raise ValueError('LAB address/slide bounds')
    artifact=Path(artifact);images={n:macho(artifact/path)for n,path in(
        ('BootKC','vm-vfs-upl/evidence/target/kernelcache.macho'),('SPTM','firmware/sptm.t8132.release.im4p.payload'),
        ('TXM','firmware/txm.iphoneos.release.im4p.payload'))}
    parts={};[parts.update(macho_parts(m,n))for n,m in images.items()]
    cl4,clparts=bundle(artifact/'firmware/exclavecore_bundle.t8132.RELEASE.im4p.payload');parts.update(clparts)
    parts['TrustCache']=im4p_payload(trustcache)
    parts['DeviceTree']=dict(length=dt_capacity,source='explicit LAB bootargs.devtree_size rounded to16KB')
    parts['BootArgs']=dict(length=ALIGN,source='pinned load_macos_sptm BootArgs allocation')
    parts.update(external or {})
    rows=[];cursor=guest_base;missing=None
    for name in ORDER:
        if name not in parts:missing=name;break
        p=parts[name];n=p['length']
        if type(n)is not int or not 0<=n<1<<64 or align(n)>guest_base+capacity-cursor:raise ValueError('loader capacity exceeded')
        rows.append(dict(name=name,base=cursor,length=n,allocation=align(n),descriptor=p));cursor+=align(n)
    mm={r['name']:(r['base'],r['length'])for r in rows}
    mm.update(slide=(physical_base,guest_base-physical_base),TXM_entry=(images['TXM']['entry'],0),TXM_virt=(0,0),
        BootKC_entry=(images['BootKC']['entry'],0),BootKC_virt=(0,0),CL4_entry=(0,0),CL4_virt=(0,0),CL4_dummypage=(0,0))
    if all(n in mm for n in('SPTM-ro','SPTM-rx','SPTM-rw','SPTM-le')):
        mm['SPTM-rm']=(mm['SPTM-ro'][0],sum(mm['SPTM-'+n][1]for n in('ro','rx','rw','le')))
    return dict(provenance='LAB',source=SOURCE+'#L1998-L2207',allocation_abi=dict(guest_base=guest_base,
        capacity=capacity,physical_base=physical_base,devtree_capacity=dt_capacity),images=images,bundle=cl4,
        rows=rows,memory_map=mm,used=cursor-guest_base,next_required_input=missing,
        complete=missing is None,boot_executed=False,ttbr_transition_executed=False)

LOADER_ATTRIBUTE_FIELDS=('TXM_entry','TXM_virt','BootKC_entry','BootKC_virt',
                         'CL4_entry','CL4_virt','CL4_dummypage','SPTM_rm')

def loader_property_name(attribute):
    """Pinned ADTNode.__setattr__ spelling, including its escaped underscore."""
    return attribute.replace('_','-').replace('--','_')

def serialize_loader_fields(memory_map):
    """Serialize all load_macos_sptm setattr/attribute assignments as ADT names.

    The descriptor loop uses setattr(entry.name,...); the eight additional
    attribute assignments are listed above.  Keep descriptor values intact.
    """
    result={}
    for attribute,value in memory_map.items():
        name=loader_property_name(attribute)
        if name in result:raise ValueError('duplicate serialized loader property '+name)
        result[name]=value
    return result

def runtime_dt(template,memory_map):
    """Rebuild Apple DT lengths/counts; numeric additions are descriptor outputs."""
    memory_map=serialize_loader_fields(memory_map)
    b=bytes(template);changed=[];node_offsets={}
    def parse(pos,parent):
        count,children=struct.unpack_from('<II',b,pos);pos+=8;props=[]
        for _ in range(count):
            raw=b[pos:pos+32];name=raw.split(b'\0',1)[0].decode();n=struct.unpack_from('<I',b,pos+32)[0]
            size=n&0x7fffffff
            if pos+36+size>len(b):raise ValueError('DT property bounds')
            if n!=size:changed.append(pos+32)
            props.append((name,b[pos+36:pos+36+size]));pos=(pos+36+size+3)&~3
        path=parent+'/'+dict(props)['name'].split(b'\0',1)[0].decode();kids=[]
        for _ in range(children):kid,pos=parse(pos,path);kids.append(kid)
        if path.endswith('/chosen/memory-map'):
            props=[(n,v)for n,v in props if not n.startswith('MemoryMapReserved-')and n not in memory_map]
            props.extend((n,struct.pack('<QQ',*v))for n,v in memory_map.items())
        return (path,props,kids),pos
    tree,end=parse(0,'')
    if end!=len(b):raise ValueError('DT trailing input')
    out=bytearray()
    def emit(node):
        path,props,kids=node;node_offsets[path]=len(out);out.extend(struct.pack('<II',len(props),len(kids)))
        for n,v in props:
            name=n.encode()
            if len(name)>31:raise ValueError('DT property name too long')
            out.extend(name.ljust(32,b'\0')+struct.pack('<I',len(v))+v);out.extend(bytes(-len(out)%4))
        for kid in kids:emit(kid)
    emit(tree);return bytes(out),node_offsets,changed

class LoaderLayoutArch(CTRRRangeArch):
    """Finish76524's real cold-cache maintenance at its actual PCs."""
    def __init__(self,*args,**kw):
        super().__init__(*args,**kw);self.loader_maintenance=dict(isb=0,request=None,dsb=None)
        self.component_boundaries=set()
    def admit_compiled_fetch(self,pc,token,state):
        if pc in self.component_boundaries:self._stop(pc,'LOADER_LAYOUT_COMPONENT_BOUNDARY')
        return super().admit_compiled_fetch(pc,token,state)
    def standard_tlbi(self,pc,word):
        if pc!=B+0x76720:return super().standard_tlbi(pc,word)
        self._bound(pc);f=self.finite;c=f.context;q=self.loader_maintenance
        if(self.code_words[pc-B]!=(word,'tlbi vmalle1')or q['request']is not None or q['isb']!=1 or
            f.memory is not self.memory or f.state is not self.state or self.pipeline_arch.nxs.tlbi is not f):
            self._stop(pc,'NEED_BOUND_LOADER_RANGE_VMALLE1')
        with self.memory.domain.serial_section():
            ids=f._validate()
            if(any(e['valid']for e in f.entries)or any(not a['complete']for a in f.accesses)or
                any(r['status']!='completed'for r in f.requests)or self.control_context['tlbi_force_broadcast']is not False):
                self._stop(pc,'NEED_COLD_COMPLETE_LOADER_RANGE_CACHE_ABI')
            match=lambda e:e['pe']==c['issuer_pe']and e['stage']==1 and all(e[k]==c[k]for k in('vmid','regime','security'))
            old=[a for a in f.accesses if match(ids[a['entry']])];xs0=[a for a in old if a['xs']==0]
            r=dict(id=len(f.requests)+1,pc=pc,word=word,operation='VMALLE1',invalidated=[],asid=None,asid_scope='all',va=None,
                ttl=None,granule=c['granule'],old_xs0_accesses=[a['id']for a in xs0],old_access_bindings={a['id']:a['entry']for a in xs0},
                old_all_accesses=[a['id']for a in old],old_accesses_complete=True,status='completed',xs1_policy='standard-all-XS',
                scope='issuer-PE-only',issuer_pe=c['issuer_pe'],following_dsb='actual76724 DSB NSHnXS; all old accesses complete',
                component_abi='same explicit cold PA-backed component')
            f.requests.append(r);q['request']=r['id'];self.window=True
            self.memory.domain._record(self.memory.actor,'loader-range-tlbi',pc,None,0,word=word,request_id=r['id']);return r
    def barrier_at(self,pc,name):
        sites={B+0x7671c:'isb',B+0x76724:'dsb nshnxs',B+0x76728:'isb'}
        if pc not in sites:return super().barrier_at(pc,name)
        self._bound(pc);q=self.loader_maintenance
        if(name!=sites[pc]or self.memory.pending or self.memory.unresolved or self.pending_rmw or
            any(r['status']!='completed'for r in self.finite.requests)or len(self.ctrr_registers)!=12 or
            self.ctrr_context!=dict(complete=True,provenance='LAB',semantics='pinned-m1n1-shadow-mask-low12',hardware_protection=False)):
            self._stop(pc,'NEED_COMPLETE_LOADER_RANGE_MAINTENANCE_SCOPE')
        with self.memory.domain.serial_section():
            if pc==B+0x7671c:
                if q!=dict(isb=0,request=None,dsb=None):self._stop(pc,'NEED_FIRST_LOADER_RANGE_ISB')
            elif pc==B+0x76724:
                if q['request']is None:self._stop(pc,'NEED_LOADER_RANGE_TLBI_BEFORE_DSB')
                q['dsb']=q['request'];self.window=False
            elif pc==B+0x76728:
                if q['request']is None or q['dsb']!=q['request']:self._stop(pc,'NEED_LOADER_RANGE_DSB_BEFORE_ISB')
            if name=='isb':
                q['isb']+=1;self.local_epoch+=1;self.token['epoch']=self.local_epoch
                self.pipeline_arch.pipeline['epoch']=self.local_epoch;self.pipeline_arch.pipeline['prefetched'].clear()
            self.memory.domain._record(self.memory.actor,'loader-range-barrier',pc,None,0,operation=name,epoch=self.local_epoch)
