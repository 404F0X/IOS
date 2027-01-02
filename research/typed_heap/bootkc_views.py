"""Complete target BootKC fixed declarations; independent C collection/grouping.

The live target parser is separately run against the full kernel section and
stops on its first genuinely missing data-heap lifecycle input.
"""
import argparse,ast,collections,copy,ctypes as C,functools,gzip,json,struct,subprocess,textwrap
from pathlib import Path
import sep_views as v
import sep_views_check as compare
from locate import macho
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
s=v.s;B=v.B
SCRATCH=0x4B0000
class Record(C.Structure):_fields_=[('address',s.U),('flags',C.c_uint32),('size',C.c_uint32),('index',C.c_uint32),('member',C.c_uint32)]
class Inventory(C.Structure):_fields_=[(n,C.c_uint32)for n in('total','fixed_sections','member_count')]
class Item(C.Structure):_fields_=[('address',s.U),('name',C.c_char_p),('signature',C.c_char_p),('flags',C.c_uint32),('size',C.c_uint32),('index',C.c_uint32)]
class Summary(C.Structure):_fields_=[(n,C.c_uint32)for n in('eligible','data','vm','invalid')]+[(n,C.c_uint32*29)for n in('views','unique','extra')]

def collect(raw,outer,image,fixups,library,out):
    cfg=struct.unpack('<29H',bytes(image.raw_byte(B+0x7014838+j)for j in range(58)))
    sections=[];records=[];strings={}
    def string_at(a):
        if a not in strings:
            data=bytearray()
            while len(data)<65536:
                b=image.raw_byte(a+len(data))
                if b==0:break
                data.append(b)
            else:raise ValueError('unterminated target declaration string')
            strings[a]=bytes(data)
        return strings[a]
    for member,e in enumerate(outer['entries']):
        parsed=macho(raw,e['file_offset'])
        for sec in parsed['sections']:
            if(sec['segment'],sec['name'])!=('__DATA_CONST','__kalloc_type'):continue
            assert sec['size']%64==0 and not sec['zero_fill']
            sections.append(dict(member=member,id=e['id'],address=hex(sec['va']),size=sec['size'],count=sec['size']//64,file_offset=sec['file_offset']))
            for offset in range(0,sec['size'],64):
                a=sec['va']+offset;data=raw[sec['file_offset']+offset:sec['file_offset']+offset+64]
                flags,size=struct.unpack_from('<II',data,40)
                assert flags&0x60==0x60 and not flags&0xC000
                category='vm'if flags&16 else'data'if flags&8 else'fixed'
                idx=next((j for j,n in enumerate(cfg)if n>=size),None)if category=='fixed'else None
                assert category!='fixed'or idx is not None
                names={}
                for key,off in[('name',16),('signature',32)]:
                    field=a+off
                    if field in fixups:
                        f=fixups[field];assert not f['auth'];pointer=f['target']
                    else:
                        assert int.from_bytes(data[off:off+8],'little')==0;pointer=0
                    if category=='fixed':assert pointer
                    names[key]=dict(pointer=hex(pointer),value=string_at(pointer).decode('utf8','backslashreplace')if pointer else None,
                        bytes_hex=string_at(pointer).hex()if pointer else None)
                records.append(dict(address=hex(a),member=member,flags=flags,size=size,index=idx,
                    category=category,raw_declaration=data.hex(),**names))
    assert len({r['address']for r in records})==len(records)
    # Independent C walks the actual MH_FILESET/LC_SEGMENT_64 section commands.
    lib=C.CDLL(str(library));lib.bootkc_inventory.argtypes=[C.c_void_p,s.U,C.POINTER(C.c_uint16),C.POINTER(Record),s.U,C.POINTER(Inventory)]
    blob=C.create_string_buffer(raw);rows=(Record*len(records))();stats=Inventory();configuration=(C.c_uint16*29)(*cfg)
    assert lib.bootkc_inventory(blob,len(raw),configuration,rows,len(rows),C.byref(stats))==1
    assert(stats.total,stats.fixed_sections,stats.member_count)==(len(records),len(sections),len(outer['entries']))
    for c,p in zip(rows,records):
        assert(c.address,c.flags,c.size,c.index,c.member)==(int(p['address'],16),p['flags'],p['size'],p['index']if p['index']is not None else 0xFFFFFFFF,p['member'])
    # Public comparator and iterator rules are executable declaration analysis;
    # neither this C nor Python grouping modifies runtime view fields.
    items=(Item*len(records))();keep=[]
    for n,r in enumerate(records):
        name=strings.get(int(r['name']['pointer'],16));signature=strings.get(int(r['signature']['pointer'],16))
        keep.extend([name,signature]);items[n]=Item(int(r['address'],16),name,signature,r['flags'],r['size'],r['index']if r['index']is not None else 0xFFFFFFFF)
    lib.bootkc_groups.argtypes=[C.POINTER(Item),s.U,C.POINTER(Summary)];summary=Summary()
    assert lib.bootkc_groups(items,len(items),C.byref(summary))==1
    def key(r):return(r['index'],strings[int(r['signature']['pointer'],16)],strings[int(r['name']['pointer'],16)])
    eligible=sorted((r for r in records if r['category']=='fixed'),key=key)
    assert[int(items[j].address)for j in range(summary.eligible)]==[int(r['address'],16)for r in eligible]
    counts=collections.Counter(r['category']for r in records)
    assert(summary.eligible,summary.data,summary.vm,summary.invalid)==(counts['fixed'],counts['data'],counts['vm'],0)
    grouping=[]
    for idx in range(29):
        population=[r for r in eligible if r['index']==idx];unique=total=0;prevsig=prevname=None
        for r in population:
            sig=strings[int(r['signature']['pointer'],16)];name=strings[int(r['name']['pointer'],16)]
            if prevsig is None or not sig.startswith(prevsig):unique+=1;total+=1;prevname=name
            elif name!=prevname:total+=1;prevname=name
            prevsig=sig
        assert(summary.views[idx],summary.unique[idx],summary.extra[idx])==(len(population),unique,total-unique)
        grouping.append(dict(index=idx,size=cfg[idx],views=len(population),unique_signatures=unique,extra_types=total-unique))
    manifest=dict(status='PASS',scope='complete immutable fixed declaration inventory and source-rule grouping; not target runtime ingestion',
        fileset_members=len(outer['entries']),fixed_sections=len(sections),fixed_declarations=len(records),categories=dict(counts),
        independent_C_fileset_walk_equal=True,independent_C_public_sort_and_group_rules_equal=True,
        sections=sections,groups=grouping,records=records,eligible_sorted_addresses=[r['address']for r in eligible],
        source='xnu10063.141.1/kalloc.c:955-1008,1118-1145,1175-1272',
        target_runtime_flags_zone_stats_modified=False)
    with gzip.open(out/'declarations.json.gz','wt')as f:json.dump(manifest,f,separators=(',',':'))
    (out/'inventory.json').write_text(json.dumps({k:x for k,x in manifest.items()if k not in('records','sections','eligible_sorted_addresses')},indent=2)+'\n')
    return manifest

def build_prefix(kernel,artifacts,q,out):
    _,_,image,_=v.image_binding(kernel);a,end=B+0x872E674,B+0x872E70C
    data=bytes(image.raw_byte(a+j)for j in range(end-a));cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py';ns=dict(vars(v));tree=ast.parse(lift.read_text())
    exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77';script=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(script))if isinstance(n,ast.For)and isinstance(n.target,ast.Name)
        and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    context=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),cases=[],words=[],unsupported=[],calls=set(),emitted=set())
    exec(compile(textwrap.dedent(ast.get_source_segment(script,loop)),__file__+':R77','exec'),context)
    assert not context['unsupported'],context['unsupported']
    old=q/'sep-typed-views/map';functions=json.loads((old/'source-receipt.json').read_text())['functions']
    functions=functions+[dict(name='fixed_data_view_real_zone_selection',entry=hex(a),end=hex(end),words=context['words'])]
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text((old/'lifted.inc').read_text()+'\n'+'\n'.join(context['cases'])+'\n')
    for name in('map.c','map.h'):(directory/name).write_bytes((old/name).read_bytes())
    source=dict(functions=functions,new_bound_words=len(context['words']),new_input='complete kernel fixed section, first section in full BootKC member order')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n');(directory/'source-receipt.json').write_text(json.dumps(source,indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    return source

def prefix(manifest,source,library,artifacts,q,out):
    abi=s.load_abi(artifacts)
    saved,state=compare.restore(q/'sep-typed-views/dlut-real-stores.json.gz',source,abi)
    assert saved['check']['status']=='PASS'
    # New complete-population method ABI: explicit scratch storage/capacity,
    # not a claimed successful VM allocation. Reuse this Bus's produced DLUT.
    capacity=manifest['fixed_declarations']+1
    v.put(state,v.BUFFER,8,SCRATCH);v.put(state,v.CAPACITY,8,capacity)
    assert int.from_bytes(bytes(state.memory[v.COUNT+j]for j in range(8)),'little')==0
    state.memory.update((SCRATCH+j,0xCC)for j in range(capacity*8))
    for r in manifest['records']:
        a=int(r['address'],16)
        for off,value in((40,r['flags']),(44,r['size'])):
            for j,b in enumerate(value.to_bytes(4,'little')):
                if a+off+j in state.memory:assert state.memory[a+off+j]==b
                else:state.memory[a+off+j]=b
    first=manifest['sections'][0];start=int(first['address'],16);end=start+first['size']
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.x[:6]=[1,start,end,v.COUNT,0,0];frame.x[30]=v.RETURN;frame.pc=v.COPY;frame.sp=v.SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)));reference=copy.deepcopy(state)
    words=[w for f in source['functions']for w in f['words']];code={int(w[0],16):bytes.fromhex(w[1])for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])for w in words if w[2]in('pacibsp','retab')}
    bus=s.Bus(state);arch=s.Architecture(state,sites,v.KEYS)
    machine=abi.Native(bus,arch,frame,out/'map/map.so');machine.run(v.RETURN)
    assert frame.error==1 and frame.pc==B+0x872E698 and bus.required['address']==B+0x7AD5E76
    n=compare.original(initial,code,sites,frame,state)
    failures=[];exceptions=[]
    def protect(fn,result=None):
        try:
            value=fn()
            if result is not None:result[0]=value
            return 1
        except s.NeedInput as ex:failures.append(ex.detail);return 0
        except BaseException as ex:exceptions.append(ex);return 0
    @s.READ
    def read(ctx,pc,a,n,result):return protect(lambda:reference.load(a,n,pc),result)
    @s.WRITE
    def write(ctx,pc,a,n,value):return protect(lambda:reference.store(a,n,value,pc))
    env=v.Environment(None,read,write);lib=C.CDLL(str(library));lib.bootkc_prefix.argtypes=[C.POINTER(v.Environment),s.U,s.U,s.U]
    assert lib.bootkc_prefix(C.byref(env),start,end,v.COUNT)==0
    if exceptions:raise exceptions[0]
    assert failures==[bus.required]
    assert compare.persistent(reference)==compare.persistent(state)and compare.ordered(reference)==compare.ordered(state)
    processed=[r['address']for r in manifest['records']if int.from_bytes(bytes(state.memory[int(r['address'],16)+40+j]for j in range(4)),'little')&0x8000]
    buffered=int.from_bytes(bytes(state.memory[v.COUNT+j]for j in range(8)),'little')
    assert len(processed)==6 and buffered==5
    assert not any(int(r['address'],16)+j in state.memory for r in manifest['records']for j in range(16))
    report=dict(status='PASS',new_original_instructions=n,new_bound_words=source['new_bound_words'],
        input_section=first,total_fixed_declarations=manifest['fixed_declarations'],processed_views=processed,scratch_count=buffered,
        stop=hex(frame.pc),required=bus.required,whole_Frame_RAM_ordered_accesses_equal=True,
        independent_C_persistent_RAM_ordered_accesses_equal=True,DLUT_or_old_five_inputs_reexecuted=False,
        whole_target_collection_completed=False,zone_stats_or_scratch_allocator_completed=False,
        explicit_method_ABI=dict(scratch=hex(SCRATCH),capacity=capacity,source='new full-population caller storage ABI; not runtime VM allocation'))
    s.save(out/'checkpoint.json.gz',frame,state,dict(check=report,initial_frame=s.snapshot(initial[1]),
        LAB='own DLUT Bus; complete BootKC static declarations plus new complete-population scratch ABI',
        software_LAB_keys=saved['software_LAB_keys']))
    (out/'prefix-checks.json').write_text(json.dumps(report,indent=2)+'\n');return report

def run(q,kernel=v.DEFAULT_KERNEL):
    out=q/'bootkc-typed-views';out.mkdir(exist_ok=True);assert not(out/'prefix-checks.json').exists(),'new complete input already saved'
    library=out/'bootkc_views.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),str(Path(__file__).with_suffix('.c'))],check=True)
    raw,outer,image,fixups=v.image_binding(kernel)
    manifest=collect(raw,outer,image,fixups,library,out)
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';source=build_prefix(kernel,artifacts,q,out)
    result=prefix(manifest,source,library,artifacts,q,out)
    print(json.dumps(dict(inventory={k:manifest[k]for k in('fileset_members','fixed_sections','fixed_declarations','categories')},runtime_prefix=result),indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--q',type=Path,required=True)
    p.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);run(**vars(p.parse_args()))
