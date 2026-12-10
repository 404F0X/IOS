"""New pointer publishers and CPU allocation consumers on canonical PA storage."""
import argparse,copy,ctypes as C,json,mmap,subprocess,sys,traceback
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm_startup_memory.cpu_stack_check import prepare
from research.sptm_startup_memory.boot_layout import resume
from research.sptm_startup_memory.boot_layout_check import raw_original
from research.sptm_startup_memory.mapped_view import B,BASE_PRODUCER,PUBLISH_ENTRY,PUBLISH_END,PABackedMappedView,MappedViewArch
from research.sptm.owner_pac import authenticate48,qarma
import unicorn
from unicorn import arm64_const as A

def state_json(s):return dict(s,q=[q.hex()for q in s['q']])
def state_read(s):return dict(s,q=[bytes.fromhex(q)for q in s['q']])
def integer(data,off,n=8):return int.from_bytes(data[off:off+n],'little')
def beats(rows):return[(k,pc,a+i,v)for k,pc,a,q in rows for i,v in enumerate(bytes.fromhex(q))]


def source_relations(out,layout_directory):
    """Extract only saved producer/consumer receipts; execute no target code."""
    checks=json.loads((out/'checks.json').read_text());abi=checks['component_abi']
    wanted={B+0x1ae2e8,B+0x27ff8,B+0x2c098,B+0x594e0,B+0x59258,B+0x5bb30}
    sources=[]
    for name in('layout-metadata-root-producer-raw-effects.json','layout-mapping-continuation-raw-effects.json'):
        for kind,pc,address,q in json.loads((layout_directory/name).read_text()):
            if kind=='w'and(address in wanted or B+0xa5a58<=address<B+0xa5a90):
                sources.append(dict(file=str(layout_directory/name),pc=hex(pc),address=hex(address),bytes=q))
    leaf=next(row for row in sources if row['pc']==hex(B+0x881dc)and row['address']==hex(B+0x1ae2e8))
    assert leaf['bytes']=='03461b0008002000'
    actual=[]
    for kind,pc,address,q in json.loads((out/'strict-inventory-raw-effects.json').read_text()):
        if address==B+0x16e2e8 or pc==B+0x87918:
            actual.append(dict(operation=kind,pc=hex(pc),address=hex(address),bytes=q))
    assert actual[0]['bytes']==leaf['bytes']and actual[0]['pc']==hex(B+0x871d8)
    mappings=dict(json.loads((out/'strict-inventory-oracle-mappings.json').read_text()))
    assert mappings[hex(B+0x16c000)]=='0x8001ac000'
    slot_offset=0x16e2e8-0x16c000
    relation=dict(table_physical='0x8001ac000',slot_offset=hex(slot_offset),
        slot_physical=hex(0x8001ac000+slot_offset),pre_mmu_backing_index=hex(0x1ae2e8),
        pre_mmu_linear_address=hex(B+0x1ae2e8),published_region_virtual_slot=hex(B+0x16e2e8),
        initial_pte='0x00200008001b4603',original_leaf_writer=leaf,
        oracle_table_mapping=[hex(B+0x16c000),mappings[hex(B+0x16c000)]],
        old_linear_numeric_va_in_new_view=dict(virtual=hex(B+0x1ac000),physical=mappings[hex(B+0x1ac000)]),
        actual_consumption=actual,source_receipts=sources)
    (out/'source-relations.json').write_text(json.dumps(relation,indent=2)+'\n')
    checkpoint=json.loads((out/'continued.json').read_text())
    checks['source_relations']='source-relations.json'
    checks['return_boundary']=dict(pc=hex(checkpoint['frame']['pc']),sp=hex(checkpoint['frame']['sp']),
        x30=hex(checkpoint['frame']['x'][30]),x29=hex(checkpoint['frame']['x'][29]),
        reason='staged path has no enclosing88770 PAC signer and its saved frame was overwritten by intervening staged calls')
    checks['remaining']='real boot890b0 loader boundary and89384..893c8 TTBR block remain; natural enclosing88770 frame/PAC state is absent'
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    return relation


def original_mapped(physical,stack,initial,abi,kb,ka,words,boundary):
    """Map original virtual pages onto one PA buffer via an independent walk.

    No virtual-byte mirror exists: Unicorn's pointer mappings share canonical
    physical pages.  Region rows enumerate the candidate VA range, but each
    mapped VA's PA is independently obtained from the original page tables.
    """
    physical_buffer=mmap.mmap(-1,len(physical));physical_buffer[:]=physical
    stack_buffer=mmap.mmap(-1,len(stack));stack_buffer[:]=stack
    physical_pointer=C.addressof(C.c_char.from_buffer(physical_buffer))
    stack_pointer=C.addressof(C.c_char.from_buffer(stack_buffer))
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    physbase=abi['physical_base'];root=integer(physical,0x5bb30)&0xfffffffff000;mappings=[]
    def pa_value(pa):
        assert physbase<=pa<=physbase+len(physical)-8
        return integer(physical,pa-physbase)
    def walk(va):
        table=root
        for level in (1,2,3):
            geometry=0xfc80+level*0x38
            shift=integer(physical,geometry+16);mask=integer(physical,geometry+24)
            descriptor=pa_value(table+((va&mask)>>shift)*8)
            if descriptor&3!=3:return None
            table=descriptor&0xfffffffff000
        return (table&~0x3fff)|(va&0x3fff)
    for region in abi['regions']:
        for page in range(region['pages']):
            va=region['virtual']+(page<<14);pa=walk(va)
            if pa is None:continue
            assert pa==region['physical']+(page<<14),('region/page-table disagreement',hex(va),hex(pa))
            u.mem_map_ptr(va,0x4000,unicorn.UC_PROT_ALL,physical_pointer+pa-physbase)
            mappings.append([hex(va),hex(pa)])
    u.mem_map_ptr(abi['lab_stack']['virtual'],len(stack),unicorn.UC_PROT_ALL,stack_pointer)
    def reg(n):return getattr(A,'UC_ARM64_REG_'+n.upper())
    for i,v in enumerate(initial['x']):u.reg_write(reg('x'+str(i)),v)
    for i,v in enumerate(initial['q']):u.reg_write(reg('q'+str(i)),int.from_bytes(v,'little'))
    u.reg_write(reg('sp'),initial['sp']);u.reg_write(reg('nzcv'),initial['nzcv']<<28)
    effects=[];visited=[]
    def instruction(u,pc,size,ctx):
        if pc==boundary:u.emu_stop();return
        word,text=words[pc-B];assert bytes(u.mem_read(pc,4))==word.to_bytes(4,'little')
        visited.append(pc)
        if text=='pacibsp':
            signed=qarma.sign_canonical48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version'])
            u.reg_write(reg('x30'),signed);u.reg_write(reg('pc'),pc+4)
        elif text in('retab','autibsp'):
            target,ok=authenticate48(u.reg_read(reg('x30')),u.reg_read(reg('sp')),
                kb['key_lo'],kb['key_hi'],algorithm=kb['algorithm'],version=kb['version'])
            assert ok
            if text=='autibsp':u.reg_write(reg('x30'),target)
            u.reg_write(reg('pc'),target if text=='retab'else pc+4)
    def memory(u,kind,address,width,value,ctx):
        pc=u.reg_read(reg('pc'))
        data=bytes(u.mem_read(address,width))if kind==unicorn.UC_MEM_READ else(value&((1<<(width*8))-1)).to_bytes(width,'little')
        effects.append(['r'if kind==unicorn.UC_MEM_READ else'w',pc,address,data.hex()])
    u.hook_add(unicorn.UC_HOOK_CODE,instruction)
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    u.emu_start(initial['pc'],0,count=1000000)
    frame=dict(x=[u.reg_read(reg('x'+str(i)))for i in range(31)],
        q=[u.reg_read(reg('q'+str(i))).to_bytes(16,'little')for i in range(32)],
        sp=u.reg_read(reg('sp')),pc=u.reg_read(reg('pc')),nzcv=u.reg_read(reg('nzcv'))>>28)
    assert frame['pc']==boundary,hex(frame['pc'])
    result=(physical_buffer[:],stack_buffer[:],frame,effects,visited,mappings)
    del u;physical_buffer.close();stack_buffer.close();return result


def mapped_phase(p,arch,name,out):
    initial=copy.deepcopy(p.state);before=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data']);first=len(p.domain.events)
    (out/(name+'-entry.physical.bin')).write_bytes(before);(out/(name+'-entry.stack.bin')).write_bytes(stack)
    (out/(name+'-entry.json')).write_text(json.dumps(state_json(initial),indent=2)+'\n')
    try:resume(p.route,p.token,limit=1000000)
    except Exception as exc:
        if not hasattr(exc,'pc')or not hasattr(exc,'why'):raise
        boundary=exc.pc if exc.pc>=B else B+exc.pc;stop=dict(pc=hex(boundary),reason=exc.why)
    else:raise AssertionError('expected actual boundary')
    (out/(name+'-native-stop.json')).write_text(json.dumps(dict(stop=stop,frame=state_json(p.state)),indent=2)+'\n')
    (out/(name+'-continued.physical.bin')).write_bytes(p.backing.data)
    (out/(name+'-continued.stack.bin')).write_bytes(p.backing.storages[0]['data'])
    data,stack_data,frame,effects,visited,mappings=original_mapped(before,stack,initial,p.backing.abi,
        arch.key_b,arch.key_a,arch.code_words,boundary)
    assert {k:p.state[k]for k in frame}==frame,name+' full Frame'
    assert data==bytes(p.backing.data)and stack_data==bytes(p.backing.storages[0]['data']),name+' PA/stack bytes'
    native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    assert beats(native)==beats(effects),name+' ordered bytes'
    (out/(name+'-raw-effects.json')).write_text(json.dumps(effects)+'\n')
    (out/(name+'-oracle-mappings.json')).write_text(json.dumps(mappings)+'\n')
    (out/(name+'-visited.json')).write_text(json.dumps([hex(pc)for pc in visited])+'\n')
    report=dict(name=name,instructions=len(visited),unique_words=len(set(visited)),stop=stop,
        original_full_frame_pa_stack_ordered_bytes_equal=True,
        oracle='Unicorn mem_map_ptr shared PA pages, independently walked original root tables',mapped_pages=len(mappings))
    (out/(name+'-phase.json')).write_text(json.dumps(report,indent=2)+'\n');return report,effects


class CView(C.Structure):
    _fields_=[('physical',C.c_void_p),('physical_size',C.c_uint64),('physical_base',C.c_uint64),('base',C.c_uint64),
        ('lab_stack',C.c_void_p),('lab_stack_base',C.c_uint64),('lab_stack_size',C.c_uint64),
        ('complete_cold_cache',C.c_uint32),('stop_pc',C.c_uint64),('allocations',C.c_uint64),('maintenance_operations',C.c_uint64)]


def readable(out,physical,stack,abi,sparse,expected_publish,expected_strict,expected_final):
    source=Path(__file__).parent;so=out/'mapped_view.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(source/'mapped_view.c'),str(source/'allocator.c')],check=True)
    lib=C.CDLL(str(so));lib.sptm_mapped_publish.argtypes=[C.POINTER(CView),C.c_uint64]
    lib.sptm_mapped_cpu_stacks.argtypes=[C.POINTER(CView),C.c_uint64,C.c_uint32]
    def make(data,cold):
        pa=C.create_string_buffer(data,len(data));st=C.create_string_buffer(stack,len(stack))
        view=CView(C.addressof(pa),len(data),abi['physical_base'],B,C.addressof(st),abi['lab_stack']['virtual'],len(stack),cold,0,0,0)
        return view,pa,st
    view,pa,st=make(physical,0)
    assert lib.sptm_mapped_publish(C.byref(view),sparse)==0 and view.stop_pc==PUBLISH_END
    assert pa.raw==expected_publish
    view.stop_pc=0
    assert lib.sptm_mapped_cpu_stacks(C.byref(view),B+0x9c030,0)==1
    assert view.stop_pc==B+0x86ee0 and pa.raw==expected_strict
    view,pa,st=make(expected_publish,1)
    rc=lib.sptm_mapped_cpu_stacks(C.byref(view),B+0x9c030,0)
    (out/'c-continued.physical.bin').write_bytes(pa.raw)
    assert rc==1 and pa.raw==expected_final and view.stop_pc==B+0x89a8c
    return dict(result='PASS',publish_full_pa_equal=True,strict_missing_inventory_pa_equal=True,
        complete_final_pa_equal=True,allocations=view.allocations,maintenance_operations=view.maintenance_operations,
        stop_pc=hex(view.stop_pc),target_replayed=False)


def run(a,out):
    p,old,saved=prepare(a);caller=copy.deepcopy(p.state);flat_before=bytes(p.backing.data)
    layout=json.loads(a.layout_checkpoint.read_text());layout_frame=state_read(layout['frame'])
    # Independent component entry: register values with missing loader values
    # are not fabricated. The only clobbered base is produced by actual890c4.
    p.state.clear();p.state.update(layout_frame);p.state['pc']=BASE_PRODUCER
    entry=copy.deepcopy(p.state);first=len(p.domain.events)
    resume(p.route,p.token,boundary=BASE_PRODUCER+4,limit=2)
    assert p.state['x'][20]==B+0x59000
    p.state['pc']=PUBLISH_ENTRY;resume(p.route,p.token,boundary=PUBLISH_END,limit=500)
    original,frame,effects,visited,auth=raw_original(flat_before,dict(entry,pc=BASE_PRODUCER),old.key_b,old.key_a,
        old.code_words,BASE_PRODUCER+4)
    assert original==flat_before
    # The two discontiguous producer blocks are explicitly staged, with no
    # execution of missing loader/TTBR operations between them.
    base_frame=frame;pub_initial=copy.deepcopy(base_frame);pub_initial['pc']=PUBLISH_ENTRY
    original,frame,pub_effects,pub_visited,_=raw_original(flat_before,pub_initial,old.key_b,old.key_a,old.code_words,PUBLISH_END)
    assert {k:p.state[k]for k in frame}==frame and original==bytes(p.backing.data)
    native=[['w'if e['kind']=='write'else'r',e['pc'],e['address'],e['value']]
        for e in p.domain.events[first:]if e['kind']in('read','write','completed-acquire')and e['pc']!=e['address']]
    assert beats(native)==beats(pub_effects)
    (out/'publisher-raw-effects.json').write_text(json.dumps(pub_effects)+'\n')
    (out/'publisher-entry.json').write_text(json.dumps(state_json(pub_initial),indent=2)+'\n')
    published=bytes(p.backing.data);physbase=integer(published,0x5bb40);physical_size=0x400000
    regions=[]
    for i in range(integer(published,0xa5a58,4)):
        row=0xa5a60+i*24;regions.append(dict(physical=integer(published,row),virtual=integer(published,row+8),pages=integer(published,row+16,4)))
    abi=dict(complete=True,semantics='component-regional-PA-storage',provenance='LAB-stage-after-actual-alias-pointer-publishers',
        physical_base=physbase,physical_size=physical_size,regions=regions,
        source_physical_index='saved pre-MMU linear backing offset=PA-physBase; no old VA identity fallback',
        ttbr_transition_executed=False,real_boot_boundary='890b0 missing SPTM-ro',
        omitted_architecture_block=['89384..893c8 barriers/TTBR/TLBI'],
        lab_stack=dict(virtual=B+0x3d0000,size=0x10000,provenance='LAB-caller-stack',independent_storage=True),
        pointer_writers=dict(dense='89428',sparse='89488'),
        access_semantics='stateless region address storage; original page tables independently checked by oracle; no hardware access-permission model')
    stack=bytearray(published[0x3d0000:0x3e0000])
    backing=PABackedMappedView(published[:physical_size],abi,[dict(name='caller-stack',virtual=B+0x3d0000,
        data=stack,provenance='LAB-caller-stack')])
    p.backing=backing;p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
    p.state.clear();p.state.update(caller)
    arch=MappedViewArch(old.provider,p.bank_arch,p.memory,p.state,key_b=old.key_b,key_a=old.key_a,
        cpu_context=copy.deepcopy(saved['cpu_register_context']),finite=p.finite,pipeline_arch=old.pipeline_arch,
        scope_inventory=old.scope_inventory)
    for name in('local_epoch','window','last_dsb','completed_requests','layout_dmb'):
        setattr(arch,name,copy.deepcopy(getattr(old,name)))
    p.route.a=arch;arch.token=p.token
    (out/'component-abi.json').write_text(json.dumps(abi,indent=2)+'\n')
    (out/'entry.physical.bin').write_bytes(backing.data);(out/'entry.stack.bin').write_bytes(stack)
    strict,_=mapped_phase(p,arch,'strict-inventory',out)
    assert strict['stop']==dict(pc=hex(B+0x86ee0),reason='NEED_NONEMPTY_STARTUP_TLBI_INVALIDATION')
    strict_physical=bytes(backing.data)
    arch.cold_inventory=dict(complete=True,provenance='LAB',semantics='stateless-regional-projection-no-TLB-fills',
        initial_valid_entries=[],outstanding_accesses=[])
    continued,consumer_effects=mapped_phase(p,arch,'explicit-cold-consumer',out)
    c=readable(out,flat_before[:physical_size],bytes(published[0x3d0000:0x3e0000]),abi,layout_frame['x'][22],
        published[:physical_size],strict_physical,bytes(backing.data))
    (out/'continued.physical.bin').write_bytes(backing.data);(out/'continued.stack.bin').write_bytes(stack)
    checkpoint=copy.deepcopy(saved);checkpoint.update(frame=state_json(p.state),
        ram=dict(format='PA-backed component storage',base=hex(physbase),path='continued.physical.bin',size=physical_size),
        separate_storage=[dict(name='caller-stack',virtual=hex(B+0x3d0000),path='continued.stack.bin',size=len(stack),provenance='LAB')],
        mapped_view_abi=abi,cold_inventory=arch.cold_inventory,execution_context=p.context,stack_banks=p.bank_arch.stack_context,
        fetch_token=p.token,finite_context=p.finite.context,finite_entries=p.finite.entries,finite_accesses=p.finite.accesses,
        finite_requests=p.finite.requests,pipeline=arch.pipeline_arch.pipeline,
        maintenance=dict(local_epoch=arch.local_epoch,window=arch.window,last_dsb=arch.last_dsb,
            completed_requests=arch.completed_requests,layout_dmb=arch.layout_dmb,unmap_window=arch.unmap_window),
        mapped_view=dict(source_checkpoint=str(a.checkpoint),layout_checkpoint=str(a.layout_checkpoint),
            publisher_staged=True,ttbr_executed=False,stop=continued['stop']))
    (out/'continued.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    fields=[dict(cpu=i,address=hex(B+0x9c030+i*0xe40),
        **{f'field_{off:x}':hex(backing.integer(B+0x9c030+i*0xe40+off))for off in(0x420,0x428,0x430)})for i in range(10)]
    writes=[dict(pc=hex(pc),address=hex(address),value=hex(int.from_bytes(bytes.fromhex(q),'little')))
        for kind,pc,address,q in consumer_effects if kind=='w'and pc in(B+0x89784,B+0x8985c,B+0x896ec)]
    checks=dict(result='PASS',new_cases=1,source_checkpoint=str(a.checkpoint),old_target_cases_rerun=False,
        publisher=dict(base_producer=hex(BASE_PRODUCER),staged_entry=hex(PUBLISH_ENTRY),end=hex(PUBLISH_END),
            executed_words=1+len(pub_visited),original_full_frame_ram_ordered_bytes_equal=True,
            dense_before=hex(integer(flat_before,0x594e0)),dense_after=hex(integer(published,0x594e0)),
            sparse_after=hex(integer(published,0x594d0))),phases=[strict,continued],c=c,cpu_fields=fields,
        actual_stack_writes=writes,pool2_used_before=integer(flat_before,0x59204,4),pool2_used_after=backing.integer(B+0x59204,4),
        flags_before=hex(integer(flat_before,0xa53f8)),flags_after=hex(backing.integer(B+0xa53f8)),
        finite_requests=len(p.finite.requests),component_abi=abi,
        remaining='real boot still890b0 missing loader properties; no89384..893c8 TTBR transition; enclosing88770 PAC return context must be restored separately')
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    source_relations(out,a.layout_checkpoint.parent)
    print(json.dumps(dict(result='PASS',output=str(out),publisher=checks['publisher'],phases=checks['phases'],c=c,cpu0=fields[0],
        pool2_used=checks['pool2_used_after'],stop=continued['stop'])))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-cpu-caller/20261210T095417.259880Z/continued.json')
    parser.add_argument('--layout-checkpoint',type=Path,default=ROOT/'runs/sptm-boot-layout/20261210T084833.120457Z/continued.json')
    parser.add_argument('--extract-recorded',type=Path)
    a=parser.parse_args()
    if a.extract_recorded:
        relation=source_relations(a.extract_recorded,a.layout_checkpoint.parent)
        print(json.dumps(dict(result='PASS',recorded_only=True,slot_physical=relation['slot_physical'],
            target_executed=False,output=str(a.extract_recorded))));sys.exit(0)
    out=ROOT/'runs/sptm-mapped-view'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ');out.mkdir(parents=True)
    (out/'experiment.json').write_text(json.dumps(dict(
        hypothesis='actual alias-pointer publishers plus a PA-backed component view make the saved real CPU allocation/caller consume the produced page tables',
        expected='correct physical PTE/refcount effects, explicit cold-cache ABI if needed, actual CPU+428 writers, raw shared-PA and C agree',
        reject='VA mirrors/copies, implicit identity storage, fabricated loader or TTBR completion, duplicated flat-RAM oracle'),indent=2)+'\n')
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
