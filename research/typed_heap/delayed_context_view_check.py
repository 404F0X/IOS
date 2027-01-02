"""One new dw_ctx declaration ingestion; no old typed/UPL scopes replayed."""
import argparse,copy,ctypes as C,gzip,json,subprocess
from pathlib import Path
import sep_views as v
import sep_views_check as old
s=v.s
VIEW=v.B+0x7AD7D60

class Result(C.Structure):
    _fields_=[(k,s.U) for k in ('stop','missing','width','reads','writes','flags','size_and_index','count')]+[
        ('status',C.c_uint),('returned',C.c_uint)]
class Mapper(C.Structure):
    _fields_=[('opaque',C.c_void_p),('read',s.READ),('physical',s.READ),
        ('write',s.WRITE),('action',C.c_void_p)]

def write_json(path,value):
    path.write_text(json.dumps(value,indent=2)+'\n')

def run(q):
    out=q/'delayed-context-view';out.mkdir(exist_ok=True)
    cached=out/'checks.json'
    if cached.exists():
        previous=json.loads(cached.read_text())
        if previous.get('status')=='PASS':
            print(json.dumps(previous,indent=2));return
    root=Path(__file__).resolve().parents[2];p=root.parent/'recovered-artifacts'
    parent=q/'sep-typed-views/dlut-real-stores.json.gz'
    source=json.loads((q/'sep-typed-views/source.json').read_text())
    with gzip.open(q/'bootkc-typed-views/declarations.json.gz','rt') as f:
        declaration=next(r for r in json.load(f)['records'] if int(r['address'],16)==VIEW)
    write_json(out/'experiment.json',dict(
        hypothesis='dw_ctx_zone is a fixed private-accounting typed view; real ingestion writes processed flags and class index, while zone/stats require prior real heap/zone production',
        input='new isolated one-declaration method ABI on saved pre-ingestion DLUT ancestor',
        parent=str(parent),declaration=declaration,
        expected=dict(flags='0x8062',size_and_index='0x0f000208',size_class=576,count=1),
        excluded='no native UPL Bus mutation, zone/statistics success value, old-case execution or foreign RAM transplant'))
    abi=s.load_abi(p);saved,state=old.restore(parent,source,abi)
    state.trace=[]
    raw=bytes.fromhex(declaration['raw_declaration'])
    # Only these two actual compiler fields are inputs to this new parser.
    # The first 16 raw zero bytes are not admitted as live zone/statistics.
    admission=[]
    for off in (0x28,0x2c):
        for j,byte in enumerate(raw[off:off+4]):
            if VIEW+off+j in state.memory:raise ValueError('view already admitted')
            state.memory[VIEW+off+j]=byte
        admission.append(dict(address=hex(VIEW+off),data_hex=raw[off:off+4].hex(),source='target compiler declaration'))
    frame=abi.Frame();frame.x[:]=[0xABCD000000000000+j for j in range(31)]
    frame.x[:6]=[1,VIEW,VIEW+64,v.COUNT,0,0];frame.x[30]=v.RETURN
    frame.pc=v.COPY;frame.sp=v.SP;frame.nzcv=9
    C.memset(C.addressof(frame.q),0xBC,C.sizeof(frame.q))
    metadata=dict(parent_checkpoint=str(parent),LAB='new dw_ctx fixed-declaration component ABI; upstream only',
        admissions=admission,software_LAB_keys=saved['software_LAB_keys'])
    s.save(out/'input.json.gz',frame,state,metadata)
    initial=(copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)))
    words=[w for f in source['functions'] for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1]) for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2])
        for w in words if w[2] in ('pacibsp','retab')}
    write_json(out/'source.json',dict(parent_code_receipt=str(q/'sep-typed-views/source.json'),
        functions=source['functions'],declaration=declaration,admissions=admission,
        executed_entry=hex(v.COPY),zone_assignment=dict(entry=hex(v.ASSIGN),
            zone_store=hex(v.B+0x8026A78),private_stats_call=hex(v.B+0x8026AE4),
            private_stats_store=hex(v.B+0x8026AE8),executed=False)))
    bus=s.Bus(state);arch=s.Architecture(state,sites,v.KEYS)
    machine=abi.Native(bus,arch,frame,q/'sep-typed-views/map/map.so');machine.run(v.RETURN)
    # Save actual original-word execution before either oracle or assertions.
    s.save(out/'target.json.gz',frame,state,dict(**metadata,initial_frame=s.snapshot(initial[1]),
        required=bus.required if frame.error==1 else None))
    reference=copy.deepcopy(initial[0])
    original_count=old.original(initial,code,sites,frame,state)
    write_json(out/'original-checks.json',dict(status='PASS',new_original_instructions=original_count,
        all_Frame_SIMD_RAM_and_ordered_nonstack_accesses_equal=True))
    library=out/'reference.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(library),str(Path(__file__).with_name('delayed_context_view.c')),
        str(Path(__file__).with_name('sep_views.c'))],check=True)
    exceptions=[];needs=[]
    def protect(fn,value=None):
        try:
            result=fn()
            if value is not None:value[0]=result
            return 1
        except s.NeedInput as exc:needs.append(exc.detail);return 0
        except BaseException as exc:exceptions.append(exc);return 0
    @s.READ
    def read(ctx,pc,a,n,value):return protect(lambda:reference.load(a,n,pc),value)
    @s.WRITE
    def write(ctx,pc,a,n,value):return protect(lambda:reference.store(a,n,value,pc))
    env=Mapper(None,read,read,write,None);result=Result();lib=C.CDLL(str(library))
    lib.delayed_context_view_ingest_reference.argtypes=[C.POINTER(Mapper),s.U,s.U,C.POINTER(Result)]
    rc=lib.delayed_context_view_ingest_reference(C.byref(env),v.COUNT,v.RETURN,C.byref(result))
    c_result=dict(status=rc,result={key:getattr(result,key) for key,_ in Result._fields_},
        required=needs,memory=s.blocks(reference.memory),trace=reference.trace)
    with gzip.open(out/'C-result.json.gz','wt') as f:json.dump(c_result,f,separators=(',',':'))
    if exceptions:raise exceptions[0]
    assert frame.pc==v.RETURN and frame.error==0,s.snapshot(frame)
    assert rc==0 and result.returned==1 and not needs,c_result['result']
    assert old.persistent(reference)==old.persistent(state),'all persistent RAM'
    assert old.ordered(reference)==old.ordered(state),'all ordered persistent accesses'
    assert (result.flags,result.size_and_index,result.count)==(0x8062,0x0F000208,1)
    assert not any(VIEW+j in state.memory for j in range(16)),'zone/stats were not produced'
    report=dict(status='PASS',new_inputs=1,new_original_instructions=original_count,
        return_pc=hex(frame.pc),view=hex(VIEW),produced=dict(flags=hex(result.flags),
            size_and_index=hex(result.size_and_index),class_index=15,class_size=576,
            scratch_count=result.count,scratch_entry=hex(VIEW)),
        independent_C_persistent_RAM_and_order_equal=True,raw_Unicorn_Frame_SIMD_RAM_order_equal=True,
        ordered_nonstack_accesses=len(old.ordered(state)),C_reads=result.reads,C_writes=result.writes,
        zone_and_stats='absent: require actual zone construction and private permanent-percpu statistics',
        no_old_scope_reexecuted=True,whole_BootKC_collect_or_startup_completed=False,
        consumer_checkpoint='upl-delayed-queue/UPL-real-queue-through-pressure-return-target.json.gz',
        native_consumer_boundary=dict(pc=hex(v.B+0x808D6B8),address=hex(VIEW),width=8),
        native_upstream_boundary=dict(pc=hex(v.B+0x872E698),address=hex(v.B+0x7AD5E76),width=2,
            checkpoint='bootkc-typed-views/checkpoint.json.gz'))
    s.save(out/'checkpoint.json.gz',frame,state,dict(**metadata,check=report))
    write_json(cached,report);print(json.dumps(report,indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    run(**vars(parser.parse_args()))
