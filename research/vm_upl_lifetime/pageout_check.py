"""Resume the retained acquisition snapshot; only pageout executes here."""
import ast
import pathlib
setup_path=pathlib.Path(__file__).with_name('acquisition_check.py')
nodes=[]
for node in ast.parse(setup_path.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Tuple) and
        any(isinstance(e,ast.Name) and e.id=='nb' for e in t.elts) for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup_path)+':setup-only','exec'))
import gzip
SNAPSHOT=pathlib.Path(__file__).resolve().parents[2]/'runs/vm-upl-acquisition/continuous-acquisition.json'
REGISTRATION=P/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77/checks/1796476372690973393/native.json.gz'
snapshot=json.loads(SNAPSHOT.read_text())
registered=json.loads(gzip.decompress(REGISTRATION.read_bytes()))
CTX,UBC=0xd0040,0xd1000
VECTOR=B+0x80400
DESC=B+0xab316e8
SLOT=int.from_bytes(bytes(registered['overlay'][hex(DESC+j)] for j in range(4)),'little')
registered_vector=bytes.fromhex(registered['anonymous'][hex(VECTOR)])
identities={t[2]:t for t in registered['tokens']}
operation_token=int.from_bytes(registered_vector[SLOT*8:SLOT*8+8],'little')
OPERATION=identities[operation_token][3]

def resume_fixture():
    # Only initial-resource definitions run; no earlier target instructions.
    bus,arch,frame=acquisition_fixture()
    bus.regions={int(a,16):bytearray.fromhex(d) for a,d in snapshot['memory'].items()}
    # Replay retained successful writes to restore any image overlay as well
    # as the saved final declared regions, without rerunning acquisition.
    for direction,pc,address,data in snapshot['accesses']:
        if direction=='w':bus.write_backing(address,bytes.fromhex(data))
    r=snapshot['frame']
    for j,v in enumerate(r['x']):frame.x[j]=v
    for j,v in enumerate(r['q']):frame.q[j][:]=bytes.fromhex(v)
    frame.sp=r['sp'];frame.pc=r['pc'];frame.nzcv=r['nzcv'];frame.error=frame.detail=0
    assert frame.pc==B+0x84fbd4c
    # Restore retained software-profile metadata for outstanding caller frames
    # and SOC callback, without executing their already accepted instructions.
    arch.pac.sign(CALLBACK,0xd507,'ia')
    arch.pac.sign(B+0x80b8d80,0x34000,'ib')
    arch.pac.sign(B+0x80b773c,0x33fa0,'ib')
    arch.registers['cntvctss_el0']=100024 # accepted caller's one prior read
    # Newly required legal vnode/context input, distinct from produced UPL.
    bus.declare(CTX,bytes(0x60));bus.declare(UBC,bytes(0x100))
    put(bus,THREAD+0x3e0,CTX);put(bus,CTX,THREAD)
    put(bus,B+0x79d3ac0,0xd0000);put(bus,B+0x79d3ac8,0xd4000)
    put(bus,B+0x79d8850,0x2aaaaab,4)
    put(bus,TABLE+(CTX>>14)*16,0x1003,2)
    put(bus,VNODE+0x70,1,2) # VREG
    modifier=((VNODE+0x78)&0xffffffffffff)|(0x22de<<48)
    put(bus,VNODE+0x78,arch.pac.sign(UBC,modifier,'da'))
    # Actual target-produced R77 registered vector, software PAC keys rebound.
    vector=bytearray(registered_vector)
    for off in range(0,378*8,8):
        token=int.from_bytes(vector[off:off+8],'little')
        key,mod,_,pointer=identities[token]
        vector[off:off+8]=arch.pac.sign(pointer,mod,key).to_bytes(8,'little')
    bus.declare(VECTOR,vector)
    put(bus,DESC,SLOT,4);put(bus,VNODE+0xd0,VECTOR)
    return bus,arch,frame

nb,na,nf=resume_fixture();ob,oa,of=resume_fixture()
original=ns['Original'](ob,oa,of,code)
stop=run(nb,na,nf,RETURN,artifact_root=P,run_root=OUT)
original_stop=original.run([int(nf.pc)],limit=10000)
save('continued-pageout',nb,nf)
(OUT/'boundary.json').write_text(json.dumps(dict(pc=hex(nf.pc),sp=hex(nf.sp),lr=hex(nf.x[30]),
    x=[hex(x) for x in nf.x],native_stop=stop,original_stop=original_stop,
    last_access=nb.raw_access[-16:],last_events=nb.log[-16:]),indent=2))
assert regs(nf)==regs(of),('registers',stop,original_stop,hex(of.pc))
assert nb.regions==ob.regions,('memory',stop)
assert nb.image.overlay==ob.image.overlay,('overlay',stop)
assert beats(nb)==beats(ob),('ordered memory beats',stop)
assert nf.pc==OPERATION==B+0xa74492c
assert nf.sp==0x33e10 and nf.x[30]==B+0x84fbe6c and nf.x[0]==nf.sp+0x58
assert value(nb,VNODE+0x64,4)==4 and value(nb,VNODE+8)==0
assert value(nb,THREAD+0x1a8,4)==3
assert bytes(nb.regions[UPL])==bytes.fromhex(snapshot['memory'][hex(UPL)])
record=nb.read_backing(nf.x[0],0x40)
expected=struct.pack('<QQQIIQQIIQ',DESC,VNODE,UPL,0,0,0x80000,0x4000,0,0,CTX)
assert record==expected

# Complete public vnode_pageout with explicit primitive boundaries; the FS
# callback observes the target-sized argument block, then stops before return.
class PublicVnode(C.Structure):
    _fields_=[('guest',U),('v_type',C.c_uint32),('v_tag',C.c_uint32),
              ('ubc',C.c_void_p),('mount',C.c_void_p),('file_size',U)]
class PublicUpl(C.Structure):_fields_=[('guest',U),('pages',C.c_void_p)]
SvcFn=C.CFUNCTYPE(C.c_int,C.c_uint,C.POINTER(U),C.POINTER(U))
pb,pa,pf=resume_fixture();model_calls=[];model_errors=[];model_record=[]
@SvcFn
def model_service(which,args,ret):
    try:
        model_calls.append(which)
        if which==0:
            context=value(pb,THREAD+0x3e0)
            assert value(pb,B+0x79d3ac0)<=context<value(pb,B+0x79d3ac8)
            reciprocal=value(pb,B+0x79d8850,4)
            assert (((0x4000-(context&0x3fff))*reciprocal)&0xffffffff)<reciprocal
            assert value(pb,TABLE+(context>>14)*16,2)&0x3ff==3
            assert value(pb,context)==THREAD
            ret[0]=context
        elif which==1:
            assert args[0]==VNODE and value(pb,VNODE+8)==0
            put(pb,VNODE+0x64,value(pb,VNODE+0x64,4)+1,4);ret[0]=0
        elif which==2:
            model_record.append(C.string_at(args[0],args[1]))
            return 1 # exact filesystem operation boundary; no return supplied
        else:raise AssertionError(('unexpected service',which))
        return 0
    except Exception as exc:model_errors.append(repr(exc));return -2
model_vnode=PublicVnode(VNODE,1,0,UBC,None,0)
model_upl=PublicUpl(UPL,None);model_ret=U(0xdead);model_errorp=C.c_int(0x7bad)
lib.vnode_pageout_public_readable.argtypes=[C.POINTER(PublicVnode),C.POINTER(PublicUpl),
    C.c_uint32,U,C.c_uint32,C.c_int,C.POINTER(C.c_int),U,SvcFn,C.POINTER(U)]
lib.vnode_pageout_public_readable.restype=C.c_int
assert lib.vnode_pageout_public_readable(C.byref(model_vnode),C.byref(model_upl),0,
    0x80000,0x4000,0,C.byref(model_errorp),DESC,model_service,C.byref(model_ret))==1,model_errors
assert not model_errors and model_calls==[0,1,2]
assert model_ret.value==0xdead and model_errorp.value==0x7bad
assert model_record==[record]
for a in (VNODE,UPL,THREAD):assert nb.regions[a]==pb.regions[a],('readable state',hex(a))

# Full continuation state includes the software PAC registry and image overlay.
# The profile keys are deterministic fixture keys, never device/user secrets.
(OUT/'pageout-state.json').write_text(json.dumps(dict(frame=regs(nf),
    memory={hex(a):bytes(d).hex() for a,d in nb.regions.items()},
    image_overlay={hex(a):v for a,v in nb.image.overlay.items()},
    software_pac_tokens=[list(k)+[v] for k,v in na.pac.tokens.items()],
    software_profile='explicit lifetime test',architecture_registers=na.registers),indent=2))
public=OUT/'public/bsd/vm/vnode_pager.c'
public_bytes=public.read_bytes()
source_receipt=dict(public_version='10063.141.1',target_version='10063.142.1~1',
    public_path=str(public),sha256=hashlib.sha256(public_bytes).hexdigest(),
    source_definition_line=299,full_public_algorithm_retained_in='pageout_readable.c',
    target_parameters_and_vnop_record='original words at84fbd4c..84fc60c; vnode_if.h ABI')
report=dict(added_pageout_words=597,resumed_snapshot=str(SNAPSHOT),
    entry=hex(B+0x84fbd4c),pc=hex(nf.pc),sp=hex(nf.sp),lr=hex(nf.x[30]),
    native_stop=stop,original_stop=original_stop,
    original_registers_simd_memory_overlay_ordered_beats_equal=True,
    complete_public_readable_default_pager_state_and_vnop_record_equal=True,
    readable_services=model_calls,operation_vector=hex(VECTOR),descriptor=hex(DESC),slot=SLOT,
    argument_pointer=hex(nf.x[0]),argument_bytes=record.hex(),
    argument_fields=dict(descriptor=hex(DESC),vnode=hex(VNODE),upl=hex(UPL),upl_offset=0,
        file_offset='0x80000',size='0x4000',flags=0,context=hex(CTX)),
    produced=dict(vnode_iocount_before=3,vnode_iocount_after=4,vnode_mutex=0,
        preemption=3,upl_preserved=True,checked_context=hex(CTX),authenticated_dispatch=hex(OPERATION)),
    registration_input=dict(path=str(REGISTRATION),producer='accepted R77 target VFS registration output',
        vector_original_token=hex(operation_token),software_pac_key_rebound=True),
    new_inputs='VREG and authenticated UBC-presence pointer; checked RO context0xd0040 (size0x60/offset0x40/zone3), accepted actual APFS registered vector; no APFS vnode-private/fs state declared',
    boundary='actual registered filesystem operation atfffffe000a74492c, before its first instruction; no FS return supplied',
    public_baseline=source_receipt)
(OUT/'result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
