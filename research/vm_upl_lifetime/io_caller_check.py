"""One continuous context-writer -> swap-put -> map-create boundary case.

Only definition prefixes of previous cases are reused; their checks do not run.
"""
import ast
import pathlib
setup_path=pathlib.Path(__file__).with_name('allocator_check.py')
nodes=[]
for node in ast.parse(setup_path.read_text()).body:
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Tuple) and
        any(isinstance(e,ast.Name) and e.id=='nb' for e in t.elts) for t in node.targets):break
    nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup_path)+':setup-only','exec'))

VNODE,SWF,SWAP_BITMAP,CSEGS=0xb0000,0xb1000,0xb2000,0xb3000
QUEUE=B+0xab5b300
KERNEL_MAP=0x17000 # explicit opaque service argument, not a fabricated map body
BOUNDARY=B+0x80fb0a4

def io_fixture():
    bus,arch,frame=allocator_fixture()
    arch.registers['cntvctss_el0']=100000
    for base,size in ((VNODE,0x300),(SWF,0x100),(SWAP_BITMAP,8),(CSEGS,0x40)):
        bus.declare(base,bytes(size))
    # Live referenced vnode: unlocked mutex, no drain/death/suspend flags.
    put(bus,VNODE,0x22000000,4)
    put(bus,VNODE+0x60,1,4) # v_usecount
    put(bus,VNODE+0x64,2,4) # v_iocount
    put(bus,QUEUE,SWF);put(bus,QUEUE+8,SWF)
    put(bus,SWF,QUEUE);put(bus,SWF+8,QUEUE)
    put(bus,SWF+0x18,VNODE);put(bus,SWF+0x28,SWAP_BITMAP)
    for off,v in ((0x34,8),(0x38,1),(0x3c,1),(0x40,1),(0x44,1)):
        put(bus,SWF+off,v,4)
    put(bus,SWF+0x50,CSEGS);put(bus,SWAP_BITMAP,2,1)
    # One used slot; scan starts at that occupied slot and chooses slot2.
    for off,v in ((0x290,2),(0x294,1),(0x2c4,8),(0x2cc,1),(0x2d0,1),(0x320,1)):
        put(bus,B+0xab5b000+off,v,4)
    put(bus,B+0xab5b318,0x40000)
    # Explicit stop-compaction configuration, not a runtime snapshot.
    put(bus,B+0xaba0da8,0,4)
    put(bus,B+0x7ad2798,KERNEL_MAP)
    return bus,arch,frame

nb,na,nf=io_fixture();ob,oa,of=io_fixture()
original=ns['Original'](ob,oa,of,code)
stop=run(nb,na,nf,RETURN,artifact_root=P,run_root=OUT)
original_stop=original.run([int(nf.pc)],limit=20000)
save('continuous-io-caller',nb,nf)
assert regs(nf)==regs(of),('registers',stop,original_stop)
assert nb.regions==ob.regions,('memory',stop)
assert nb.image.overlay==ob.image.overlay,('image overlay',stop)
assert beats(nb)==beats(ob),('ordered memory beats',stop)
if nf.pc!=BOUNDARY:
    (OUT/'boundary.json').write_text(json.dumps(dict(pc=hex(nf.pc),stop=stop,
        accesses=nb.raw_access[-16:],events=nb.log[-16:]),indent=2))
assert nf.pc==BOUNDARY,(hex(nf.pc),stop,original_stop)
assert value(nb,SWAP_BITMAP,1)==6 and value(nb,SWF+0x38,4)==2
assert value(nb,SWF+0x48,4)==1 and value(nb,CSEGS+16)==CSEG
assert value(nb,B+0xab5b2cc,4)==value(nb,B+0xab5b2d0,4)==2
assert value(nb,SOC+0x20)==0x200080000
assert value(nb,SOC+0x10)==CSEG and value(nb,SOC+0x18)==SWF
assert value(nb,SOC+0xc,4)==0x4000 and value(nb,SOC+4,4)==0
assert value(nb,VNODE+0x64,4)==3 and value(nb,VNODE+0x5b,1)==1
assert value(nb,VNODE+8)==0 and value(nb,B+0xab9a2d0)==0
assert value(nb,THREAD+0x1a8,4)==3
assert na.pac.auth(value(nb,SOC+0x30),0xd507,'ia')==CALLBACK
assert list(nf.x[:8])==[KERNEL_MAP,BUFFER,nf.sp+0x1c,nf.sp+0x30,0,nf.sp+0x2c,nf.sp+0x20,1]
assert value(nb,nf.x[2],4)==0x4000 and value(nb,nf.x[3])==0
assert value(nb,nf.x[5],4)==0 and value(nb,nf.x[6])==0x441

pb,pa,pf=io_fixture()
# Compare the readable producer with the target-produced authenticated
# context fields as its input. This oracle never handles a guest service.
signed=value(nb,SOC+0x30)
model_soc=C.create_string_buffer(bytes(pb.regions[SOC]),0x40)
lib.swapout_context_fields(model_soc,SOC,signed)
pb.regions[SOC][:]=model_soc.raw
MemFn=C.CFUNCTYPE(C.c_int,U,C.c_void_p,C.c_uint)
SvcFn=C.CFUNCTYPE(C.c_int,C.c_uint,C.POINTER(U),C.POINTER(U))
@MemFn
def model_read(a,d,n):
    try:C.memmove(d,pb.read_backing(a,n),n);return 1
    except KeyError:return 0
@MemFn
def model_write(a,s,n):
    try:pb.write_backing(a,C.string_at(s,n));return 1
    except KeyError:return 0
model_calls=[];model_error=[]
@SvcFn
def model_service(which,args,ret):
    try:
        model_calls.append([which,list(args[:6])])
        ret[0]=0
        if which==0: # normalized lck_mtx_lock, serial/uncontended fixture
            assert value(pb,args[0]+8)==0
            put(pb,args[0]+8,value(pb,THREAD+0x4a0,4))
        elif which==1:
            assert value(pb,args[0]+8)==value(pb,THREAD+0x4a0,4)
            put(pb,args[0]+8,0)
        elif which==2:
            # Its seconds result is unused: six spare slots >= highwater1.
            ret[0]=0
        elif which==6: # vnode_getwithref selected no-list-removal branch
            vp=args[0]
            assert value(pb,vp+8)==0 and value(pb,vp+0x58,2)&7==0
            references=(value(pb,vp+0x5b,1)+1)&255
            assert references<25
            assert not(value(pb,vp+0x57,1)&4) or references<6
            put(pb,vp+0x5b,references,1)
            put(pb,vp+0x64,(value(pb,vp+0x64,4)+1)&0xffffffff,4)
        elif which==7:
            assert list(args[:6])==[VNODE,0x80000,BUFFER,1,0,SOC+0x28]
            return 1 # observable I/O service boundary, no success supplied
        else:raise AssertionError(('unexpected readable service',which))
        return 0
    except Exception as e:model_error.append(repr(e));return -2
lib.vm_swap_put_readable.argtypes=[MemFn,MemFn,SvcFn,U,U,C.c_uint32,U,U,C.POINTER(U)]
lib.vm_swap_put_readable.restype=C.c_int
model_result=U(0xdead)
assert lib.vm_swap_put_readable(model_read,model_write,model_service,
    BUFFER,SOC+0x20,0x4000,CSEG,SOC,C.byref(model_result))==1,model_error
assert not model_error and model_result.value==0xdead
for address in (SOC,VNODE,SWF,SWAP_BITMAP,CSEGS,B+0xab5b000,B+0xab9a000):
    assert nb.regions[address]==pb.regions[address],('readable persistent state',hex(address))

report=dict(added_caller_words=504,entry=hex(B+0x80b8d48),pc=hex(nf.pc),
    sp=hex(nf.sp),lr=hex(nf.x[30]),x=[hex(v) for v in nf.x[:8]],
    native_stop=stop,original_stop=original_stop,
    original_registers_simd_memory_overlay_ordered_beats_equal=True,
    readable_producer_state_equal=True,
    readable_services=[c[0] for c in model_calls],
    state=dict(slot=2,bitmap=6,swapfile_used=2,io_count=1,vnode_iocount=3,
        encoded_f_offset=hex(value(nb,SOC+0x20)),preemption_count=3),
    removed_manual_handoff='context writer -> vm_swap_put -> vm_swapfile_io ABI now actual BL/RET; SOC size/c_seg/swf/f_offset produced by target',
    fixture='one explicit READY swapfile, eight slots, slot1 occupied/free_hint1, index1, chunk size256KiB; live referenced vnode; total allocated8/used1, hiwater1, current/configured files1/2; software CNTVCTSS_EL0=100000 and CPU timebase0; kernel_map=0x17000 is an explicit opaque next-service argument',
    boundary='vm_map_create_upl(map, buffer, size*, upl**, NULL, page_count*, flags*, 1), no return supplied; vnode_pageout and post-I/O release handoffs remain')
(OUT/'result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
