"""One new running=1 path, through actual spin unlock and UPL destruction.

Existing setup definitions are reused without executing the old case loop.
"""
import ast
import pathlib
source_path = pathlib.Path(__file__).with_name('check.py')
tree = ast.parse(source_path.read_text())
setup = []
for node in tree.body:
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'results' for t in node.targets):
        break
    setup.append(node)
exec(compile(ast.Module(body=setup, type_ignores=[]), str(source_path)+':setup-only', 'exec'))

BITMAP=0x58000
GROUP=B+0xab410d4
lib.spin_unlock_fields.argtypes=[C.c_uint32,C.POINTER(C.c_uint32),C.POINTER(C.c_uint32)]
lib.spin_unlock_fields.restype=C.c_int
lib.upl_destroy_lock_fields.argtypes=[C.c_void_p,C.POINTER(C.c_uint32)]

def continuation_fixture():
    bus, arch, frame = fixture(1)
    # A lock owner is the 28-bit thread identity, excluding mutex state bits.
    # This newly exercised validation rejects the old fixture's high owner bit.
    struct.pack_into('<I',bus.regions[THREAD],0x4a0,0x02345678)
    upl=bus.regions[UPL]
    upl.extend(bytes(8)) # internal UPL plus one actual 8-byte page-info slot
    struct.pack_into('<I',upl,0,0x22000000) # live mutex tag, no turnstile id
    struct.pack_into('<I',upl,0x18,0x110) # UPL_INTERNAL | UPL_LITE
    struct.pack_into('<I',upl,0x28,0x4000) # one 16KiB page
    struct.pack_into('<Q',upl,0x88,BITMAP)
    bus.declare(BITMAP,bytes(8)) # explicitly completed I/O: no pages outstanding
    group_page=bytearray(4096)
    struct.pack_into('<I',group_page,0xd4,1)
    struct.pack_into('<I',group_page,0xe4,7) # permanent group's live mutex count
    bus.declare(B+0xab41000,group_page)
    bus.declare(B+0xab5d000,bytes(4096)) # upl_debug_enabled=0
    return bus,arch,frame

nb,na,nf=continuation_fixture();ob,oa,of=continuation_fixture()
original=ns['Original'](ob,oa,of,code)
phases=[]
for phase,boundary in [('context-writer',B+0x80b72c0),
                       ('upl-publisher',B+0x84fbd4c),
                       ('deallocate-callback-unlock-destroy',B+0x80271b4)]:
    if phase=='upl-publisher':
        # Preserved explicit post-create entry contract; no successful callee.
        for f in (nf,of):
            f.pc=B+0x8500c54;f.sp=SP;f.x[29]=SP+0x70
            f.x[0]=0;f.x[19]=0x10000;f.x[20]=0x4000;f.x[21]=0x70000
            f.x[22]=0;f.x[23]=SOC+0x28;f.x[24]=0
    elif phase=='deallocate-callback-unlock-destroy':
        # New release API invocation after external completed-I/O handoff.
        for f in (nf,of):f.pc=B+0x80f96a8;f.sp=SP;f.x[0]=UPL;f.x[30]=RETURN
    for f in (nf,of):f.error=f.detail=0
    stop=run(nb,na,nf,RETURN,artifact_root=P,run_root=OUT)
    old_stop=original.run([boundary],limit=4000)
    assert old_stop is None,old_stop
    assert nf.pc==of.pc==boundary,(phase,hex(nf.pc),stop)
    assert regs(nf)==regs(of),(phase,'GPR/SIMD/PC/SP/NZCV')
    assert nb.regions==ob.regions,(phase,'declared memory including stack')
    assert nb.image.overlay==ob.image.overlay,(phase,'image overlay')
    assert beats(nb)==beats(ob),(phase,'ordered memory beats')
    save('continue-'+phase,nb,nf)
    phases.append(dict(phase=phase,pc=hex(nf.pc),sp=hex(nf.sp),lr=hex(nf.x[30]),
                       x=[hex(x) for x in nf.x[:7]],native_stop=stop,
                       original_registers_memory_beats_equal=True))
    if phase=='upl-publisher':
        readable_upl=C.create_string_buffer(bytes(nb.regions[UPL]),0x98)

returns=[r for r in nb.log if r[0]=='event' and r[1]==B+0x802caa8 and r[-1]==B+0x80f97b0]
assert len(returns)==1,'real slow unlock RETAB returned to deallocator'
assert value(nb,LOCK)==0
assert value(nb,THREAD+0x1a8,4)==3
assert value(nb,SOC+4,4)==1 and value(nb,SOC+8,4)==0 and value(nb,DONE,4)==8
assert value(nb,UPL+0x10,4)==0
assert value(nb,UPL,4)==0 # real mutex destroy retained empty turnstile bits
assert nb.read_backing(UPL+4,8)==read(B+0x700da08,8)
assert value(nb,GROUP+0x10,4)==6
assert list(nf.x[:3])==[B+0x7ad5e60,BITMAP,8]
assert nf.x[30]==B+0x80f9a10 and nf.sp==SP-0x50
assert bytes(nb.regions[BITMAP])==bytes(8) # allocator not executed
projected_state=C.c_uint32(0x32345678);projected_preemption=C.c_uint32(4)
assert lib.spin_unlock_fields(0x02345678,C.byref(projected_state),C.byref(projected_preemption))==0
assert projected_state.value==value(nb,LOCK) and projected_preemption.value==value(nb,THREAD+0x1a8,4)
projected_group_count=C.c_uint32(7)
lib.upl_destroy_lock_fields(readable_upl,C.byref(projected_group_count))
assert readable_upl.raw[:0x10]==bytes(nb.regions[UPL])[:0x10]
assert projected_group_count.value==value(nb,GROUP+0x10,4)
report=dict(added_mapped_words=336,prior_mapped_words=241,
            input_changes=dict(thread_owner='0x02345678 (valid 28-bit token)',
                               upl_mutex_tag='0x22000000',upl_flags='0x110',
                               upl_size='0x4000',bitmap=hex(BITMAP),
                               mutex_group=hex(GROUP),group_mutex_count=7,
                               upl_debug_enabled=0),
            phases=phases,callback_tail_return=dict(pc=hex(B+0x802caa8),destination=hex(B+0x80f97b0)),
            state=dict(spin_mutex=0,preemption_count=3,soc_done=1,soc_error=0,
                       global_done_count=8,upl_refs=0,upl_mutex_tag=hex(value(nb,UPL,4)),
                       upl_destroy_marker=nb.read_backing(UPL+4,8).hex(),group_mutex_count=6),
            boundary='actual kfree_ext for UPL_LITE bitmap; bitmap/header not freed yet',
            readable_spin_unlock_and_mutex_destroy_fields_equal=True,
            note='same three explicit entry contracts; deallocator -> real callback -> '
                 'slow unlock -> real RETAB -> upl_destroy -> mutex/group destruction -> '
                 'allocator boundary is uninterrupted on the same Frame/Bus')
(OUT/'result.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
