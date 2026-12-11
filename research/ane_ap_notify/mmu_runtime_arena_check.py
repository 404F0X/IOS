"""Check the cached new arena execution without replaying any parent prefix."""
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_arena as m


def check(args):
    p=m.pool;target=p.read(args.output/'actual-arena-clear-target.json.gz');source=p.read(args.output/'source.json')
    saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output)
    assert saved['frame']==target['frame'] and saved['ram_overlay']==target['ram_overlay']
    cache=args.output/'original-oracle.json'
    if cache.exists():
        cached=p.read(cache);oracle,observed=cached['result'],cached['observed']
    else:
        oracle,observed=m.original(bus,arch,target,args.output/'actual-arena-clear-pcs.gz')
        p.write(cache,dict(result=oracle,observed=observed,target='actual-arena-clear-target.json.gz'))
    assert(frame.pc,frame.error,frame.detail)==(0x95978,1,0xd9d70)
    initial=m.boot.unpack(target['initial_ram']);final=m.boot.unpack(target['ram_overlay'])
    start,size=0xf8000,0x3c0000;physical=bus.translate(start,'w')
    assert physical==bus.data_delta+start
    before=bytes(initial[physical+j]for j in range(size));assert before==b'\xcc'*size
    actual=bytes(final[physical+j]for j in range(size))
    root=Path(m.__file__).parent
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(root/'mmu_runtime_arena.c'),str(root/'mmu_runtime_boot.c'),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build-reference.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));U=C.c_uint64
    lib.rtkit_arena_reference.argtypes=[C.c_void_p,C.c_void_p,U,C.c_void_p,U,U,C.c_void_p,C.c_void_p]
    registers=(U*31)();outputs=(U*4)();out=C.create_string_buffer(size)
    values=(U*31)(*(int(v,16)for v in target['initial_frame']['x']));sp=int(target['initial_frame']['sp'],16)
    fp_address=bus.translate(sp,'r');saved_fp=int.from_bytes(bytes(initial[fp_address+j]for j in range(8)),'little')
    assert lib.rtkit_arena_reference(before,out,size,values,saved_fp,sp,registers,outputs)==0
    assert out.raw==actual==bytes(size)
    assert list(registers)==list(frame.x) and(outputs[0],outputs[1],outputs[3])==(frame.sp,frame.nzcv,frame.pc)
    expected=dict(initial);expected.update((physical+j,b)for j,b in enumerate(out.raw));assert expected==final==bus.bytes
    events=target['architecture']['events'][len(target['initial_architecture']['events']):]
    assert len(events)==outputs[2] and all(e['mnemonic']=='dc' and e['block_bytes']==64 for e in events)
    assert observed==[dict(DCZID_EL0=4,EL=1,model=3)]
    assert target['initial_frame']['q']==target['frame']['q']
    assert target['architecture']['values']==target['initial_architecture']['values']
    assert target['architecture']['inputs']==target['initial_architecture']['inputs']
    assert target['mmio_writes']==target['initial_architecture']['mmio_writes']
    tablebase=bus.data_delta+0xf0000;table=bytes(initial[tablebase+j]for j in range(0x8000))
    assert table==bytes(final[tablebase+j]for j in range(0x8000))
    lib.rtkit_runtime_walk.argtypes=[U,U,U,C.c_void_p,U,C.c_uint,C.POINTER(U)]
    for row in source['backing_admission']['extents']:
        for offset in (0,row['size']-1):
            va=int(row['virtual'],16)+offset;pa=U()
            assert lib.rtkit_runtime_walk(va,arch.values['ttbr0_el1'],tablebase,table,len(table),1,C.byref(pa))==0
            assert pa.value==int(row['physical'],16)+offset
    assert len(source['backing_admission']['extents'])==240
    assert source['backing_admission']['zero_bytes_supplied']==0
    assert source['file_data_ranges']==target['file_data_ranges']
    # This actual DATA literal remains absent, instead of supplying its file
    # template as a live cache-configuration value.
    try:bus.read(0xd9d70,4)
    except KeyError:pass
    else:raise AssertionError('unknown cache configuration became available')
    m.range_provenance(args.payload,args.output,source,bus,arch)
    report=dict(status='PASS_ARENA_COMPLETE_NEXT_CACHE_CONFIGURATION_BOUNDARY',new_original_instructions=oracle['instructions'],
        actual_DC_ZVA_instructions=len(events),Unicorn_original_words=oracle,Unicorn_architecture=observed,
        C_arena_bytes=size,C_full_physical_RAM_equal=True,C_all_GPR_SP_PC_NZCV_equal=True,
        C_original_writable_page_walk_endpoints=480,raw_backing_pages=240,zero_input_bytes=0,
        tables_unchanged_bytes=0x8000,stack_unchanged=True,BSS_unchanged=True,
        profile=source['architecture_profile'],profile_native=False,parent_guest_replay=0,
        pending=dict(pc=hex(frame.pc),word=bus.code[frame.pc].hex(),address=hex(frame.detail),
            cause='original95974 cache-maintenance guard reads missing DATA runtime cache-configuration word'),
        bootstrap_context='arena and BSS cleared; context field producers still not reached',heap_entry_reached=False,
        restore_equal=True,C_command=command)
    p.write(args.output/'independent-checks.json',report);saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved);p.write(args.output/'checks.json',report)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-arena')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
