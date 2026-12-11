"""Saved new caller states versus independent C; no target prefix replay."""
import argparse,ctypes as C,subprocess,types
from pathlib import Path
import mmu_runtime_cpu as m


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');result=p.read(args.output/'checks.json')
    parent=Path(source['same_machine_parent']);branch=p.read(Path(source['completed_branch']))
    native=p.read(parent/'checkpoint.json.gz')
    assert native['error']==3 and native['frame']['pc']=='0x95354'
    assert 'midr_el1'not in native['architecture']['inputs']
    assert source['MIDR']=='0x610f0300' and source['MPIDR']=='0x10000' and not source['native_device_values']
    assert branch['frame']['pc']=='0x95204' and branch['error']==0
    stages=[p.read(args.output/(r['name']+'.json.gz'))for r in result['stages']]
    assert [r['check']['instructions']for r in stages]==[48,57,24]
    stack=next(i for i in native['check']['inputs']if i['role']=='EXPLICIT_RAW_BOOT_STACK_BACKING')
    base,size=int(stack['virtual_base'],16),stack['size'];assert(base,size)==(0xdaa70,0x10000)
    saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output)
    initial=m.boot.unpack(branch['ram_overlay']);stage_ram=[m.boot.unpack(r['ram_overlay'])for r in stages]
    physical=bus.translate(base,'w')
    blob=lambda ram:bytes(ram[physical+j]for j in range(size))
    get=lambda va,n:b''.join(bus.physical(bus.translate(va+j,'r'),1)for j in range(n))
    info=bytes(initial[bus.translate(int(branch['frame']['x'][0],16)+j,'r')]for j in range(8))
    # The preserved classifier bytes are consumed as inputs, never recomputed.
    assert info==bytes.fromhex('0300000016000000')
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,capture_output=True,text=True)
    (args.output/'build-reference.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));U=C.c_uint64;P=C.c_void_p
    lib.rtkit_cpu_caller.argtypes=[C.c_uint32,C.c_uint32,C.c_uint32,P,P,U,U,U,U,P]
    lib.rtkit_cpu_runtime_arguments.argtypes=[P,P,U,U,U,U,P,P]
    lib.rtkit_cpu_runtime_BSS.argtypes=[U,U,U,U,P]
    lib.rtkit_cpu_bss_prologue.argtypes=[P,P,U,U,U,P]
    c1=C.create_string_buffer(size);out=(U*5)();sp=int(branch['frame']['sp'],16);fp=int(branch['frame']['x'][29],16)
    frequency=int.from_bytes(get(0xda8b8,4),'little');assert frequency==0
    assert lib.rtkit_cpu_caller(22,3,frequency,blob(initial),c1,base,size,sp,fp,out)==0
    f=stages[0]['frame']
    assert list(out[:4])==[int(f['pc'],16),int(f['sp'],16),int(f['x'][29],16),int(f['x'][30],16)]
    assert c1.raw==blob(stage_ram[0]) and out[4]==0
    outer_sp=int(f['sp'],16);c2=C.create_string_buffer(size)
    flag=get(0xda9bb,8);parameters=get(0xda9cb,8)
    assert lib.rtkit_cpu_runtime_arguments(c1,c2,base,size,outer_sp,out[2],flag,parameters)==0
    assert c2.raw==blob(stage_ram[1])
    layout=(U*3)();supplied_size=int.from_bytes(parameters,'little');supplied_start=int.from_bytes(flag,'little')
    lib.rtkit_cpu_runtime_BSS(0x4b8180,0x50c0d0,supplied_size,supplied_start,layout)
    layout_frame=stages[1]['frame'];assert list(layout)==[int(layout_frame['x'][25],16),int(layout_frame['x'][26],16),0x50c0d0]
    c3=C.create_string_buffer(size);regs=(U*4)(int(layout_frame['x'][20],16),int(layout_frame['x'][19],16),int(layout_frame['x'][29],16),0x94a5c)
    assert lib.rtkit_cpu_bss_prologue(c2,c3,base,size,outer_sp,regs)==0
    assert c3.raw==blob(stage_ram[2])
    expected=dict(initial);expected.update((physical+j,b)for j,b in enumerate(c3.raw))
    assert expected==bus.bytes
    assert(frame.pc,frame.error,frame.detail)==(0x93560,1,0x4b8180)
    assert frame.x[0]==0x4b8180 and frame.x[2]==0x53f50 and frame.sp==outer_sp-48 and frame.x[29]==frame.sp
    assert bus.translate(0x4b8180,'w')==bus.data_delta+0x4b8180
    assert bus.data_delta+0x4b8180 not in bus.bytes
    # The new C/Unicorn target executions have no classifier PC, and every
    # executed word is still backed by the same physical mapping and payload.
    pcs=[]
    for row in result['stages']:pcs+=p.read(args.output/(row['name']+'-pcs.gz'))
    assert len(pcs)==129 and not any(0x95344<=pc<0x95430 for pc in pcs)
    assert all(va in bus.code for va in pcs)
    cpu_pcs=p.read(args.output/(result['stages'][0]['name']+'-pcs.gz'))
    assert [0x95204,0x95284,0x9531c,0x95334,0x9533c,0x95340,0xa54a4]==[pc for pc in cpu_pcs if pc in(0x95204,0x95284,0x9531c,0x95334,0x9533c,0x95340,0xa54a4)]
    assert 0x95338 not in pcs and arch.values==branch['architecture']['values']
    assert all(r['mmio_writes']==branch['mmio_writes']for r in stages)
    assert bus.bytes==m.boot.unpack(saved['ram_overlay']) and saved['frame']==m.pool.frame_json(frame)
    for r in stages:
        ram=m.boot.unpack(r['ram_overlay']);assert bytes(ram[bus.data_delta+0xf0000+j]for j in range(0x8000))==bytes(initial[bus.data_delta+0xf0000+j]for j in range(0x8000))
    # Mismatching saved function-ABI parameters reject before any guest code.
    try:m.selected(types.SimpleNamespace(parent=parent,branch=Path(source['completed_branch']),midr=0x610f0300,mpidr=0))
    except ValueError:pass
    else:raise AssertionError('mismatching explicit CPU inputs accepted')
    report=dict(status='PASS',new_original_instructions=129,stages=[48,57,24],classification_guest_replay=0,parent_guest_replay=0,
        restored_processor_output=[3,22],CPU_caller_return='0x94a10',CPU_stack_frequency=frequency,CNTFRQ_written=False,
        C_entire_stack_bytes_each=size,C_complete_physical_RAM_equal=True,C_BSS_layout=[hex(x)for x in layout],
        first_unknown=dict(pc='0x93560',instruction='STNP X1,X1,[X0]',virtual='0x4b8180',physical=hex(bus.data_delta+0x4b8180),
            requested_BSS_bytes=0x53f50,cause='missing writable physical backing; target page-table mapping exists'),
        complete_parent_page_tables_unchanged_bytes=0x8000,restore_equal=True,CPU_parameter_mismatch_rejected=True,
        native_MIDR_frame_retained=True,reference_command=command)
    p.write(args.output/'independent-checks.json',report);result.update(status='PASS_STRICT_CPU_CALLER_BSS_BACKING_BOUNDARY',independent_C='independent-checks.json')
    p.write(args.output/'checks.json',result)
    saved['check']=result;p.write(args.output/'checkpoint.json.gz',saved)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-cpu')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
