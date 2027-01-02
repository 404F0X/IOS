"""Check only the saved new cache-geometry executions."""
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_cache as m

STAGES=('actual-cache-CCSIDR-missing','actual-cache-geometry-CTR-boundary')
BASE,SIZE=0xd9d68,0x5c


def check(args):
    p=m.pool;source=p.read(args.output/'source.json')
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
             str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    lib.rtkit_cache_geometry.argtypes=[C.c_void_p,C.c_uint32,C.c_void_p,C.c_uint]
    lib.rtkit_cache_geometry.restype=C.c_uint
    lib.rtkit_cache_saved_call.argtypes=[C.c_void_p,C.c_uint64]
    profile=source['cache_profile'];clidr=int(profile['clidr_el1'],16)
    banks={int(k):int(v,16)for k,v in profile['ccsidr_banks'].items()}
    first=p.read(args.output/(STAGES[0]+'.json.gz'))
    first_ram=m.boot.unpack(first['initial_ram']);rows=[]
    for index,name in enumerate(STAGES):
        target=p.read(args.output/(name+'.json.gz'))
        saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame'] and saved['ram_overlay']==target['ram_overlay']
        assert p.frame_json(frame)==target['frame'] and arch.state()==target['architecture']
        assert bus.bytes==m.boot.unpack(target['ram_overlay'])
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=m.prior.prior.original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        physical=[bus.translate(BASE+j,'w')for j in range(SIZE)]
        initial=bytes(first_ram[a]for a in physical)
        modeled=C.create_string_buffer(initial,SIZE)
        values=(C.c_uint64*6)(*(banks.get(i,0)for i in range(6)))
        present=0 if index==0 else sum(1<<i for i in banks)
        need=lib.rtkit_cache_geometry(modeled,clidr,values,present)
        final=m.boot.unpack(target['ram_overlay']);expected=dict(first_ram)
        expected.update(zip(physical,modeled.raw))
        stack=C.create_string_buffer(16)
        lib.rtkit_cache_saved_call(stack,int(first['initial_frame']['x'][29],16))
        sp=int(first['initial_frame']['sp'],16)
        expected.update((bus.translate(sp-16+j,'w'),v)for j,v in enumerate(stack.raw))
        if expected!=final:
            differences=[hex(a)for a in sorted(set(expected)|set(final))if expected.get(a)!=final.get(a)]
            raise AssertionError((name,'C full-RAM mismatch',differences[:12]))
        if index==0:
            assert(frame.pc,frame.error,frame.detail)==(0x95904,3,0xd539000a)
            assert need==1 and arch.values['csselr_el1']==0
            assert 'ccsidr_banks'not in arch.inputs
        else:
            assert(frame.pc,frame.error,frame.detail)==(0x94ba8,3,0xd53b0028)
            assert need==0 and 'ctr_el0'not in arch.inputs and 'ctr_el0'not in arch.values
            events=arch.events[len(target['initial_architecture']['events']):]
            selected=[e for e in events if e.get('operands','').endswith(', ccsidr_el1')]
            assert len(selected)==2 and all(e['selector']==0 and int(e['value'],16)==banks[0]for e in selected)
        assert target['mmio_writes']==target['initial_architecture']['mmio_writes']
        for a,z in ((0xf0000,0xf8000),(0xf8000,0x4b8000),(0x4b8180,0x50c0d0)):
            assert all(final[j]==first_ram[j]for j in range(a,z))
        rows.append(dict(stage=name,new_original_instructions=oracle['result']['instructions'],
            original_words_Unicorn=oracle,C_cache_structure_bytes=SIZE,C_entire_RAM_equal=True,
            Frame_restored=True,pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail))))
    # A different selector cannot silently reuse the bank0 value. Host-only
    # operation checks preserve the original strict CPU and guest checkpoints.
    state=arch.state();arch.values['csselr_el1']=2;arch.inputs['ccsidr_banks']={'0':banks[0]}
    before=arch.state()
    try:arch.operation(0x95904,int.from_bytes(bus.code[0x95904],'little'),0,0)
    except KeyError:pass
    else:raise AssertionError('missing selector2 returned bank0')
    assert arch.state()==before
    arch.inputs['ccsidr_banks']['2']=0x12345678
    assert arch.operation(0x95904,int.from_bytes(bus.code[0x95904],'little'),0,0)==0x12345678
    arch.restore(state)
    report=dict(status='PASS_CACHE_GEOMETRY_NEXT_CTR_INPUT',stages=rows,
        new_original_instructions=sum(r['new_original_instructions']for r in rows),
        profile=profile,profile_native=False,parent_guest_replay=0,cache_geometry_bytes=SIZE,
        independent_C_entire_RAM_equal=True,Unicorn_all_GPR_SIMD_SP_PC_NZCV=True,
        selector_missing_and_distinct_banks_checked=True,host_restore_guest_words=0,
        cache_maintenance_executed=False,pending=rows[-1]['pending'])
    p.write(args.output/'checks.json',report)
    saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-cache')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
