"""Original-word and C checks of saved cold-guard/copy stages only."""
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_data as m

STAGES=('actual-cold-cache-guard-return','actual-DATA-copy-first-store-missing','actual-DATA-copy-CLIDR-target')


def check(args):
    p=m.pool;source=p.read(args.output/'source.json')
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));U=C.c_uint64;P=C.c_void_p
    lib.rtkit_cold_guard.argtypes=[P,P,U,U,P,P]
    lib.rtkit_data_copy_prefix.argtypes=[P,P,U,P,P,P]
    lib.rtkit_data_copy_finish.argtypes=[P,P,U,P,U,P,P,P]
    raw=args.payload.read_bytes();image=p.macho(raw);copy_source=p.read_va(raw,image['segments'],0xa8000,0xf60)
    rows=[]
    for index,name in enumerate(STAGES):
        target=p.read(args.output/(name+'.json.gz'));saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame']
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=m.prior.original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        initial=m.boot.unpack(target['initial_ram']);final=m.boot.unpack(target['ram_overlay']);expected=dict(initial)
        registers=(U*31)();out=(U*3)();values=(U*31)(*(int(v,16)for v in target['initial_frame']['x']))
        sp=int(target['initial_frame']['sp'],16);sp_pa=bus.translate(sp,'r')
        if index==0:
            stack=bytes(initial[sp_pa+j]for j in range(32))
            lib.rtkit_cold_guard(values,stack,sp,int(target['initial_frame']['nzcv'],16),registers,out)
            assert target['error']==0
        elif index==1:
            stack=C.create_string_buffer(16)
            lib.rtkit_data_copy_prefix(values,copy_source,sp,registers,out,stack)
            dest=bus.translate(sp-16,'w');expected.update((dest+j,b)for j,b in enumerate(stack.raw))
            assert(target['error'],int(target['detail'],16))==(1,0xd9900)
        else:
            stack=bytes(initial[sp_pa+j]for j in range(16));data=C.create_string_buffer(0xf60)
            assert lib.rtkit_data_copy_finish(values,copy_source,0xf60,stack,sp,data,registers,out)==0
            for j,value in enumerate(data.raw):expected[bus.translate(0xd9900+j,'w')]=value
            assert data.raw==copy_source
            assert(target['error'],int(target['detail'],16))==(3,0xd539003a)
            assert bus.code[0x94ac0]==bytes.fromhex('3a0039d5')
            assert 'clidr_el1'not in arch.inputs and 'clidr_el1'not in arch.values
            assert bus.physical(bus.translate(0xd9900,'r'),0xf60)==copy_source
        assert expected==final==bus.bytes
        assert list(registers)==list(frame.x) and list(out)==[frame.sp,frame.nzcv,frame.pc]
        assert target['initial_frame']['q']==target['frame']['q']
        assert target['architecture']=={k:v for k,v in target['initial_architecture'].items()if k not in ('mmio_writes','fetches','walk_count')}
        assert target['mmio_writes']==target['initial_architecture']['mmio_writes']
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle,C_full_physical_RAM_equal=True,C_all_GPR_SP_PC_NZCV_equal=True))
    assert source['cold_file_image']['runtime_observation']is False
    assert len(source['cold_file_image']['supplied'])==4 and source['cold_file_image']['retained']==[]
    assert source['DATA_raw_backing']['new_bytes']==3932 and source['DATA_raw_backing']['retained_bytes']==4
    # Backing admission retains the four actual guard bytes and adds no zeros.
    missing=p.read(args.output/'actual-DATA-copy-first-store-missing.json.gz');admitted=p.read(args.output/'raw-DATA-backing-admitted.json.gz')
    old=m.boot.unpack(missing['ram_overlay']);new=m.boot.unpack(admitted['ram_overlay'])
    assert all(new[a]==b for a,b in old.items()) and len(new)-len(old)==3932
    assert all(b==0xcc for a,b in new.items()if a not in old)
    report=dict(status='PASS_COLD_GUARD_AND_COMPLETE_DATA_COPY_CLIDR_BOUNDARY',new_original_instructions=sum(r['instructions']for r in rows),stages=rows,
        cold_file_image_bytes=4,cold_input_is_runtime_observation=False,DATA_copy_bytes=0xf60,raw_DATA_bytes=3932,
        C_complete_DATA_equal=True,C_full_physical_RAM_and_Frame_equal=True,architecture_unchanged=True,parent_guest_replay=0,
        pending=dict(pc='0x94ac0',word='3a0039d5',instruction='MRS X26,CLIDR_EL1',error=3,detail='0xd539003a',input='clidr_el1 missing'),
        native_unknown_checkpoint=source['native_unknown_checkpoint'],bootstrap_context_and_heap='later producers not reached',restore_equal=True,C_command=command)
    p.write(args.output/'independent-checks.json',report);saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report
    p.write(args.output/'checkpoint.json.gz',saved);p.write(args.output/'checks.json',report)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-data')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
