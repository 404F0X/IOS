"""Check saved CTR/runtime stages; parent cache guest prefix is never run."""
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_cache_tail as m
import mmu_runtime_arena as oracle_code

STAGES=('actual-CTR-cache-capacity','actual-runtime-MMU-context-adoption','actual-runtime-next-dependency')


class Write(C.Structure):_fields_=[('address',C.c_uint64),('value',C.c_uint64),('width',C.c_uint64)]
class Reference(C.Structure):_fields_=[('r',C.c_uint64*31),('sp',C.c_uint64),('nzcv',C.c_uint64),('pc',C.c_uint64),('count',C.c_uint64),('writes',Write*20000)]


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');U=C.c_uint64;P=C.c_void_p
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    lib.rtkit_scalar_cache_tail.argtypes=[P,U,U,U,U,P,P]
    lib.rtkit_context_adoption.argtypes=[P,U,U,P,P]
    lib.rtkit_inventory_to_currentel.argtypes=[P,U,U,P,P]
    rows=[]
    for index,name in enumerate(STAGES):
        target=p.read(args.output/(name+'.json.gz'));saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame'];cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=oracle_code.original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        initial=m.boot.unpack(target['initial_ram']);final=m.boot.unpack(target['ram_overlay']);expected=dict(initial)
        def read(address,n):
            data=[]
            for va in range(address,address+n):
                pa=bus.translate(va,'r')
                data.append(initial[pa]if pa in initial else bus.physical(pa,1)[0])
            return bytes(data)
        def value(address,n=8):return int.from_bytes(read(address,n),'little')
        values=(U*31)(*(int(v,16)for v in target['initial_frame']['x']));sp=int(target['initial_frame']['sp'],16)
        nzcv=int(target['initial_frame']['nzcv'],16);reference=Reference()
        if index==0:
            assert value(0xda91b)==0
            assert lib.rtkit_scalar_cache_tail(values,sp,nzcv,int(source['CTR_profile']['value'],16),value(0xda91b),read(0xd9d68,92),C.byref(reference))==0
            assert value(0xd9d70,4)==1
        elif index==1:
            env=(U*8)(value(0xd9918),value(0xeca78),value(0xeca70),value(0xb4080,4),value(0xb4084,4),value(0xb4088,4),
                arch.values['tcr_el1'],arch.values['sctlr_el1'])
            assert lib.rtkit_context_adoption(values,sp,nzcv,env,C.byref(reference))==0
        else:
            region=value(0xd9908)
            env=(U*13)(value(0xd9cb0),value(0xd9930,4),value(0xd9938),value(0x50aad0),region,value(region,4),
                value(region+8),value(region+16),value(0xb4080,4),value(0xb4084,4),value(0x50bf30),value(0x50bf38),value(0x50aae0,4))
            assert lib.rtkit_inventory_to_currentel(values,sp,nzcv,env,C.byref(reference))==0
            assert env[1]==8192
            assert(frame.pc,frame.error,frame.detail)==(0x94754,3,0xd5384248)
            assert 'currentel'not in arch.inputs and 'currentel'not in arch.values
        for event in reference.writes[:reference.count]:
            for j,b in enumerate(event.value.to_bytes(8,'little')[:event.width]):
                pa=bus.translate(event.address+j,'w');assert pa in expected
                expected[pa]=b
        assert expected==final==bus.bytes
        assert list(reference.r)==list(frame.x) and(reference.sp,reference.nzcv,reference.pc)==(frame.sp,frame.nzcv,frame.pc)
        assert target['initial_frame']['q']==target['frame']['q']
        assert target['architecture']['values']==target['initial_architecture']['values']
        assert target['architecture']['inputs']==target['initial_architecture']['inputs']
        assert target['mmio_writes']==target['initial_architecture']['mmio_writes']
        tablebase=bus.data_delta+0xf0000
        assert bytes(initial[tablebase+j]for j in range(0x8000))==bytes(final[tablebase+j]for j in range(0x8000))
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle,C_full_RAM_equal=True,
            C_complete_GPR_SP_PC_NZCV_equal=True,C_write_transactions=reference.count))
    pte_head=bus.physical(bus.translate(0x50aad0,'r'),8)
    report=dict(status='PASS_CTR_CAPACITY_MMU_CONTEXT_AND_VM_INVENTORY_CURRENTEL_BOUNDARY',
        new_original_instructions=sum(r['instructions']for r in rows),stages=rows,parent_guest_replay=0,new_RAM_inputs=0,
        CTR_profile=source['CTR_profile'],cache_minimum_D_bytes=64,cache_minimum_I_bytes=64,
        capacity_d9d68=32768,capacity_arithmetic='original two MUL W instructions, modulo2^32',
        context='original50bf08 record adopts retained rootview and range; no SCTLR/TCR/TTBR bank write',
        inventory=dict(nodes=8192,node_bytes=40,head=hex(int.from_bytes(pte_head,'little')),producer='9db6c->node+18;9db70->50aad0'),
        pending=dict(pc=hex(frame.pc),word=bus.code[frame.pc].hex(),error=int(frame.error),detail=hex(frame.detail),
            input='CurrentEL missing at original94754 caller; no CPU/thread profile added'),
        tables_unchanged_bytes=0x8000,architecture_banks_unchanged=True,maintenance_NOPs=0,
        native_unknown_checkpoint=source['native_unknown_checkpoint'],restore_equal=True,C_command=command)
    p.write(args.output/'independent-checks.json',report);saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report
    p.write(args.output/'checkpoint.json.gz',saved);p.write(args.output/'checks.json',report)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-cache-tail')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
