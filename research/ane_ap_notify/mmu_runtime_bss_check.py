"""Check stored BSS target only; parent/CPU prefixes are never replayed."""
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_bss as m


def check(args):
    p=m.pool;target=p.read(args.output/'actual-BSS-clear-target.json.gz');source=p.read(args.output/'source.json')
    saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output)
    assert target['frame']==saved['frame'] and target['ram_overlay']==saved['ram_overlay']
    initial=m.boot.unpack(target['initial_ram']);final=m.boot.unpack(target['ram_overlay'])
    check=m.boot.original(bus,arch,target['initial_frame'],initial,target['frame'],final,target['accesses'],
        target['initial_architecture'],args.output/'actual-BSS-clear-pcs.gz',target['error'])
    assert check['instructions']==10
    assert(frame.pc,frame.error,frame.detail)==(0x93588,3,0xd50b7423)
    assert bus.code[0x93588]==bytes.fromhex('23740bd5')
    pcs=p.read(args.output/'actual-BSS-clear-pcs.gz');assert pcs==list(range(0x93560,0x93588,4))
    start,size=0x4b8180,0x53f50
    physical=bus.translate(start,'w');assert physical==bus.data_delta+start
    before=bytes(initial[physical+j]for j in range(size));assert before==b'\xcc'*size
    actual=bytes(final[physical+j]for j in range(size))
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build-reference.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));U=C.c_uint64
    lib.rtkit_bss_prefix.argtypes=[C.c_void_p,C.c_void_p,U,C.c_void_p,C.c_void_p,C.c_void_p]
    output=C.create_string_buffer(size);initial_regs=(U*31)(*(int(v,16)for v in target['initial_frame']['x']));registers=(U*31)();nzcv=U()
    assert lib.rtkit_bss_prefix(before,output,size,initial_regs,registers,C.byref(nzcv))==0
    assert output.raw==actual
    assert list(registers)==list(frame.x) and nzcv.value==frame.nzcv
    expected=dict(initial);expected.update((physical+j,b)for j,b in enumerate(output.raw));assert expected==final==bus.bytes
    assert target['initial_frame']['sp']==target['frame']['sp'] and target['initial_frame']['q']==target['frame']['q']
    assert actual[:64]==bytes(64) and actual[64:]==b'\xcc'*(size-64)
    assert sum(b!=initial[a]for a,b in final.items())==64
    parent=p.read(Path(source['same_machine_parent'])/'checkpoint.json.gz')
    parentram=m.boot.unpack(parent['ram_overlay'])
    assert all(final[a]==b for a,b in parentram.items())
    assert arch.state()==parent['architecture'] and saved['mmio_writes']==parent['mmio_writes']
    assert len(source['backing_admission']['extents'])==22 and source['backing_admission']['zero_bytes_supplied']==0
    assert sum(r['size']for r in source['backing_admission']['extents'])==size
    assert bytes(final[bus.data_delta+0xf0000+j]for j in range(0x8000))==bytes(parentram[bus.data_delta+0xf0000+j]for j in range(0x8000))
    # The later context's raw storage has not been initialized or consumed.
    context=bus.data_delta+0x50bf08;assert bytes(final[context+j]for j in range(0x80))==b'\xcc'*0x80
    report=dict(status='PASS_STRICT_DC_ZVA_BOUNDARY',new_original_instructions=10,parent_guest_replay=0,classification_guest_replay=0,
        original_words_Unicorn=check,C_entire_BSS_bytes=size,C_full_physical_RAM_equal=True,C_all_GPR_NZCV_equal=True,
        BSS_zero_bytes_produced=64,BSS_poison_bytes_remaining=size-64,zero_input_bytes=0,raw_backing_extents=22,
        pending=dict(pc='0x93588',word='23740bd5',instruction='DC ZVA,X3',address=hex(frame.x[3]),
            cause='unimplemented cache-zero architectural operation; no block geometry or permission defaults supplied'),
        tables_unchanged_bytes=0x8000,stack_unchanged=True,architecture_unchanged=True,bootstrap_context_at_50bf08='CC raw backing; later field producers not reached',
        heap_entry_reached=False,restore_equal=True,C_command=command)
    p.write(args.output/'independent-checks.json',report);saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved);p.write(args.output/'checks.json',report)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-bss')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
