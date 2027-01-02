"""Read cached new target; run its DC ZVA words in Unicorn and independent C."""
import argparse,ctypes as C,subprocess
from pathlib import Path
import mmu_runtime_zva as m


def check(args):
    p=m.pool;target=p.read(args.output/'actual-ZVA-BSS-target.json.gz');source=p.read(args.output/'source.json')
    saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output)
    assert target['frame']==saved['frame'] and target['ram_overlay']==saved['ram_overlay']
    initial=m.boot.unpack(target['initial_ram']);final=m.boot.unpack(target['ram_overlay'])
    cache=args.output/'original-oracle.json'
    if cache.exists():
        cached=p.read(cache);oracle,observed=cached['result'],cached['observed']
    else:
        oracle,observed=m.original(bus,arch,target,args.output/'actual-ZVA-BSS-pcs.gz')
        p.write(cache,dict(result=oracle,observed=observed,target='actual-ZVA-BSS-target.json.gz'))
    assert(frame.pc,frame.error,frame.detail)==(0x93560,1,0xf8000)
    assert bus.code[0x93588]==bytes.fromhex('23740bd5')
    events=target['architecture']['events'][len(target['initial_architecture']['events']):]
    assert events and all(e['mnemonic']=='dc' and e['block_bytes']==64 and int(e['aligned'],16)%64==0 for e in events)
    assert observed==[dict(DCZID_EL0=4,EL=1,model=3)]
    start,size=0x4b8180,0x53f50;physical=bus.translate(start,'w')
    assert physical==bus.data_delta+start
    before=bytes(initial[physical+j]for j in range(size));actual=bytes(final[physical+j]for j in range(size))
    assert before[:64]==bytes(64) and before[64:]==b'\xcc'*(size-64)
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True)
    (args.output/'build-reference.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));U=C.c_uint64
    lib.rtkit_zva_reference.argtypes=[C.c_void_p,C.c_void_p,U,C.c_void_p,U,C.c_uint,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p]
    output=C.create_string_buffer(size);initial_regs=(U*31)(*(int(v,16)for v in target['initial_frame']['x']))
    registers=(U*31)();nzcv=U();count=U();lr=U()
    assert lib.rtkit_zva_reference(before,output,size,initial_regs,4,1,registers,C.byref(nzcv),C.byref(count),C.byref(lr))==0
    assert output.raw==actual==bytes(size) and count.value==len(events)
    assert list(registers)==list(frame.x) and nzcv.value==frame.nzcv
    expected=dict(initial);expected.update((physical+j,b)for j,b in enumerate(output.raw))
    stack_lr=bus.translate(int(target['initial_frame']['sp'],16)+8,'w')
    expected.update((stack_lr+j,b)for j,b in enumerate(lr.value.to_bytes(8,'little')))
    assert expected==final==bus.bytes
    assert target['initial_frame']['sp']==target['frame']['sp'] and target['initial_frame']['q']==target['frame']['q']
    tables=bus.data_delta+0xf0000
    assert bytes(initial[tables+j]for j in range(0x8000))==bytes(final[tables+j]for j in range(0x8000))
    assert target['architecture']['values']==target['initial_architecture']['values']
    assert saved['mmio_writes']==target['initial_architecture']['mmio_writes']
    # Architectural-input failures are checked without replaying any guest.
    strict=[]
    for profile in ({},{'dczid_el0':4,'zva_el1_allowed':False},{'dczid_el0':20,'zva_el1_allowed':True}):
        try:m.geometry(profile)
        except KeyError:strict.append(profile)
        else:raise AssertionError(profile)
    try:m.unicorn_profile(dict(dczid_el0=5,zva_el1_allowed=True))
    except ValueError:strict.append('engine geometry mismatch rejected before guest')
    else:raise AssertionError('mismatched engine profile accepted')
    unchanged=dict(bus.bytes)
    try:bus.zva(0xf8000,64)
    except KeyError:strict.append('next real physical backing absent')
    else:raise AssertionError('missing backing accepted')
    assert bus.bytes==unchanged
    pcs=p.read(args.output/'actual-ZVA-BSS-pcs.gz')
    assert pcs[0]==0x93588 and len(pcs)==oracle['instructions']
    report=dict(status='PASS_BSS_COMPLETE_NEXT_BACKING_BOUNDARY',new_original_instructions=oracle['instructions'],
        actual_DC_ZVA_instructions=len(events),Unicorn_actual_DCZID_EL0=observed,original_words_Unicorn=oracle,
        C_entire_BSS_bytes=size,C_full_physical_RAM_equal=True,C_all_GPR_NZCV_equal=True,
        BSS_zero_bytes_produced=size-64,BSS_total_zero_bytes=size,backing_inputs_added=0,
        parent_guest_replay=0,classification_guest_replay=0,profile_native=False,profile=source['architecture_profile'],
        tables_unchanged_bytes=0x8000,stack_changed_by_original_saved_LR=hex(stack_lr),
        strict_input_checks=strict,pending=dict(pc=hex(frame.pc),address=hex(frame.detail),
            cause='first STNP of original third memset; _rtk_page_tables physical backing absent',requested_bytes=0x3c0000),
        bootstrap_context='BSS storage cleared; later context field producers not reached',heap_entry_reached=False,
        native_unknown_checkpoint=source['native_unknown_checkpoint'],restore_equal=True,C_command=command)
    p.write(args.output/'independent-checks.json',report);saved['check']=report;p.write(args.output/'checkpoint.json.gz',saved);p.write(args.output/'checks.json',report)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),('output','../../ane-mmu-runtime-zva')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
