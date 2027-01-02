"""New strict early-random/Args-copy paths; retained zone/VM tests stay saved."""
from zone_early_random import *
from map_entry_zone_check import persistent_equal
import subprocess


class Result(C.Structure):
    _fields_=[(key,U)for key in('pc','address','digest_context','seed_buffer',
        'args','initial_state','state_size','block_size')]


def services(state):
    b,a,f=state;faults=[]
    R=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
    W=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
    class API(C.Structure):_fields_=[('context',C.c_void_p),('read',R),('write',W)]
    @R
    def rd(ctx,address,out,width):
        try:
            if any(p in b.uninitialized for p in range(address,address+width)):
                raise KeyError(('uninitialized',hex(address)))
            C.memmove(out,b.read_backing(address,width),width);return 0
        except KeyError:
            faults.append((address,width));return 1
    @W
    def wr(ctx,address,source,width):
        b.write_backing(address,C.string_at(source,width))
        b.uninitialized.difference_update(range(address,address+width));return 0
    return API(None,rd,wr),faults


if __name__=='__main__':
    so=OUT/'zone_early_random.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(pathlib.Path(__file__).with_name('zone_early_random_readable.c'))],check=True)
    lib=C.CDLL(str(so));checks=[]
    accepted=OUT/'zone-early-random-missing-args-state.json'
    def digest_case():
        if accepted.exists():
            # save_random follows every raw/C/live-context assertion. Reuse
            # that completed case when developing only the publisher branch.
            prior=json.loads(accepted.read_text());entry_sp=random_saved['frame']['sp']
            r=Result();r.pc=prior['frame']['pc'];r.address=0xb8
            r.digest_context=entry_sp-0x120+0x30;r.seed_buffer=entry_sp-0x120+0xa0
            r.initial_state=fixups[B+0x79d8418]['target'];r.state_size=32;r.block_size=64
            address=r.digest_context
            row=next((int(k,16),bytes.fromhex(v))for k,v in prior['memory'].items()if int(k,16)<=address<int(k,16)+len(v)//2)
            digest=row[1][address-row[0]:address-row[0]+112]
            check=json.loads((OUT/'early-random-digest-init-to-real-missing-args-boundary.json').read_text())
            check.update(registers_simd_memory_overlay_ordered_beats_equal=True,reused_accepted_checkpoint=True)
            checks.append(check)
            return r,digest,accepted
        n,o,p=resume(),resume(),resume();entry_sp=n[2].sp
        checks.append(compare('early-random-digest-init-to-real-missing-args',n,o,RETURN))
        assert n[2].error==1 and n[2].pc==B+0x8701d58 and n[2].detail==0xb8
        assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
        api,faults=services(p);r=Result()
        lib.zone_early_random_missing_args.argtypes=[C.c_void_p,U,U,C.POINTER(Result)]
        assert lib.zone_early_random_missing_args(C.byref(api),B,entry_sp,C.byref(r))==1
        assert faults==[(0xb8,8)] and r.pc==n[2].pc and r.address==n[2].detail
        assert (r.args,r.state_size,r.block_size)==(0,32,64)
        persistent_equal(p,n,[(entry_sp-0x1000,entry_sp)])
        digest=n[0].read_backing(r.digest_context,112)
        assert digest==p[0].read_backing(r.digest_context,112)
        assert digest[8:40]==n[0].read_backing(r.initial_state,32)
        assert struct.unpack('<8I',digest[8:40])==(0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
            0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19)
        assert n[0].read_backing(r.seed_buffer,64)==p[0].read_backing(r.seed_buffer,64)==bytes(64)
        assert val(n[0],B+0xabea7e0,1)==0 and val(n[0],B+0x7ad54b0)==0
        assert val(n[0],THREAD+0x1a8,4)==3 and val(n[0],THREAD+0xc0,2)&4
        assert val(n[0],ENTRY_ZONE+0x20)==0x28fc60
        path=save_random('zone-early-random-missing-args-state',n)
        return r,digest,path
    r,digest,path=digest_case()
    import gc
    gc.collect()
    # Independent producer diagnostic. No arm_init caller/loader Args source
    # is available; its explicit null source faults before publishing SPTMArgs.
    n2,o2,p2=(args_copy_abi(source=0)for _ in range(3))
    checks.append(compare('real-arm-init-args-copy-missing-source',n2,o2,B+0x814f718))
    assert n2[2].error==1 and n2[2].pc==B+0x7fc0a7c and n2[2].detail==0
    assert n2[1].registers==o2[1].registers and n2[0].uninitialized==o2[0].uninitialized
    api2,faults2=services(p2);r2=Result()
    lib.zone_early_random_args_copy.argtypes=[C.c_void_p,U,U,C.POINTER(Result)]
    assert lib.zone_early_random_args_copy(C.byref(api2),B,0,C.byref(r2))==1
    assert faults2==[(0,8)] and (r2.pc,r2.address)==(n2[2].pc,n2[2].detail)
    persistent_equal(p2,n2,[(0x360000,0x370000)])
    assert val(n2[0],B+0x7ad54b0)==0
    copy_path=save_random('zone-early-random-args-copy-missing-source-state',n2)
    data=json.loads(copy_path.read_text());data.update(
        producer_component_abi=dict(entry=hex(B+0x814f6f8),registers={'x21':'null missing Args source'},
            scope='explicit arm_init Args-copy slice; enclosing entry/preflight not executed'),
        paused_early_random_frame=random_saved['frame'])
    data['explicit_inputs'].append('separate 64KiB LAB publisher diagnostic stack at 0x360000')
    copy_path.write_text(json.dumps(data,indent=2)+'\n')
    report=dict(result='PASS',**component_provenance(),checks=checks,
        independent_readable_c=dict(result='PASS',persistent_ram_equal=True,
            live_digest_context112_equal=True,cleared_seed_buffer64_equal=True,
            strict_missing_reads=['0xb8/8','0x0/8']),
        digest=dict(context=hex(r.digest_context),state=hex(r.initial_state),state_bytes=digest[8:40].hex(),
            state_size=r.state_size,block_size=r.block_size,bitcount=0,buffered_bytes=0),
        pending=dict(pc=hex(r.pc),address=hex(r.address),cause='SPTMArgs global kernel+7ad54b0 remains null',
            writer='arm_init memcpy0x188 @814f70c then STR X20,[kernel+7ad54b0] @814f714',
            writer_missing_source_pc=hex(r2.pc),writer_missing_source_address=hex(r2.address)),
        preserved=dict(zone_expander='0x28fc60',VMPRIV=True,preemption=3,zone_lock_released=True,
            held_physical_page='0x8001b4000',old_fault_frame_checkpoint=str(SOURCE)),
        checkpoint=str(path),producer_boundary_checkpoint=str(copy_path),
        random_returned=False,entropy_input_provided=False,counter_input_provided=False,old_checks_reexecuted=False)
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({key:report[key]for key in('result','digest','pending','checkpoint','producer_boundary_checkpoint')},indent=2))
