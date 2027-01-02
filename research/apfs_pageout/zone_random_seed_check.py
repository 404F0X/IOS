"""Only new PA-loader/seed/hash/DRBG paths; accepted old checkpoints are inputs."""
from zone_random_seed import *
from zone_early_random_check import services
from map_entry_zone_check import persistent_equal
import gc,subprocess


class RandomResult(C.Structure):
    _fields_=[(k,C.c_ubyte*n)for k,n in(('digest',32),('key',32),('value',32),('random',8))]


def invariant(state):
    b,a,f=state
    assert val(b,THREAD+0x1a8,4)==3 and val(b,THREAD+0xc0,2)&4
    assert val(b,ENTRY_ZONE+0x20)==0x28fc60
    assert b.read_backing(0x28fc60,24).hex()=='000000000000000000000600000000000101010000000000'
    assert val(b,B+0xaba0fa4,4)==0 and val(b,B+0x320000+48,4)==0x20006d


def accepted(name):return OUT/(name+'.json')
def restored(name):return restore(json.loads(accepted(name).read_text()))


if __name__=='__main__':
    so=OUT/'zone_random_seed.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(pathlib.Path(__file__).with_name('zone_random_seed_readable.c'))],check=True)
    lib=C.CDLL(str(so));checks=[]
    loader_report=OUT/'loader-check.json'
    if loader_report.exists():loader=json.loads(loader_report.read_text())
    else:
        from zone_random_seed_loader import check_loader
        loader=check_loader(P,OUT,lib)
        loader_report.write_text(json.dumps(loader,indent=2)+'\n')
    gc.collect()
    name='lab-args-published-state'
    if accepted(name).exists():checks.append(json.loads((OUT/'publisher-check.json').read_text()))
    else:
        n,o,p=lab_publisher(),lab_publisher(),lab_publisher()
        row=compare('real-arm-init-lab-args-copy-publish',n,o,B+0x814f718)
        assert n[2].error==0
        api,faults=services(p);lib.zone_random_publish.argtypes=[C.c_void_p,U,U]
        assert lib.zone_random_publish(C.byref(api),B,LAB_ARGS)==0 and not faults
        persistent_equal(p,n,[(LAB_STACK,LAB_STACK+0x10000)])
        invariant(n);save_seed(name,n)
        row['independent_readable_c_persistent_ram_equal']=True
        (OUT/'publisher-check.json').write_text(json.dumps(row,indent=2)+'\n');checks.append(row)
        del n,o,p;gc.collect()
    name2='lab-seed-digest-missing-counter-state'
    if accepted(name2).exists():checks.append(json.loads((OUT/'seed-check.json').read_text()))
    else:
        n,o=(retry_seed(restored(name))for _ in range(2))
        row=compare('real-pe-seed-sha256-to-explicit-counter-boundary',n,o,B+0x808571c)
        assert (n[2].pc,n[2].error,n[2].detail)==(B+0x8138544,3,0xd53be0ca)
        assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
        expected=RandomResult();entropy=(C.c_ubyte*64).from_buffer_copy(LAB_ENTROPY)
        lib.zone_random_reference.argtypes=[C.c_void_p,U,C.POINTER(RandomResult)]
        lib.zone_random_reference(entropy,0,C.byref(expected))
        assert n[0].read_backing(B+0xabea7e1,32)==bytes(expected.digest)
        assert n[0].read_backing(0x28faf0,64)==bytes(64)
        assert n[0].read_backing(B+0x79d8e68+0x74,64)==bytes(64)
        assert val(n[0],B+0x79d8e68+0xb8)==72 and val(n[0],B+0xabea7e0,1)==0
        assert n[0].read_backing(0x28fa80,112)==bytes(112)
        invariant(n);path=save_seed(name2,n)
        row.update(independent_readable_c_sha256_equal=True,bootseed=bytes(expected.digest).hex(),
            copied_entropy_cleared=True,digest_context_cleared=True,checkpoint=str(path))
        (OUT/'seed-check.json').write_text(json.dumps(row,indent=2)+'\n');checks.append(row)
        del n,o;gc.collect()
    name3='lab-early-random-return-state'
    if accepted(name3).exists():checks.append(json.loads((OUT/'drbg-check.json').read_text()))
    else:
        n,o=(counter_abi(restored(name2),LAB_COUNTER)for _ in range(2))
        row=compare('real-hmac-drbg-one-counter-sample-to-random-return',n,o,B+0x808571c)
        assert n[2].pc==B+0x808571c and n[2].error==0,row
        assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
        assert n[1].counter_input==o[1].counter_input and n[1].counter_input['consumed']==1
        r=RandomResult();entropy=(C.c_ubyte*64).from_buffer_copy(LAB_ENTROPY)
        lib.zone_random_reference.argtypes=[C.c_void_p,U,C.POINTER(RandomResult)]
        offset=val(n[0],0x97000+0x50)
        assert offset==0
        lib.zone_random_reference(entropy,(LAB_COUNTER+offset)&((1<<64)-1),C.byref(r))
        assert n[2].x[0]==int.from_bytes(bytes(r.random),'little')
        assert n[0].read_backing(B+0xab2f598,32)==bytes(r.key)
        assert n[0].read_backing(B+0xab2f5d8,32)==bytes(r.value)
        assert val(n[0],B+0xab2f618)==2
        assert val(n[0],B+0xabea7e0,1)==1
        assert n[2].sp==random_saved['frame']['sp']
        invariant(n);path=save_seed(name3,n)
        row.update(independent_readable_c_hmac_drbg_equal=True,random=bytes(r.random).hex(),
            key=bytes(r.key).hex(),value=bytes(r.value).hex(),reseed_counter=2,
            nonce=hex(LAB_COUNTER+offset),ready_writer=hex(B+0x81385c8),checkpoint=str(path))
        (OUT/'drbg-check.json').write_text(json.dumps(row,indent=2)+'\n');checks.append(row)
    report=dict(result='PASS',**component_provenance(),loader=loader,checks=checks,
        old_checks_reexecuted=False,entropy_abi='explicit64B LAB entropy1..64 in independent0x188B Args-shaped source',
        counter_abi='one LAB CNTVCTSS_EL0 sample0x123456789abc at exact8138544',
        original_missing_loader_checkpoint=str(OUT/'loader-seed-state.json'),
        default_missing_counter_checkpoint=str(accepted(name2)),checkpoint=str(accepted(name3)))
    (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',loader=loader['stop'],random=checks[-1]['random'],
        checkpoint=report['checkpoint']),indent=2))
