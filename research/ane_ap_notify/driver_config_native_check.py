"""Offline checks of this batch's saved new execution; no guest reruns."""
import argparse,ctypes as C,gzip,json,subprocess
from pathlib import Path
import driver_config_native as m


def check(kernel,q,output):
    final,state,frame,code=m.restore(output/'current.json.gz')
    parent,before,incoming,_=m.collections.restore(q/'ane-driver-collections/current.json.gz')
    get=lambda st,a,n:bytes(st.memory[a+j] for j in range(n))
    n=lambda st,a,w=8:m.registry.number(st,a,w)
    checks=json.loads((output/'checks.json').read_text())
    phases=[json.load(gzip.open(output/p['checkpoint'],'rt')) for p in checks['phases']]
    trace=[t for p in phases for t in p['result']['trace']]
    stores=[t for p in phases for t in p['trace'] if t['op']=='store']
    pcs=[t['pc'] for t in trace]
    report={};B=m.B;driver=m.ctor.OBJECT;provider=m.dt.start.PROVIDER
    library=output/'driver_config_native.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),
        str(Path(__file__).with_name('driver_config_native.c'))],check=True)
    lib=C.CDLL(str(library));U=C.c_uint64
    lib.config_empty_property_prefix.argtypes=[C.c_void_p,C.c_void_p,C.c_uint]
    expected=C.create_string_buffer(m.ctor.SIZE)
    lib.config_empty_property_prefix(expected,C.create_string_buffer(get(before,driver,m.ctor.SIZE),m.ctor.SIZE),m.ctor.SIZE)
    assert expected.raw==get(state,driver,m.ctor.SIZE)
    assert get(state,provider,m.dt.start.init.PROVIDER_SIZE)==get(before,provider,m.dt.start.init.PROVIDER_SIZE)
    writes=[t for t in stores if driver<=t['address']<driver+m.ctor.SIZE]
    assert [(t['pc']-B,t['address']-driver,t['width'],t['value']) for t in writes]==[
        (0x8eb193c,0x15c,4,0),(0x8eb1944,0xe120,4,0),(0x8eb1948,0xe118,4,0),(0x8eb1984,0xde,1,0)]
    assert all(a in state.written for t in writes for a in range(t['address'],t['address']+t['width']))
    assert n(state,driver+0x1f0)==provider and all(driver+0x1f0+j in state.written for j in range(8))
    assert n(state,driver)==n(before,driver) and n(state,provider)==n(before,provider)
    report['C_entire_e380_driver_four_original_stores_and_full_provider_identity']=True

    sign=lambda value,address,div:m.s.qarma.sign_canonical48(value,m.s.blend(address,div),
        *m.dt.start.init.KEYS['DA'],algorithm='qarma5',version='base')
    lib.config_retired_symbol.argtypes=[C.c_void_p,U,U,C.c_uint]
    lib.config_pool_clear_hashed.argtypes=[C.c_uint32];lib.config_pool_clear_hashed.restype=C.c_uint32
    objects=[a for a in final['allocations'] if a['role']=='actual symbol constructor']
    assert len(objects)==2 and len(final['allocations'])==4
    for row,text in zip(objects,['pmp-virt-notify','ane-type']):
        obj=row['address'];data=obj+0x1000;raw=text.encode()+b'\0'
        token=sign(data,obj+16,0x1f0e)
        expected=C.create_string_buffer(32)
        lib.config_retired_symbol(expected,sign(B+0x7a92ad0,obj,0xcda1),token,len(raw))
        assert expected.raw==get(state,obj,32),(text,get(state,obj,32).hex())
        assert get(state,data,len(raw))==raw
        assert any(a['address']==data and a['size']==len(raw) for a in final['allocations'])
        assert text not in final['pool']
        events=[s for s in final['services'] if s.get('symbol')==obj and s['service'].startswith('finite local pool removal')]
        assert len(events)==1
        event=events[0]
        assert lib.config_pool_clear_hashed(event['flags_before'])==event['flags_after']==len(raw)<<14
        assert any(t['pc']==B+0x85bfa94 and t['address']==obj+12 and t['value']==event['flags_after'] for t in stores)
    oldpool=json.load(gzip.open(q/'ane-driver-device-tree/current.json.gz','rt'))['pool']
    assert final['pool']==oldpool
    report['C_two_complete_target_constructed_released_symbols_strings_flags_and_finite_pool_lifetime']=True

    # The two NULL property results are delivered by complete target methods,
    # not supplied as getProperty return values.
    assert pcs.count(B+0x85fa78c)==2 and pcs.count(B+0x85fa818)==2
    cursor=0
    for pc in (0x8eb316c,0x8eb1904,0x8eb194c,0x8eb1980,0x85fa78c,0x85fa818,
               0x8eb1984,0x8eb19f4,0x85fa78c,0x85fa818,0x8eb1a68,0x8eb1a8c,
               0x85cbe18,0x85cc310,0x85cc344,0x8eb1aac,0x8701348):
        cursor=pcs.index(B+pc,cursor)+1
    for pc in (B+0x8eb1988,B+0x8eb1a00):
        phase=next(p for p in phases if any(t['pc']==pc for t in p['result']['trace']))
        # Returned NULL was retained in X19 by getProperty; caller executes CBZ.
        assert any(t['pc']==B+0x85fa80c for t in phase['result']['trace'])
    assert B+0x8eb1a5c not in pcs and B+0x8eb2180 not in pcs and B+0x8eb3170 not in pcs
    assert frame['pc']==B+0x870135c and checks['stop']==dict(kind='memory',pc=B+0x870135c,
        address=B+0x7ad5568,width=8,first_missing=B+0x7ad5568)
    assert all(B+0x7ad5568+j not in state.memory for j in range(8))
    assert frame['x'][1]==B+0x731d430
    _,_,image,_=m.registry.image_binding(kernel)
    literal=bytes(image.raw_byte(frame['x'][1]+j) for j in range(8))
    assert literal==b'aneType\0'
    assert frame['x'][2]==frame['sp']+0x1c and frame['x'][3]==4
    assert frame['x'][19]==driver and frame['x'][30]==B+0x8eb1ab0
    report['real_full_getProperty_NULL_paths_log_guard_RETAB_and_actual_BootArgs_callee_stop']=True

    kc=m.ctor.KC(kernel)
    assert all(kc.word(t['pc'])[0].hex()==t['bytes'] for t in trace)
    assert sum(p['result']['retired_instructions'] for p in phases)==checks['instructions']
    assert all(p['result']['retired_instructions']==len(p['result']['trace'])-
        int(p['result']['stop']['kind'] in ('memory','write_backing','authentication','system_register')) for p in phases)
    assert incoming==phases[0]['incoming_frame'] and incoming['pc']==B+0x8eb316c
    assert all(state.memory[a]==v for a,v in before.memory.items() if
        0x740000<=a<0x748000 or 0xd00000<=a<0xd10000 or 0xe00000<=a<0xe10000 or 0xf00000<=a<0xf10000)
    assert get(state,B+0xab4d000,8)==get(before,B+0xab4d000,8)
    assert any(s['service'].startswith('existing detached logging sink') for s in final['services'])
    report['all_new_executed_words_match_KC_and_all_parent_pending_stacks_and_guard_preserved']=True

    # Repair only checkpoint linkage metadata after incremental resume. The
    # retained RAM/Frame/provenance are the new execution's exact saved output.
    final['parent']['consumer_frame']=incoming
    extra={k:v for k,v in final.items() if k not in ('LAB','frame','memory','trace','written_ranges','keys')}
    m.save(output/'current.json.gz',state,frame,**extra)
    _,again,returned=m.load(output/'current.json.gz')
    assert again.memory==state.memory and again.written==state.written and returned==frame
    report['exact_full_Bus_Frame_persistent_written_restore']=True
    checks.update(status='CONFIG_NATIVE_BOOT_ARGS_BOUNDARY',config_entered=True,config_returned=False,start_returned=False,
        driver=hex(driver),provider=hex(provider),registry_input='retained fresh provider dictionary; archived DT properties not imported',
        next_input=dict(pointer_slot=hex(B+0x7ad5568),pointer_width=8,subsequent_address_offset=0x6c,
            parameter='aneType',destination=hex(frame['x'][2]),length=frame['x'][3]))
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    report.update(status='PASS',saved_original_instructions=checks['instructions'],phases=len(phases),
        target_instructions_reexecuted=0,old_inputs_reexecuted=0,next_pc=hex(frame['pc']),
        next_required='same-Bus runtime pointer at7ad5568 and readable +6c command-line input; provider DT property import separately absent',
        original_driver=hex(driver),original_provider=hex(provider))
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    check(**vars(p.parse_args()))
