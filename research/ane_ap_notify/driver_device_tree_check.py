"""New saved DeviceTree-plane state only; no guest instructions are rerun."""
import argparse,ctypes as C,gzip,json,subprocess
from pathlib import Path
import driver_device_tree as m


def check(kernel,q,output):
    final,state,frame,code=m.restore(output/'current.json.gz')
    published,plane_state,plane_frame=m.load(output/'published-plane.json.gz')
    initialized,root_state,root_frame=m.load(output/'registry-initialized.json.gz')
    parent,before,consumer,_=m.start.restore(q/'ane-driver-start/current-start.json.gz')
    get=lambda st,a,n:bytes(st.memory[a+j] for j in range(n))
    number=lambda a,n=8:m.registry.number(state,a,n)
    sign=lambda p,a,d:m.s.qarma.sign_canonical48(p,m.s.blend(a,d),*m.start.init.KEYS['DA'],algorithm='qarma5',version='base')
    def pointer(a,d,expected=None):
        value,ok=m.s.authenticate48(number(a),m.s.blend(a,d),*m.start.init.KEYS['DA'],algorithm='qarma5',version='base')
        assert ok and (expected is None or value==expected),(hex(a),hex(value),expected)
        return value
    library=output/'driver_device_tree.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),
        str(Path(__file__).with_name('driver_device_tree.c'))],check=True)
    lib=C.CDLL(str(library));U=C.c_uint64;report={}
    pool=final['pool'];plane=number(m.SLOT);root=number(m.B+0xabf7c18);planes=number(m.B+0xabf7c20)
    keys=[pool[k] for k in ('IODeviceTree','IODeviceTreeParentLinks','IODeviceTreeChildLinks','IODeviceTreeName','IODeviceTreeLocation')]
    fn=lib.dt_plane;fn.argtypes=[C.c_void_p,U,C.POINTER(U)]
    body=C.create_string_buffer(64);fn(body,sign(m.B+0x7a93d68,plane,0xcda1),(U*5)(*keys))
    assert body.raw==get(state,plane,64)
    assert get(state,plane,64)==get(plane_state,plane,64)
    report['C_full_plane_64_bytes_and_PACDA']=True

    fn=lib.dt_symbol;fn.argtypes=[C.c_void_p,U,U,C.c_uint32,C.c_uint32,C.c_uint32]
    no_copy={'IOName','IOLocation','IORegistryEntryID','IORegistryEntryPropertyKeys',
        'IORegistryEntryAllowableSetProperties','IORegistryEntryDefaultLockingSetProperties'}
    for text,address in pool.items():
        chars=pointer(address+16,0x1f0e)
        assert m.matching.cstring(state,chars)==text.encode()
        refs=0x10002 if text in ('IODeviceTree','IOName') else (0x10001 if text in ('Root','IORegistryPlanes') else 1)
        buf=C.create_string_buffer(32)
        fn(buf,sign(m.B+0x7a92ad0,address,0xcda1),sign(chars,address+16,0x1f0e),len(text),int(text in no_copy),refs)
        assert buf.raw==get(state,address,32),text
        if text not in no_copy:assert any(a['address']==chars for a in final['allocations'])
    report['C_full_thirteen_new_symbols_copied_or_literal_chars_and_PACDA']=True

    fn=lib.dt_dictionary;fn.argtypes=[C.c_void_p,U,U,C.c_uint32,C.c_uint32]
    reg,prop=number(root+24),number(root+32)
    for address,capacity,refs,key,value in ((planes,1,0x10002,pool['IODeviceTree'],plane),
            (reg,4,1,pool['IOName'],pool['Root']),(prop,4,1,pool['IORegistryPlanes'],planes)):
        data=pointer(address+32,0xa486)
        buf=C.create_string_buffer(40)
        fn(buf,sign(m.B+0x7a912d0,address,0xcda1),sign(data,address+32,0xa486),capacity,refs)
        assert buf.raw==get(state,address,40)
        assert get(state,data,16)==key.to_bytes(8,'little')+value.to_bytes(8,'little')
        assert get(state,data+16,capacity*16-16)==bytes(capacity*16-16)
    expansion=number(root+16);lock=number(expansion)
    fn=lib.dt_root;fn.argtypes=[C.c_void_p]+[U]*4
    buf=C.create_string_buffer(40);fn(buf,sign(m.B+0x7a9bdf0,root,0xcda1),expansion,reg,prop)
    assert buf.raw==get(state,root,40)
    fn=lib.dt_expansion;fn.argtypes=[C.c_void_p,U]
    buf=C.create_string_buffer(32);fn(buf,lock)
    assert buf.raw==get(state,expansion,32)
    assert number(m.B+0xab3f2a0)==0x100000100 and number(m.B+0xabf7c28,4)==2
    assert root_frame['x'][0]==root and root_frame['pc']==m.ctor.RETURN
    report['C_full_root_expansion_three_dictionaries_and_real_entries']=True

    fn=lib.dt_driver_prefix;fn.argtypes=[C.c_void_p,C.c_void_p,C.c_uint,C.c_void_p]
    raw=C.create_string_buffer(get(before,m.ctor.OBJECT,m.ctor.SIZE),m.ctor.SIZE)
    literal=get(state,m.B+0x73266d0,16);expected=C.create_string_buffer(m.ctor.SIZE)
    fn(expected,raw,m.ctor.SIZE,C.create_string_buffer(literal,16))
    assert expected.raw==get(state,m.ctor.OBJECT,m.ctor.SIZE)
    assert get(state,m.start.PROVIDER,m.start.init.PROVIDER_SIZE)==get(before,m.start.PROVIDER,m.start.init.PROVIDER_SIZE)
    assert number(m.ctor.OBJECT+0xe148,1)==1 and frame['x'][24]==0 and frame['x'][25]==4
    assert frame['pc']==m.B+0x858321c and number(m.ctor.OBJECT+0x3500)==0
    report['C_full_same_driver_four_failed_paths_fallback1_and_prefix_fields']=True

    checks=json.loads((output/'checks.json').read_text())
    phases=[json.load(gzip.open(output/r['checkpoint'],'rt')) for r in checks['phases']]
    trace=[t for p in phases for t in p['result']['trace']]
    pcs=[t['pc'] for t in trace];stores=[t for p in phases for t in p['trace'] if t['op']=='store']
    for pc,address,value in ((0x85fdb6c,m.B+0xabf7c18,root),(0x85fdc04,m.B+0xabf7c20,planes),
            (0x85ef894,m.SLOT,plane),(0x8eb13bc,m.ctor.OBJECT+0xe148,1)):
        assert sum(t['pc']==m.B+pc and t['address']==address and t['value']==value for t in stores)==1
    cursor=0
    for pc in (0x85ef82c,0x85fdd6c,0x85fd9c8,0x85fdc04,0x85fe074,0x85ef894,0x8eb1388,0x85f53b8,0x8eb13bc,0x8583200):
        cursor=pcs.index(m.B+pc,cursor)+1
    assert pcs.count(m.B+0x8eb139c)==pcs.count(m.B+0x8eb13a0)==4
    assert pcs.count(m.B+0x85f53b8)==4
    assert m.B+0x8eb316c not in pcs and m.ctor.CONFIG not in pcs
    assert plane_frame['pc']==m.B+0x85ef898 and plane_frame['sp']==0xd07df0
    assert published['consumer_frame']==consumer==final['consumer_frame']
    assert initialized['pending_plane_frame']['pc']==m.B+0x802dc10
    assert all(state.memory[a]==v for a,v in before.memory.items() if 0x740000<=a<0x748000)
    report['actual_publishers_call_order_four_path_returns_and_parent_Frame_stacks']=True

    kc=m.ctor.KC(kernel)
    assert all(kc.word(t['pc'])[0].hex()==t['bytes']==code[t['pc']].hex() for t in trace)
    strict=[]
    for p in phases:
        stop=p['result']['stop']
        if p['label'].startswith('native ') and stop['kind'] in ('memory','system_register'):
            strict.append(dict(checkpoint=checks['phases'][phases.index(p)]['checkpoint'],stop=stop))
    assert any(t['stop']['pc']==m.B+0x85c08ec for t in strict)
    assert any(t['stop']['pc']==m.B+0x802dc28 for t in strict)
    assert all(m.B+0x7a92a78+j not in state.memory for j in range(8))
    assert all(m.B+0xaba1730+j not in state.memory for j in range(8))
    assert any(v['service'].startswith('finite OSDictionary superclass') for v in final['services'])
    report['original_KC_words_and_unfilled_native_zone_SMR_metadata_stops']=True
    state.trace=[]
    assert state.load(m.ctor.OBJECT+0x1f0,8,m.B+0x8eb194c)==m.start.PROVIDER
    m.save(output/'restore-check.json.gz',state,frame)
    _,restored,returned=m.load(output/'restore-check.json.gz')
    assert restored.memory==state.memory and restored.written==state.written and returned==frame
    report['restore_exact_RAM_Frame_and_persistent_provider_provenance']=True
    source=json.loads((output/'source.json').read_text())
    (output/'target.asm').write_text('\n'.join(hex(row['pc'])+' '+row['bytes']+' '+row['op']+' '+row['operands']
        for row in source['new_words'])+'\n')
    report.update(status='PASS',saved_original_instructions=checks['instructions'],phases=len(phases),
        target_instructions_reexecuted=0,old_checks_reexecuted=0,plane=hex(plane),root=hex(root),planes=hex(planes),
        next_required=dict(pc=hex(frame['pc']),field=hex(m.B+0xaba1680),consumer='OSArray::withCapacity(1) actual metaclass allocation',
            live_DeviceTree='not imported; four path results belong to the fresh empty registry relation state'),strict_native_frames=strict)
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='strict_native_frames'},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    check(**vars(p.parse_args()))
