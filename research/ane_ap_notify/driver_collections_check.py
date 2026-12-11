"""Independent C/full-object and saved-word checks for this new batch only."""
import argparse,ctypes as C,gzip,json,subprocess
from pathlib import Path
import driver_collections as m

SETS=[(0x34f8,1),(0x458,255),(0x460,10),(0x4d8,255)]
ARRAYS=[(0x470,100),(0x478,10),(0x488,16),(0x490,16),(0x4b0,100),(0x4b8,10),
    (0x4c8,16),(0x4d0,16),(0x3508,1),(0x3510,1),(0x3518,1),(0x3520,1),(0x498,1),(0xe158,128)]
ORDERED=[(0x4e0,0),(0x34e0,m.B+0x8eb18f0)]


def check(kernel,q,output):
    final,state,frame,code=m.restore(output/'current.json.gz')
    _,before,incoming,_=m.array.restore(q/'ane-driver-array/current.json.gz')
    get=lambda st,a,n:bytes(st.memory[a+j] for j in range(n))
    n=lambda st,a,w=8:m.registry.number(st,a,w)
    field=lambda offset:n(state,m.ctor.OBJECT+offset)
    sign=lambda value,address,div:m.s.qarma.sign_canonical48(value,m.s.blend(address,div),*m.dt.start.init.KEYS['DA'],algorithm='qarma5',version='base')
    library=output/'driver_collections.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),str(Path(__file__).with_name('driver_collections.c'))],check=True)
    lib=C.CDLL(str(library));U=C.c_uint64;report={};new_arrays=[];objects=[]
    fn=lib.collection_metadata;fn.argtypes=[C.c_void_p]+[U]*4+[C.c_uint32]*2
    for address,info in m.CLASSES.items():
        exp=n(state,address+8);count=4 if info['name']=='OSSet' else 2
        buf=C.create_string_buffer(40)
        fn(buf,sign(info['meta_vtable'],address,0xcda1),exp,m.array.SUPER,info['literal'],info['size'],count)
        assert buf.raw==get(state,address,40),info['name']
        assert get(state,exp,24)==bytes(24)
    ctx=n(state,m.array.STALLED);classes=n(state,ctx+24)
    expected_ctx=bytearray(get(before,ctx,32));expected_ctx[16:20]=(3).to_bytes(4,'little')
    expected_classes=bytearray(get(before,classes,80))
    expected_classes[8:16]=(m.B+0xaba1918).to_bytes(8,'little')
    expected_classes[16:24]=(m.B+0xaba18a0).to_bytes(8,'little')
    assert bytes(expected_ctx)==get(state,ctx,32) and bytes(expected_classes)==get(state,classes,80)
    old_array_meta=bytearray(get(before,m.array.META,40));old_array_meta[36:40]=(19).to_bytes(4,'little')
    assert bytes(old_array_meta)==get(state,m.array.META,40)
    assert n(state,m.array.SUPER+36,4)==4
    report['C_two_full_metadata_expansions_and_preserved_real_registration_context']=True

    fn=lib.collection_set;fn.argtypes=[C.c_void_p,U,U]
    for offset,capacity in SETS:
        address=field(offset);members=n(state,address+24);buf=C.create_string_buffer(32)
        fn(buf,sign(m.B+0x7a92730,address,0xcda1),members)
        assert buf.raw==get(state,address,32),hex(offset)
        new_arrays.append((members,capacity));objects.append(address)
    new_arrays.extend((field(offset),capacity) for offset,capacity in ARRAYS)
    fn=lib.collection_array;fn.argtypes=[C.c_void_p,U,U,C.c_uint32]
    for address,capacity in new_arrays:
        token=n(state,address+32)
        data,ok=m.s.authenticate48(token,m.s.blend(address+32,0xfeb9),*m.dt.start.init.KEYS['DA'],algorithm='qarma5',version='base')
        assert ok and token==sign(data,address+32,0xfeb9)
        assert any(a['address']==data and a['size']==capacity*8 for a in final['allocations'])
        assert get(state,data,capacity*8)==bytes(capacity*8)
        buf=C.create_string_buffer(40);fn(buf,sign(m.B+0x7a90c18,address,0xcda1),token,capacity)
        assert buf.raw==get(state,address,40),(hex(address),capacity)
        objects.append(address)
    fn=lib.collection_ordered;fn.argtypes=[C.c_void_p,U,U,U]
    for offset,callback in ORDERED:
        address=field(offset);data=n(state,address+24)
        signed=(m.s.qarma.sign_canonical48(callback,0xbcad,*m.dt.start.init.KEYS['IA'],algorithm='qarma5',version='base') if callback else 0)
        assert get(state,data,1024)==bytes(1024)
        assert any(a['address']==data and a['size']==1024 for a in final['allocations'])
        buf=C.create_string_buffer(72);fn(buf,sign(m.B+0x7a92258,address,0xcda1),data,signed)
        assert buf.raw==get(state,address,72),hex(offset)
        objects.append(address)
    assert len(objects)==len(set(objects))==24 and len(new_arrays)==18
    buf=C.create_string_buffer(256);lib.collection_request_buffer.argtypes=[C.c_void_p]
    lib.collection_request_buffer(buf);assert buf.raw==get(state,field(0x438),256)
    assert get(state,field(0x4e8),24)==bytes(24)
    assert n(state,m.B+0xaba38b8)-n(before,m.B+0xaba38b8)==9552
    assert n(state,m.B+0xaba38c0)-n(before,m.B+0xaba38c0)==992
    report['C_all_four_sets_eighteen_arrays_two_ordered_sets_and_all_backings']=True
    report['C_complete_request256B_typed24B_and_exact_accounting']=True

    offsets=[o for o,_ in SETS]+[o for o,_ in ARRAYS]+[o for o,_ in ORDERED]+[0x438,0x4e8]
    fn=lib.collection_driver;fn.argtypes=[C.c_void_p,C.c_void_p,C.c_uint,C.POINTER(U),C.c_void_p,C.c_void_p]
    expected=C.create_string_buffer(m.ctor.SIZE)
    fn(expected,C.create_string_buffer(get(before,m.ctor.OBJECT,m.ctor.SIZE),m.ctor.SIZE),m.ctor.SIZE,
        (U*len(offsets))(*(field(o) for o in offsets)),
        C.create_string_buffer(get(state,m.B+0x73265b8,8),8),C.create_string_buffer(get(state,m.B+0x73266e0,16),16))
    actual=get(state,m.ctor.OBJECT,m.ctor.SIZE)
    assert expected.raw==actual,[(hex(i),a,b) for i,(a,b) in enumerate(zip(expected.raw,actual)) if a!=b][:40]
    assert get(state,m.dt.start.PROVIDER,m.dt.start.init.PROVIDER_SIZE)==get(before,m.dt.start.PROVIDER,m.dt.start.init.PROVIDER_SIZE)
    report['C_entire_H11_driver_e380_bytes_and_provider_unchanged']=True

    checks=json.loads((output/'checks.json').read_text())
    phases=[json.load(gzip.open(output/p['checkpoint'],'rt')) for p in checks['phases']]
    trace=[t for p in phases for t in p['result']['trace']];pcs=[t['pc'] for t in trace]
    stores=[t for p in phases for t in p['trace'] if t['op']=='store']
    for offset in offsets:
        matches=[t for t in stores if t['address']==m.ctor.OBJECT+offset and t['width']==8 and t['value']==field(offset)]
        assert len(matches)==1 and m.B+0x8eb1404<=matches[0]['pc']<=m.B+0x8eb182c,hex(offset)
        assert all(m.ctor.OBJECT+offset+i in state.written for i in range(8))
    assert any(t['pc']==m.B+0x85bdc84 and t['address']==m.B+0xaba1918 for t in stores)
    assert any(t['pc']==m.B+0x85b9550 and t['address']==m.B+0xaba18a0 for t in stores)
    cursor=0
    for pc in (0x85be02c,0x85bdc08,0x85bdc84,0x8eb1404,0x8eb149c,0x85b950c,
            0x85b9550,0x8eb14a0,0x8eb1578,0x8eb168c,0x8eb16a0,0x8eb182c,0x8eb18e8,0x8eb3168):
        cursor=pcs.index(m.B+pc,cursor)+1
    assert checks['stop']==dict(kind='returned',pc=m.B+0x8eb316c) and frame['pc']==m.B+0x8eb316c
    assert m.B+0x8eb316c not in pcs and m.B+0x8eb1904 not in pcs
    assert frame['x'][0]==m.ctor.OBJECT and incoming==final['parent']['consumer_frame']
    # The original full initializer's callee-saved slots were retained since
    # the accepted first path query; compare its actual return directly.
    original=m.dt.load(q/'ane-driver-device-tree/published-plane.json.gz')[0]['consumer_frame']
    sp=original['sp'];expected_saved={28:0x40,27:0x48,26:0x50,25:0x58,24:0x60,23:0x68,
        22:0x70,21:0x78,20:0x80,19:0x88,29:0x90}
    assert frame['sp']==sp+0xa0
    assert all(frame['x'][r]==n(before,sp+offset) for r,offset in expected_saved.items())
    assert all(state.memory[a]==v for a,v in before.memory.items() if
        0x740000<=a<0x748000 or 0xd00000<=a<0xd10000 or 0xe00000<=a<0xe10000)
    report['real_driver_publisher_PCs_full_initializer_RETAB_SP_and_callee_saved']=True

    kc=m.ctor.KC(kernel);assert all(kc.word(t['pc'])[0].hex()==t['bytes']==code[t['pc']].hex() for t in trace)
    assert all(m.B+0x7ae4e60+j not in state.memory for j in range(8))
    assert all(m.B+0x7c2cb30+j not in state.memory for j in range(8))
    assert any(p['result']['stop']['pc']==m.B+0x802711c for p in phases)
    assert sum(v['service'].startswith('new batch compiler declaration') for v in final['services'])==2
    assert n(state,m.B+0xab3f41a,1)==0x40
    assert n(state,m.B+0x7a92868)==0
    assert m.B+0x808a2f8 not in pcs
    report['original_KC_words_two_new_C_checked_typed_views_and_retained_native_boundaries']=True
    m.save(output/'restore-check.json.gz',state,frame,parent=final['parent'])
    _,again,returned=m.load(output/'restore-check.json.gz')
    assert again.memory==state.memory and again.written==state.written and returned==frame
    report['exact_full_Bus_Frame_provenance_restore']=True
    report.update(status='PASS',saved_original_instructions=checks['instructions'],phases=len(phases),
        target_instructions_reexecuted=0,old_inputs_reexecuted=0,initializer_complete=True,
        next_pc=hex(frame['pc']),next_call='original BL8eb1904 initializeANESoCConfig, same driver/provider/registry',
        native_lifecycle='retained explicit tracking/allocator/registration contracts; live zone policy and postModLoad remain external')
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    check(**vars(p.parse_args()))
