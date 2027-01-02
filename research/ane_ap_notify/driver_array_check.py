"""Only new saved array states and original words; no guest execution."""
import argparse,ctypes as C,gzip,json,subprocess
from pathlib import Path
import driver_array as m


def check(kernel,q,output):
    saved,state,frame,code=m.restore(output/'current.json.gz')
    _,before,incoming,_=m.dt.restore(q/'ane-driver-device-tree/current.json.gz')
    _,meta,meta_frame=m.load(output/'constructed-metadata.json.gz')
    _,pre,pre_frame=m.load(output/'premodload.json.gz')
    get=lambda st,a,n:bytes(st.memory[a+j] for j in range(n))
    n=lambda st,a,w=8:m.registry.number(st,a,w)
    sign=lambda value,address,div:m.s.qarma.sign_canonical48(value,m.s.blend(address,div),*m.dt.start.init.KEYS['DA'],algorithm='qarma5',version='base')
    library=output/'driver_array.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),str(Path(__file__).with_name('driver_array.c'))],check=True)
    lib=C.CDLL(str(library));U=C.c_uint64;report={}
    ctx=n(state,m.STALLED);classes=n(state,ctx+24);exp=n(state,m.META+8)
    raw_meta=C.create_string_buffer(40);raw_ctx=C.create_string_buffer(32)
    raw_classes=C.create_string_buffer(80);raw_exp=C.create_string_buffer(24)
    fn=lib.array_metadata;fn.argtypes=[C.c_void_p]*4+[C.POINTER(U),U]
    fn(raw_meta,raw_ctx,raw_classes,raw_exp,(U*5)(m.META,classes,exp,m.NAME,m.SUPER),sign(m.B+0x7a90d68,m.META,0xcda1))
    for buf,address in ((raw_meta,m.META),(raw_ctx,ctx),(raw_classes,classes),(raw_exp,exp)):
        assert buf.raw==get(meta,address,len(buf.raw)),hex(address)
    expected=bytearray(raw_meta.raw);expected[36:40]=(1).to_bytes(4,'little')
    assert bytes(expected)==get(state,m.META,40)
    assert n(state,m.SUPER+0x24,4)==2
    assert n(meta,ctx+16,4)==1 and meta_frame['pc']==m.ctor.RETURN and meta_frame['sp']==0xe07f00
    assert pre_frame['pc']==m.ctor.RETURN and pre_frame['sp']==0xe03f00
    assert n(pre,ctx+16,4)==0 and get(pre,classes,80)==bytes(80)
    report['C_full_metadata_context_classes_expansion_and_instance_counters']=True

    array=n(state,m.ctor.OBJECT+0x3500);token=n(state,array+32)
    # 8581e08 MOVK x16,#feb9; 8581e10 PACDA x17,x16: ArrayPtrType.
    data,ok=m.s.authenticate48(token,m.s.blend(array+32,0xfeb9),*m.dt.start.init.KEYS['DA'],algorithm='qarma5',version='base')
    assert ok and token==sign(data,array+32,0xfeb9)
    assert any(a['address']==data and a['size']==8 for a in saved['allocations'])
    assert get(state,data,8)==bytes(8)
    buf=C.create_string_buffer(40);fn=lib.array_capacity_one;fn.argtypes=[C.c_void_p,U,U]
    fn(buf,sign(m.B+0x7a90c18,array,0xcda1),token)
    assert buf.raw==get(state,array,40)
    before_buf=C.create_string_buffer(get(before,m.ctor.OBJECT,m.ctor.SIZE),m.ctor.SIZE)
    out=C.create_string_buffer(m.ctor.SIZE);fn=lib.array_driver;fn.argtypes=[C.c_void_p,C.c_void_p,C.c_uint,U]
    fn(out,before_buf,m.ctor.SIZE,array)
    assert out.raw==get(state,m.ctor.OBJECT,m.ctor.SIZE)
    assert get(before,m.dt.start.PROVIDER,m.dt.start.init.PROVIDER_SIZE)==get(state,m.dt.start.PROVIDER,m.dt.start.init.PROVIDER_SIZE)
    assert n(state,m.B+0xaba38b8)==n(before,m.B+0xaba38b8)+112+8
    assert n(state,m.B+0xaba38c0)==n(before,m.B+0xaba38c0)+40
    report['C_full_array_buffer_driver_and_exact_accounting_deltas']=True

    checks=json.loads((output/'checks.json').read_text())
    phases=[json.load(gzip.open(output/r['checkpoint'],'rt')) for r in checks['phases']]
    trace=[e for p in phases for e in p['result']['trace']];pcs=[e['pc'] for e in trace]
    stores=[e for p in phases for e in p['trace'] if e['op']=='store']
    for pc,address,value in ((0x857e700,m.STALLED,ctx),(0x857d994,classes,m.META),
            (0x8582ee4,m.META,sign(m.B+0x7a90d68,m.META,0xcda1)),(0x8eb13f8,m.ctor.OBJECT+0x3500,array)):
        assert sum(e['pc']==m.B+pc and e['address']==address and e['value']==value for e in stores)==1
    cursor=0
    for pc in (0x857e6b4,0x857e700,0x8582e64,0x857d86c,0x857d994,0x8582ee4,
            0x858321c,0x8582924,0x85829ac,0x8583270,0x85832b0,0x8eb13f8,0x85be010):
        cursor=pcs.index(m.B+pc,cursor)+1
    assert m.B+0x8eb316c not in pcs and m.ctor.CONFIG not in pcs
    assert incoming['pc']==m.B+0x858321c and saved['parent']['consumer_frame']==incoming
    assert frame['pc']==m.B+0x85be02c and frame['x'][0]==m.B+0xaba1918 and n(state,m.ctor.OBJECT+0x34f8)==0
    assert all(state.memory[a]==v for a,v in before.memory.items() if 0x740000<=a<0x748000 or 0xd00000<=a<0xd10000)
    assert n(meta,m.B+0xab3f41a,1)==0x40 and n(state,m.B+0x7a90d50)==0
    assert m.B+0x8582ec0 not in pcs and m.B+0x808a2f8 not in pcs
    assert any(p['result']['stop']['pc']==m.B+0x8582e9c and all(m.B+0xab3f41a+j not in
        {int(r['address'],16)+k for r in p['memory'] for k in range(len(r['data_hex'])//2)} for j in range(1)) for p in phases)
    report['real_static_constructor_publishers_withCapacity_return_and_H11_store_order']=True

    kc=m.ctor.KC(kernel);assert all(kc.word(e['pc'])[0].hex()==e['bytes']==code[e['pc']].hex() for e in trace)
    source=json.loads((output/'source.json').read_text())
    assert hex(m.B+0x79c4020) in source['loader_initializer_candidates']
    assert all(m.B+0xaba1678+j not in state.memory for j in range(8))
    assert all(m.B+0x7ae4820+j not in state.memory for j in range(8))
    assert all(m.B+0xaba1918+j not in state.memory for j in range(8))
    assert any(p['result']['stop']['pc']==m.B+0x802711c for p in phases)
    report['exact_KC_words_static_init_fixup_and_native_frames_remain_missing']=True

    topology_path=q/'device-readonly-21G93-20261210T213116Z/device-tree-topology.json'
    topology=json.loads(topology_path.read_text())
    rows=[r for r in topology if '/arm-io/ane' in r['path']]
    assert [r['path'] for r in rows]==['/Root/device-tree/arm-io/ane'] and rows[0]['className']=='AppleARMIODevice'
    naming=dict(source=str(topology_path),existing_readonly_parse_only=True,matching_rows=rows,
        firmware_template_evidence='research/ane_sender/program_surface.md:97 /device-tree/arm-io/ane; ane,t8132exclave',
        path_queries=['/arm-io/ane'+str(i) for i in range(4)],
        applicability='the completed four-NULL/fallback1 branch is the fresh empty registry relation state, not evidence that target ANE is absent; saved target name is ane, with no numbered ane0..3 entries')
    (output/'dt-naming.json').write_text(json.dumps(naming,indent=2)+'\n')
    m.save(output/'restore-check.json.gz',state,frame,parent=saved['parent'])
    _,again,returned=m.load(output/'restore-check.json.gz')
    assert again.memory==state.memory and again.written==state.written and returned==frame
    report['saved_DT_ane_naming_scope_and_exact_restore']=True
    report.update(status='PASS',saved_original_instructions=checks['instructions'],phases=len(phases),
        target_instructions_reexecuted=0,old_checks_reexecuted=0,array=hex(array),metadata=hex(m.META),
        next_required=dict(pc=hex(frame['pc']),field=hex(m.B+0xaba1918),consumer='OSSet::withCapacity(1) metadata',
            native_policy='gIOKitDebug kIOTracking unknown; strict phase-010 retained, functional branch bit22 enabled',
            postModLoad='pending; class registered only in real produced preModLoad stalled array'))
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','q','output'):p.add_argument('--'+key,type=Path,required=True)
    check(**vars(p.parse_args()))
