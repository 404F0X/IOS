"""Only new saved-state C/provenance checks; executes no prior guest path."""
import argparse,ctypes as C,gzip,json,subprocess
from pathlib import Path
import driver_registry as m


def check(artifacts,q,output):
    final,state,frame=m.load(output/'completed-init.json.gz')
    original=q/'ane-driver-initialization/real-H11-init-to-registry-runtime-flags.json.gz'
    old,before,abi,compact,bus,arch=m.init.load_checkpoint(original,artifacts)
    get=lambda st,a,n:bytes(st.memory[a+j] for j in range(n))
    library=output/'driver_registry.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(library),str(Path(__file__).with_name('driver_registry.c'))],check=True)
    # The C model is a sibling of this checker, sharing its prefix.
    function=C.CDLL(str(library)).driver_registry_model
    function.argtypes=[C.c_void_p]*8+[C.POINTER(m.s.U),m.s.U,m.s.U]
    driver=C.create_string_buffer(m.ctor.SIZE);raw=C.create_string_buffer(get(before,m.ctor.OBJECT,m.ctor.SIZE),m.ctor.SIZE)
    exp=C.create_string_buffer(32);lock=C.create_string_buffer(40)
    prop=C.create_string_buffer(40);reg=C.create_string_buffer(40)
    svc=C.create_string_buffer(64);group=C.create_string_buffer(0x58)
    vptrs=[]
    for address in (m.PROPERTY,m.REGISTRY):
        signed=m.number(state,address)
        pointer,ok=m.s.authenticate48(signed,m.s.blend(address,0xcda1),*m.init.KEYS['DA'],algorithm='qarma5',version='base')
        assert ok and pointer==m.B+0x7a912d0
        vptrs.append(signed)
    storage_tokens=[m.s.qarma.sign_canonical48(storage,m.s.blend(address+0x20,0xa486),
        *m.init.KEYS['DA'],algorithm='qarma5',version='base')
        for address,storage in [(m.PROPERTY,m.PROPDATA),(m.REGISTRY,m.REGDATA)]]
    assert [m.number(state,address+0x20) for address in (m.PROPERTY,m.REGISTRY)]==storage_tokens
    addresses=(m.s.U*8)(m.REGEXP,m.LOCK,m.PROPERTY,m.REGISTRY,m.SERVICEEXP,m.GROUP,*storage_tokens)
    assert function(driver,raw,exp,lock,prop,reg,svc,group,addresses,*vptrs)==1
    for buffer,address,size in [(driver,m.ctor.OBJECT,m.ctor.SIZE),(exp,m.REGEXP,32),
        (lock,m.LOCK,40),(prop,m.PROPERTY,40),(reg,m.REGISTRY,40),(svc,m.SERVICEEXP,64),(group,m.GROUP,0x58)]:
        assert buffer.raw==get(state,address,size),('independent C full object bytes',hex(address))
    incoming=old['initial_frame']
    assert frame['x'][19:30]==[int(v,16) for v in incoming['x'][19:30]]
    assert frame['sp']==int(incoming['sp'],16) and frame['x'][0]==1
    stores=[]
    for path in sorted(output.glob('phase-*.json.gz')):
        with gzip.open(path,'rt') as stream:phase=json.load(stream)
        stores.extend(row for row in phase['trace'] if row['op']=='store')
    for offset,pc,value in [(0x10,0x85fb4d0,m.REGEXP),(0x18,0x85fb6e4,m.REGISTRY),
        (0x20,0x85fb5bc,m.PROPERTY),(0x28,0x861304c,m.SERVICEEXP)]:
        assert any(row['pc']==m.B+pc and row['address']==m.ctor.OBJECT+offset and row['value']==value for row in stores)
        assert all(m.ctor.OBJECT+offset+j in state.written for j in range(8))
    assert any(row['pc']==m.B+0x802b640 and row['address']==m.B+0xab2c400 and row['value']==0x17 for row in stores)
    assert any(row['pc']==m.B+0x802b680 and row['address']==m.B+0xab2c400 and row['value']==0 for row in stores)
    # Actual prior provider publication is a separate saved fixture used only
    # to check persistence. Its RAM is never merged into the new init Bus.
    published=q/'ane-driver-initialization/real-provider-cast-publication-to-initializer-guard.json.gz'
    saved,provenance,abi,pframe,pbus,parch=m.init.load_checkpoint(published,artifacts)
    provider=m.number(provenance,m.ctor.OBJECT+0x1f0)
    assert any(row['op']=='store' and row['pc']==m.B+0x8eb3158 and row['address']==m.ctor.OBJECT+0x1f0 for row in provenance.trace)
    provenance.trace=[]
    assert provenance.load(m.ctor.OBJECT+0x1f0,8,m.B+0x8eb194c)==provider
    m.save(output/'persistent-provider-provenance.json.gz',provenance,m.raw_frame(saved['frame']),
        role='independent saved fixture serialization check; never imported into completed-init Bus')
    _,restored,_=m.load(output/'persistent-provider-provenance.json.gz')
    restored.trace=[]
    assert restored.load(m.ctor.OBJECT+0x1f0,8,m.B+0x8eb194c)==provider
    before.trace=[]
    try:before.load(m.ctor.OBJECT+0x1f0,8,m.B+0x8eb194c)
    except m.s.NeedInput as exc:assert exc.detail['kind']=='uninitialized_native_field'
    else:raise AssertionError('raw zero storage must not publish provider')
    report=dict(status='PASS',independent_C_full_driver_and_six_objects=True,
        actual_registry_field_store_PCs=True,actual_group_CASA_CASL_stores=True,
        init_return_callee_saved_and_SP_preserved=True,unified_dictionary_PACDA_authenticated=True,
        dictionary_entry_buffers_independent_PACDA_equal=True,
        persistent_provider_source_survives_trace_clear=True,persistent_source_checkpoint_roundtrip=True,
        raw_zero_provider_rejected=True,target_instructions_reexecuted=0,old_guest_checks_reexecuted=0)
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('artifacts','q','output'):p.add_argument('--'+key,type=Path,required=True)
    check(**vars(p.parse_args()))
