"""Independent C and saved original-word checks for only the new lifecycle."""
import argparse,copy,ctypes as C,gzip,json,subprocess
from pathlib import Path
import driver_start as m


def bytes_at(state,address,size):return bytes(state.memory[address+j] for j in range(size))


def check(artifacts,q,output):
    library=output/'driver_start.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(library),str(Path(__file__).with_name('driver_start.c'))],check=True)
    lib=C.CDLL(str(library));report={}
    _,before,initial=m.load(output/'fresh-provider-input.json.gz')
    _,constructed,_=m.load(output/'constructed-provider.json.gz')
    errors=[]
    def protect(fn,result=None):
        try:
            value=fn()
            if result is not None:result[0]=value
            return 1
        except BaseException as exc:errors.append(exc);return 0
    @m.s.READ
    def read(ctx,pc,address,width,result):return protect(lambda:before.load(address,width,pc),result)
    @m.s.WRITE
    def write(ctx,pc,address,width,value):return protect(lambda:before.store(address,width,value,pc))
    @m.ctor.inherited.PAC
    def arch(ctx,pc,pointer,modifier,result):
        assert pc in (m.B+0x86194e4,m.B+0x88b09b8)
        return protect(lambda:m.s.qarma.sign_canonical48(pointer,modifier,*m.init.KEYS['DA'],
            algorithm='qarma5',version='base'),result)
    env=m.ctor.inherited.Environment(None,read,write,arch)
    fn=lib.ane_provider_construct;fn.argtypes=[C.POINTER(m.ctor.inherited.Environment),m.s.U]
    assert fn(C.byref(env),m.PROVIDER)==1
    assert not errors,errors
    persistent=lambda state:{a:b for a,b in state.memory.items() if not 0x750000<=a<0x758000}
    assert persistent(before)==persistent(constructed),'new provider constructor C complete persistent RAM'
    report['provider_original_constructor_independent_C_full_persistent_RAM']=True

    initialized,provider,_=m.load(output/'initialized-provider.json.gz')
    obj=initialized['provider_objects']
    _,parent,_=m.registry.load(q/'ane-driver-registry/completed-init.json.gz')
    vptrs=[];buffers=[]
    for address,storage in [(obj['PROPERTY'],obj['PROPDATA']),(obj['REGISTRY'],obj['REGDATA'])]:
        vptr=m.s.qarma.sign_canonical48(m.B+0x7a912d0,m.s.blend(address,0xcda1),*m.init.KEYS['DA'],algorithm='qarma5',version='base')
        signed=m.s.qarma.sign_canonical48(storage,m.s.blend(address+0x20,0xa486),*m.init.KEYS['DA'],algorithm='qarma5',version='base')
        assert m.registry.number(provider,address)==vptr and m.registry.number(provider,address+0x20)==signed
        vptrs.append(vptr);buffers.append(signed)
    raw=C.create_string_buffer(m.ctor.SIZE)
    C.memmove(raw,bytes_at(constructed,m.PROVIDER,m.init.PROVIDER_SIZE),m.init.PROVIDER_SIZE)
    body=C.create_string_buffer(m.ctor.SIZE);exp=C.create_string_buffer(32);lock=C.create_string_buffer(40)
    prop=C.create_string_buffer(40);reg=C.create_string_buffer(40);svc=C.create_string_buffer(64);group=C.create_string_buffer(0x58)
    args=(m.s.U*8)(obj['REGEXP'],obj['LOCK'],obj['PROPERTY'],obj['REGISTRY'],obj['SERVICEEXP'],m.registry.GROUP,*buffers)
    fn=lib.driver_registry_model;fn.argtypes=[C.c_void_p]*8+[C.POINTER(m.s.U),m.s.U,m.s.U]
    assert fn(body,raw,exp,lock,prop,reg,svc,group,args,*vptrs)==1
    assert body.raw[:m.init.PROVIDER_SIZE]==bytes_at(provider,m.PROVIDER,m.init.PROVIDER_SIZE)
    for buffer,address in [(exp,obj['REGEXP']),(lock,obj['LOCK']),(prop,obj['PROPERTY']),(reg,obj['REGISTRY']),(svc,obj['SERVICEEXP'])]:
        assert buffer.raw==bytes_at(provider,address,len(buffer.raw)),hex(address)
    for address in (obj['PROPDATA'],obj['REGDATA']):assert bytes_at(provider,address,64)==bytes(64)
    lib.ane_start_mutex_count.argtypes=[C.c_uint32];lib.ane_start_mutex_count.restype=C.c_uint32
    old_count=m.registry.number(parent,m.registry.GROUP+0x10,4)
    assert m.registry.number(provider,m.registry.GROUP+0x10,4)==lib.ane_start_mutex_count(old_count)==4
    report['provider_complete_registry_init_independent_C_all_object_bytes_and_PACDA']=True

    saved,state,frame=m.load(output/'current-start.json.gz')
    _,before_start,_=m.load(output/'before-full-start.json.gz')
    raw=C.create_string_buffer(bytes_at(before_start,m.ctor.OBJECT,m.ctor.SIZE),m.ctor.SIZE)
    expected=C.create_string_buffer(m.ctor.SIZE)
    fn=lib.ane_start_driver;fn.argtypes=[C.c_void_p,C.c_void_p,m.s.U]
    fn(expected,raw,m.PROVIDER)
    assert expected.raw==bytes_at(state,m.ctor.OBJECT,m.ctor.SIZE),'entire driver, actual start only publishes provider'
    assert bytes_at(state,m.PROVIDER,m.init.PROVIDER_SIZE)==bytes_at(provider,m.PROVIDER,m.init.PROVIDER_SIZE)
    assert all(m.ctor.OBJECT+0x1f0+j in state.written for j in range(8))
    report['same_H11_identity_and_actual_provider_publication_C_full_driver']=True
    lib.ane_start_guard.argtypes=[m.s.U];lib.ane_start_guard.restype=m.s.U
    assert m.registry.number(state,m.GUARD)==lib.ane_start_guard(0xfedcba9876543210)==0xfedcba9876540010
    buf=C.create_string_buffer(32);lib.ane_start_path.argtypes=[C.c_void_p,C.c_uint,C.c_uint]
    assert lib.ane_start_path(buf,32,0)==frame['x'][0]==12
    assert buf.raw==bytes_at(state,frame['sp']+0x10,32)
    report['actual_guard_writer_and_complete_snprintf_independent_C']=True

    phases=[]
    for path in sorted(output.glob('phase-*.json.gz')):
        with gzip.open(path,'rt') as stream:phases.append(json.load(stream))
    trace=[row for phase in phases for row in phase['result']['trace']]
    pcs=[row['pc'] for row in trace]
    order=[0x8eb30a4,0x8eb3114,0x85cbe00,0x860acfc,0x857da14,0x88b08ac,0x8eb3158,0x8eb3164,0x8eb1308,0x8eb1384,0x8497994]
    cursor=0
    for pc in order:cursor=pcs.index(m.B+pc,cursor)+1
    assert m.B+0x8eb316c not in pcs and m.init.ctor.CONFIG not in pcs
    stores=[row for phase in phases for row in phase['trace'] if row['op']=='store']
    assert sum(row['pc']==m.B+0x8eb3158 and row['address']==m.ctor.OBJECT+0x1f0 and row['value']==m.PROVIDER for row in stores)==1
    assert any(row['pc']==m.B+0x814fe34 and row['address']==m.GUARD and row['value']==0xfedcba9876540010 for row in stores)
    assert frame['pc']==m.B+0x8eb1388 and frame['x'][26]==m.B+0xaba4208
    assert all(m.B+0xaba4208+j not in state.memory for j in range(8))
    # Source words were rebound before execution. Validate the new saved trace
    # against those actual bytes without executing any target path again.
    source=json.loads((output/'source.json').read_text())
    words={int(row['pc'],16):row['bytes'] for fn in source['functions'] for row in fn['words']}
    words.update((row['pc'],row['bytes']) for row in source['new_bindings'] if 'pc' in row)
    inherited=json.loads((q/'ane-driver-registry/source.json').read_text())
    words.update((row['pc'],row['bytes']) for row in inherited['new_words'])
    assert all(words[row['pc']]==row['bytes'] for row in trace)
    report['complete_start_entry_actual_call_order_and_KC_words']=True

    strict,native,_=m.load(output/'native-start-guard.json.gz')
    assert all(m.GUARD+j not in native.memory for j in range(8))
    assert strict['frame']['pc']==m.B+0x8eb30d4
    allocator=phases[0];pending=saved['pending_provider_allocation']
    assert pending['frame']==allocator['frame'] and pending['required']==allocator['result']['stop']
    assert pending['required']['pc']==m.B+0x8581254 and pending['required']['address']==m.B+0x7b51b5c
    native_ram={int(row['address'],16)+j:byte for row in allocator['memory'] for j,byte in enumerate(bytes.fromhex(row['data_hex']))}
    assert all(state.memory.get(a)==native_ram[a] for a in range(pending['frame']['sp'],0x752e00))
    assert all(state.memory[a]==value for a,value in parent.memory.items() if 0x740000<=a<0x748000)
    assert saved['parent']['returned_frame']==json.loads(gzip.open(q/'ane-driver-registry/completed-init.json.gz','rt').read())['frame']
    target=output/'restore-check.json.gz';m.save(target,state,frame,parent=saved['parent'])
    _,restored,returned=m.load(target)
    assert restored.memory==state.memory and restored.written==state.written and returned==frame
    _,restored,returned,code=m.restore(output/'current-start.json.gz')
    assert restored.memory==state.memory and restored.written==state.written and returned==frame
    assert all(code[row['pc']].hex()==row['bytes'] for row in trace)
    assert m.B+0x8026c54 not in code and m.B+0x8581240 in code
    report['parent_init_and_pending_native_allocator_stacks_preserved']=True
    report['strict_guard_boundary_and_full_checkpoint_restore']=True
    report.update(status='PASS',saved_original_instructions=sum(p['result']['retired_instructions'] for p in phases),
        target_instructions_reexecuted=0,old_checks_reexecuted=0,next_required='gIODTPlane producer at aba4208; initializer has not returned')
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('artifacts','q','output'):p.add_argument('--'+name,type=Path,required=True)
    check(**vars(p.parse_args()))
