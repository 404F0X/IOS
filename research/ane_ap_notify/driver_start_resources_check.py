"""Check only this new saved execution and independent C component outputs."""
import argparse,ctypes as C,gzip,json,subprocess,struct
from pathlib import Path
import driver_start_resources as m


def doc(path):
    with gzip.open(path,'rt') if path.suffix=='.gz' else path.open() as stream:return json.load(stream)


def check(kernel,output):
    saved,state,frame,code=m.restore(output/'current.json.gz')
    old,initial,incoming=m.load(output/'original-failure-IOSurface-metadata-missing.json.gz')
    first,returned,start_return=m.load(output/'original-start-returned.json.gz')
    published,pub,_=m.load(output/'provider-IODeviceMemory-published.json.gz')
    meta,metastate,_=m.load(output/'IOSurface-static-metadata-constructed.json.gz')
    checks=doc(output/'checks.json');w=published['workflow'];get=lambda st,a,n:bytes(st.memory[a+j] for j in range(n))
    n=lambda st,a,width=8:m.registry.number(st,a,width)
    sign=lambda value,address,div,key='DA':m.s.qarma.sign_canonical48(value,m.s.blend(address,div),*m.dt.start.init.KEYS[key],algorithm='qarma5',version='base')
    assert first['return_value']==0 and start_return['pc']==m.ctor.RETURN and incoming['pc']==m.B+0xa169024
    assert saved['workflow']['old_start_return']==0 and len(w['resources'])==len(w['descriptors'])==w['appended']==6
    assert saved['workflow']['get_memory_return']==w['descriptors'][0]
    assert old['keys']==saved['keys']==published['keys']
    libpath=output/'driver_start_resources.so'
    command=['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),str(m.ctor.ROOT/'research/avd/device_memory_init.c'),'-o',str(libpath)]
    build=subprocess.run(command,capture_output=True,text=True);(output/'build-reference.log').write_text(build.stdout+build.stderr)
    assert build.returncode==0,build.stderr
    lib=C.CDLL(str(libpath));U=C.c_uint64;P=C.c_void_p;u32=C.c_uint32
    lib.ane_resource_metadata.argtypes=[P,U,U,U,U,u32,u32]
    metadata=[]
    # Every field except the explicitly allocated expansion address is an
    # independent declaration argument or original metadata/PAC formula.
    classes=[(0xadf6390,0x7ea1990,0xaba40e8,0x7700e38,56),
        (0xadf63b8,0x7ea1ab8,0xadf6390,0x7700f40,120),
        (0xadf63e0,0x7ea1be0,0xaba40e8,0x7700f9f,24),
        (0xadf6408,0x7ea1d10,0xaba40e8,0x7700fe4,96),
        (0xadf6430,0x7ea1e38,0xaba40e8,0x7701100,104)]
    for off,vt,sup,name,size in classes:
        address=m.B+off;exp=n(metastate,address+8);buf=C.create_string_buffer(40)
        lib.ane_resource_metadata(buf,sign(m.B+vt,address,0xcda1),exp,m.B+sup,m.B+name,size,0)
        assert buf.raw==get(metastate,address,40),hex(address)
        assert get(metastate,exp,24)==bytes(24)
        metadata.append(hex(address))
    listener=n(returned,m.ctor.OBJECT+0x3b08);mutex=n(returned,listener+16);thread_call=n(returned,listener+40)
    lib.ane_resource_listener.argtypes=[P,U,U,U,U];buf=C.create_string_buffer(56)
    lib.ane_resource_listener(buf,sign(m.B+0x7ea1900,listener,0xcda1),listener,mutex,thread_call)
    assert buf.raw==get(returned,listener,56)
    lib.ane_resource_mutex.argtypes=[P,u32];buf=C.create_string_buffer(16)
    lib.ane_resource_mutex(buf,n(initial,m.registry.GROUP+4,4));assert buf.raw==get(returned,mutex,16)
    callback=m.s.qarma.sign_canonical48(m.B+0xa169120,0x73d8,*m.dt.start.init.KEYS['IA'],algorithm='qarma5',version='base')
    lib.ane_resource_thread_call.argtypes=[P,U,U,C.c_uint16];buf=C.create_string_buffer(128)
    lib.ane_resource_thread_call(buf,callback,listener,1);assert buf.raw==get(returned,thread_call,128)
    lib.ane_resource_start_error_driver.argtypes=[P,P,C.c_uint,U];buf=C.create_string_buffer(m.ctor.SIZE)
    lib.ane_resource_start_error_driver(buf,get(initial,m.ctor.OBJECT,m.ctor.SIZE),m.ctor.SIZE,listener)
    assert buf.raw==get(returned,m.ctor.OBJECT,m.ctor.SIZE)
    assert get(initial,m.dt.start.PROVIDER,m.dt.start.init.PROVIDER_SIZE)==get(returned,m.dt.start.PROVIDER,m.dt.start.init.PROVIDER_SIZE)
    assert n(returned,m.B+0xaba410c,4)==n(initial,m.B+0xaba410c,4)+1
    # Existing source-shaped complete physical init linked unchanged. Compare
    # each entire 176B object before the later OSArray tagged retain.
    lib.ane_resource_descriptor_construct.argtypes=[P,U]
    init=lib.avd_init_physical_one;init.argtypes=[P,U,P,u32,u32,U,u32,U];init.restype=C.c_int
    descriptor_rows=[]
    for index,row in enumerate(w['resources']):
        ds,dstate,_=m.load(output/('physical-descriptor-%d.json.gz'%index));address=w['descriptors'][index]
        assert ds['descriptor']==address and ds['resource']==row
        buf=C.create_string_buffer(176);lib.ane_resource_descriptor_construct(buf,sign(m.B+0x7a9b580,address,0xcda1))
        assert init(buf,address,struct.pack('<QQ',row['physical_address'],row['length']),1,0,0,0x820,0)==1
        assert buf.raw==get(dstate,address,176),index
        after=bytearray(buf.raw);after[8:12]=(0x10002).to_bytes(4,'little')
        assert bytes(after)==get(pub,address,176),index
        assert row['physical_address']==row['translation_range'][1]+row['dt_bus_address']-row['translation_range'][0]
        descriptor_rows.append(dict(index=index,address=hex(address),PA=hex(row['physical_address']),length=hex(row['length'])))
    assert descriptor_rows[0]['PA']=='0x500000000' and descriptor_rows[0]['length']=='0x2000000'
    array=w['array'];token=n(pub,array+32)
    storage,valid=m.s.authenticate48(token,m.s.blend(array+32,0xfeb9),*m.dt.start.init.KEYS['DA'],algorithm='qarma5',version='base');assert valid
    lib.ane_resource_array.argtypes=[P,U,U,u32,u32,u32,u32];buf=C.create_string_buffer(40)
    lib.ane_resource_array(buf,sign(m.B+0x7a90c18,array,0xcda1),token,6,6,0x10002,6)
    assert buf.raw==get(pub,array,40)
    assert get(pub,storage,48)==struct.pack('<6Q',*w['descriptors'])
    property_dict=n(pub,m.dt.start.PROVIDER+0x20);entries=n(pub,property_dict+32)&0xffffffffffff;count=n(pub,property_dict+20,4)
    assert n(pub,property_dict+32)==sign(entries,property_dict+32,0xa486)
    pairs=[struct.unpack('<QQ',get(pub,entries+i*16,16))for i in range(count)]
    assert pairs.count((w['key'],array))==1
    # Saved target original words and ordered production effects, no guest
    # replay or imports of any unrelated Bus object bytes.
    kc=m.ctor.KC(kernel);words={};pcs=[];stores=[];total=0
    for row in checks['phases']:
        phase=doc(output/row['checkpoint']);execution=phase['result'];total+=row['instructions']
        assert row['instructions']==execution['retired_instructions']
        for item in execution['trace']:
            pc=item['pc'];pcs.append(pc)
            if pc not in words:words[pc]=kc.word(pc)[0]
            assert words[pc].hex()==item['bytes'],hex(pc)
        stores.extend(a for a in phase['trace']if a['op']=='store')
    assert total==checks['instructions']
    for pc in (0xa16ba84,0xa16bbc0,0xa169024,0xa168edc,0xa16909c,0x85eddd0,0x8073ad4,
        0x8eb42c0,0x8eb42f8,0x86666d0,0x866683c,0x86670ac,0x8665664,0x866413c,
        0x8581bb0,0x85fb120,0x860130c,0x8eb30a4):assert m.B+pc in pcs,hex(pc)
    assert any(a['pc']==m.B+0x8eb42c0 and a['address']==m.ctor.OBJECT+0x3b08 and a['value']==listener for a in stores)
    assert any(a['address']==array+20 and a['value']==6 for a in stores)
    assert any(a['address']==entries+i*16+8 and a['value']==array for i in range(count)for a in stores)
    assert m.boot.BOOT+0x60 not in state.memory
    assert saved['result']['stop']==dict(kind='memory',pc=m.B+0x865e3b8,address=m.B+0x7ad2790,width=8,first_missing=m.B+0x7ad2790)
    assert m.B+0x7ad2790 not in state.memory and frame['x'][0]==w['descriptors'][0]
    assert frame['sp']>=0x1a00000 and start_return['sp']==0x753e00
    assert get(state,m.ctor.OBJECT,8)==get(initial,m.ctor.OBJECT,8)
    assert get(state,m.dt.start.PROVIDER,8)==get(initial,m.dt.start.PROVIDER,8)
    again=m.load(output/'current.json.gz');assert again[1].memory==state.memory and again[1].written==state.written and again[2]==frame
    report=dict(status='PASS',new_original_instructions=total,phases=len(checks['phases']),unique_words=len(words),old_inputs_reexecuted=0,
        original_start_return=0,IOSurface_metadata_C=metadata,listener_bytes_C=56,mutex_bytes_C=16,thread_call_bytes_C=128,
        original_error_driver_bytes_C=m.ctor.SIZE,physical_descriptor_C_bytes_each=176,resources=descriptor_rows,
        resource_array_C_bytes=40,resource_storage_C_bytes=48,actual_registry_property=hex(array),
        getDeviceMemoryWithIndex0=hex(saved['workflow']['get_memory_return']),new_start_entry=hex(m.B+0x8eb30a4),
        stop=saved['result']['stop'],stage=saved['stage'],restore_equal=True,C_command=command)
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    checks.update(status='PASS',independent_checks='independent-checks.json');(output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    experiment=doc(output/'experiment.json');experiment['result']={k:report[k]for k in ('status','new_original_instructions','phases','original_start_return','stage','old_inputs_reexecuted')}
    (output/'experiment.json').write_text(json.dumps(experiment,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({k:report[k]for k in ('status','new_original_instructions','phases','unique_words','original_start_return','stage','stop','old_inputs_reexecuted')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','output'):p.add_argument('--'+key,type=Path,required=True)
    check(**vars(p.parse_args()))
