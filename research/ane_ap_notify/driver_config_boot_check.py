"""Offline checks of the new saved PE/DT/config execution, with independent C."""
import argparse,ctypes as C,gzip,json,subprocess
from pathlib import Path
import driver_config_boot as m


def read_json(path):
    with gzip.open(path,'rt') if path.suffix=='.gz' else path.open() as stream:return json.load(stream)


def build_reference(output):
    root=m.ctor.ROOT.parent/'recovered-artifacts/sources/xnu-xnu-10063.141.1'
    include=output/'include/pexpert';(include/'arm').mkdir(parents=True,exist_ok=True)
    for name in ('consistent_debug.h','protos.h'):(include/'arm'/name).write_text('/* header-only layout dependency; no runtime implementation */\n')
    (include/'pexpert.h').write_text('#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\ntypedef int boolean_t;\n#define TRUE 1\n#define FALSE 0\nchar *PE_boot_args(void);\n')
    (include/'device_tree.h').write_text('typedef void *DTEntry;\nenum {kSuccess=0};\n'
        'static inline int SecureDTLookupEntry(DTEntry a,const char*b,DTEntry*c){(void)a;(void)b;(void)c;abort();}\n'
        'static inline int SecureDTGetProperty(DTEntry a,const char*b,void**c,unsigned*d){(void)a;(void)b;(void)c;(void)d;abort();}\n')
    library=output/'driver_config_boot.so'
    command=['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-I'+str(output/'include'),
        '-DBOOT_HEADER_SOURCE="'+str(root/'pexpert/pexpert/arm64/boot.h')+'"',
        '-DBOOTARGS_SOURCE="'+str(root/'pexpert/gen/bootargs.c')+'"',
        str(Path(m.__file__).with_suffix('.c')),str(m.ctor.ROOT/'research/ane_sender/program_variant.c'),
        str(m.ctor.ROOT/'research/ane_ap_notify/config_finish.c'),'-o',str(library)]
    built=subprocess.run(command,text=True,capture_output=True)
    (output/'build-reference.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    return C.CDLL(str(library)),command,root


def check(kernel,output):
    saved,state,frame,code=m.restore(output/'current.json.gz')
    checks=read_json(output/'checks.json');source=read_json(output/'source.json')
    assert frame['pc']==m.ctor.RETURN
    before,initial,_=m.load(output/'provider-ane-type-imported.json.gz')
    get=lambda address,width:bytes(state.memory[address+j] for j in range(width))
    num=lambda address,width=8:int.from_bytes(get(address,width),'little')
    driver=m.ctor.OBJECT;provider=m.dt.start.PROVIDER
    assert driver==0x490000 and provider==0x4b0000 and num(driver+0x1f0)==provider
    assert get(driver,8)==bytes(initial.memory[driver+j] for j in range(8))
    assert get(provider,8)==bytes(initial.memory[provider+j] for j in range(8))
    pending=before['pending_original_start_frame']
    assert pending['pc']==m.B+0x802dc28 and pending['sp']<0x800000<frame['sp']
    original_stack=[a for a in initial.memory if 0x740000<=a<0x758000]
    assert all(initial.memory[a]==state.memory[a] for a in original_stack)
    pe=read_json(output/'PE-pointer-published.json.gz')
    native_pe=read_json(output/'native-PE-successor-missing.json.gz')
    assert num(m.B+0x7ad5568)==m.BOOT and get(m.BOOT+0x6c,1)==b'\0'
    assert [a for a in state.memory if m.BOOT<=a<m.BOOT+0x500]==[m.BOOT+0x6c]
    assert native_pe['result']['stop']==dict(kind='memory',pc=m.B+0x8702eb4,address=m.BOOT+0x60,width=8,first_missing=m.BOOT+0x60)
    _,_,nodes=m.project_tree(m.ctor.ROOT.parent/'recovered-artifacts/firmware/DeviceTree.j717ap.im4p.payload')
    prop=nodes['/device-tree/arm-io/ane']['ane-type'];assert prop==bytes.fromhex('00010000')
    assert num(m.B+0x7a65270,4)==int.from_bytes(nodes['/device-tree/arm-io']['chip-revision'],'little')==0
    assert num(driver+0x15c,4)==0x100 and num(driver+0xe118,4)==0xc0
    data=0x1243000;backing=0x1244000
    assert num(data+0xc,4)==4 and num(data+0x10,4)==4 and num(data+0x14,4)==16
    assert get(backing,4)==prop and num(data+8,4)==0x10001
    # Verify the entire new driver window and96B sensor table independently,
    # using existing readable C functions on this Bus's actual pre-call bytes.
    lib,command,public=build_reference(output)
    for name in ('ane_boot_command_offset','ane_boot_dt_pointer_offset','ane_boot_dt_length_offset'):
        getattr(lib,name).restype=C.c_size_t
    assert [getattr(lib,name)() for name in ('ane_boot_command_offset','ane_boot_dt_pointer_offset','ane_boot_dt_length_offset')]==[0x6c,0x60,0x68]
    parser=lib.ane_boot_lookup;parser.argtypes=[C.c_char_p,C.c_char_p,C.POINTER(C.c_uint32)]
    untouched=C.c_uint32(0xa19ec0de);assert parser(b'',b'aneType',C.byref(untouched))==0 and untouched.value==0xa19ec0de
    clone=dict(initial.memory)
    window=C.create_string_buffer(bytes(clone[driver+j] for j in range(0xe380)),0xe380)
    lib.ane_boot_config_inputs.argtypes=[C.c_void_p,C.c_uint32]
    lib.ane_boot_config_inputs(window,int.from_bytes(prop,'little'))
    clone.update((driver+j,b) for j,b in enumerate(window.raw))
    image=m.registry.image_binding(kernel)[2]
    READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint)
    WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint)
    class Bus(C.Structure):_fields_=[('context',C.c_void_p),('read',READ),('write',WRITE)]
    class Request(C.Structure):_fields_=[('type_view',C.c_uint64),('bytes',C.c_uint64)]
    def read(_,address,destination,width):
        value=bytes(clone[address+j] if address+j in clone else image.raw_byte(address+j) for j in range(width))
        C.memmove(destination,value,width);return 1
    def write(_,address,pointer,width):clone.update((address+j,b) for j,b in enumerate(C.string_at(pointer,width)));return 1
    read_callback,write_callback=READ(read),WRITE(write);bus=Bus(None,read_callback,write_callback);request=Request()
    lib.ane_t8132_config_prefix.argtypes=[C.POINTER(Bus),C.c_uint64,C.POINTER(Request)]
    assert lib.ane_t8132_config_prefix(C.byref(bus),driver,C.byref(request))==1
    assert request.type_view==m.B+0x7c2efc0 and request.bytes==96
    window=C.create_string_buffer(bytes(clone[driver+j] for j in range(0xe380)),0xe380)
    table_pointer=num(driver+0x35c8);matching=num(driver+0x388);table=C.create_string_buffer(96)
    literal=lambda address,width:bytes(image.raw_byte(address+j) for j in range(width))
    constants=literal(m.B+0x73267e0,16)+literal(m.B+0x73267f0,16)+literal(m.B+0x7326800,16)+literal(m.B+0x73265f8,8)
    name=literal(m.B+0x731d483,16).split(b'\0',1)[0];assert name==b'AppleH16CamIn'
    lib.ane_config_finish.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_uint64,C.c_void_p,C.c_char_p]
    assert lib.ane_config_finish(window,table,table_pointer,matching,constants,name)==1
    actual=get(driver,0xe380)
    differences=[hex(j) for j,(a,b) in enumerate(zip(window.raw,actual)) if a!=b]
    assert not differences,differences
    assert table.raw==get(table_pointer,96)
    assert matching==0x124c000 and table_pointer==0x1249000
    key_global=m.B+0xaba2c60;assert num(key_global)==saved['pool']['IONameMatch']
    # Check every newly executed target word against the target image, plus
    # selected true publishers/consumers. This reads saved runs, no guest runs.
    kc=m.ctor.KC(kernel);words={};stores=[];instructions=0;seen=set();phase_receipts=[]
    for row in checks['phases']:
        phase=read_json(output/row['checkpoint']);result=phase['result'];instructions+=result['retired_instructions']
        assert result['retired_instructions']==row['instructions']
        for ins in result['trace']:
            pc=ins['pc'];words.setdefault(pc,kc.word(pc)[0]);assert words[pc].hex()==ins['bytes'],hex(pc)
            seen.add(pc)
        stores.extend(r for r in phase['trace'] if r['op']=='store')
        phase_receipts.append(dict(checkpoint=row['checkpoint'],instructions=row['instructions'],stop=row['stop']))
    assert instructions==29550==checks['instructions']
    for pc in (0x8702eb0,0x87013a4,0x815c300,0x8587128,0x861a308,0x85c0adc,0x8eb1904,0x8eb3020,0x8eb3040):assert m.B+pc in seen,hex(pc)
    def wrote(pc,address,width,value):
        assert any(r['pc']==m.B+pc and r['address']==address and r['width']==width and r['value']==value for r in stores),(hex(pc),hex(address))
    wrote(0x8702eb0,m.B+0x7ad5568,8,m.BOOT)
    wrote(0x815c300,m.B+0x7a65270,4,0)
    wrote(0x861a308,key_global,8,num(key_global))
    retained=[r for r in saved['services'] if r['service']=='finite pool lookup hit original native CAS retain before method return']
    assert any(r['symbol']==saved['pool']['ane-type'] and r['after']==r['before']+1 for r in retained)
    assert all(driver+0x15c+j in state.written for j in range(4))
    # Snapshot restoration preserves original Frame, all sparse bytes and the
    # persistent written set; no guest instruction is called for this check.
    restored=m.load(output/'current.json.gz');assert restored[1].memory==state.memory and restored[1].written==state.written and restored[2]==frame
    corrected=sum(read_json(output/file)['superseded_new_instructions'] for file in ('corrected-lookup-attempt.json','corrected-lock-attempt.json'))
    report=dict(status='PASS',new_original_instructions=instructions,phases=len(checks['phases']),unique_original_words=len(words),
        complete_new_config_method=True,driver=hex(driver),provider=hex(provider),ane_type=hex(num(driver+0x15c,4)),variant=hex(num(driver+0xe118,4)),
        C=dict(public_XNU=str(public),public_version='10063.141.1 header/parser; target10063.142.1 words checked',command_line_offset='0x6c',
            empty_aneType_result=0,destination_untouched=True,full_driver_bytes=0xe380,table_bytes=96,all_equal=True,build_command=command),
        OSData=dict(address=hex(data),backing=hex(backing),bytes=prop.hex(),object=get(data,40).hex()),
        actual_matching_dictionary=hex(matching),actual_IONameMatch_global=hex(key_global),copied_device_name=name.decode(),
        original_live_start_config=dict(checkpoint='original-config-after-boot-input.json.gz',frame=pending,preserved_stack_bytes=len(original_stack),returned=False),
        full_native_PE=dict(checkpoint='native-PE-successor-missing.json.gz',stop=native_pe['result']['stop'],complete=False),
        corrected_new_attempt_instructions=corrected,old_inputs_reexecuted=0,restore_equal=True,
        functional_services='explicit fresh allocation/metadata counters, detached intern and registry rwlock; native stops preserved',
        target_word_receipts=phase_receipts)
    (output/'independent-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    checks.update(status='FULL_CONFIG_METHOD_RETURNED',new_DT_config_method=True,new_DT_config_returned=True,original_config_returned=False,
        independent_checks='independent-checks.json',native_PE_complete=False)
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    source['method_ABI']='PE sparse BootArgs publisher; archived DT parser/chip_revision component; target provider setProperty(bytes); new full initializeANESoCConfig on independent stack'
    source['resume_code_policy']='native allocator, pool and registry rwlock probes remain excluded as service implementations'
    (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    experiment=read_json(output/'experiment.json');experiment['result']={k:report[k] for k in ('status','new_original_instructions','phases','complete_new_config_method','ane_type','variant','old_inputs_reexecuted')}
    (output/'experiment.json').write_text(json.dumps(experiment,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','new_original_instructions','phases','unique_original_words','complete_new_config_method','ane_type','variant','corrected_new_attempt_instructions','old_inputs_reexecuted')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','output'):p.add_argument('--'+key,type=Path,required=True)
    check(**vars(p.parse_args()))
