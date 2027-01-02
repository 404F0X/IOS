"""Independent empty-command-line continuation of the saved CPU-policy frame.

Reuses the real PE pointer-publication block, not a successful parser service.
Only a NUL command line is new software input. Existing serialized DT bytes
and its uncommitted footprint callback are retained. Old checkpoints are read-only.
"""
import argparse
import ast
import copy
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import textwrap
import types

import permanent_zone_init as prior
import policy_startup as policy
import startup_log_runtime as logging
import thread_inventory as thread
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import Uc

v,s,B=prior.v,prior.s,prior.B
ENTRY,HANDOFF=B+0x8068d00,B+0x80590dc
PUBLISH,PUBLISHED=B+0x8702ea0,B+0x8702eb4
BOOT,PE=0x4d0000,B+0x7ad54c8
FIELDS=[(B+p,n) for p,n in ((0xab56a48,1),(0xab56a50,8),(0xab2c768,4),
    (0xab2c760,4),(0xab56988,4),(0xab5698c,4),(0xab56990,4),
    (0xab56998,8),(0xab569a0,8),(0xab569a8,8))]


class Policy(C.Structure):
    _fields_=[(n,C.c_uint64) for n in ('percentage','interval_ns','suppression_flags',
        'suppressed_disk_tier','wakeups_rate','wakeups_interval','ustackshots_pct',
        'iomon_limit_mb','iomon_interval_secs','io_telemetry_limit')]


def build(q,kernel,out):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts'
    raw,outer,image,_=v.image_binding(kernel)
    old=json.loads((q/'typed-task-footprint/source.json').read_text())
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    text=lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',
        "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    ns=dict(vars(v))
    exec(compile(ast.Module(body=[n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)],
        type_ignores=[]),str(lift),'exec'),ns)
    old_translate=ns['translate']
    def translate(i):
        if i.mnemonic=='sxtb':
            return ns['target'](i.reg_name(i.operands[0].reg),'(int64_t)(int8_t)('+ns['val'](i,i.operands[1])+')')
        if i.mnemonic=='ldursw':
            return ns['target'](i.reg_name(i.operands[0].reg),'(int64_t)(int32_t)load(s,'+ns['addr'](i,i.operands[1])+',4)')
        return old_translate(i)
    ns['translate']=translate
    script=(r77/'build.py').read_text()
    loop=next(n for n in ast.walk(ast.parse(script)) if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name) and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
    translator=textwrap.dedent(ast.get_source_segment(script,loop))
    spans=[('PE_bootArgs_publication_block',PUBLISH,PUBLISHED),
        ('cpumon_retained_continuation',ENTRY,B+0x8068e24),
        ('task_default_bootarg_queries',B+0x8058f9c,HANDOFF)]
    for name,entry in [('PE_parse_boot_argn_internal',B+0x870136c),('PE_get_default',B+0x8701ae0)]:
        spans.append((name,*thread.function_bounds(raw,outer,entry)))
    keep={'SecureDTLookupEntry','skipProperties','SecureDTGetPropertyRegion','skipTree','strcmp','memcpy'}
    spans += [(f['name'],int(f['entry'],16),int(f['end'],16)) for f in old['functions'] if f['name'] in keep]
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM);decoder.detail=True
    functions,lines=[],[]
    for name,a,z in spans:
        data=bytes(image.raw_byte(a+j) for j in range(z-a))
        ctx=dict(vars(v),ns=ns,raw=data,off=0,va=a,decoded=list(decoder.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translator,__file__+':R77','exec'),ctx)
        assert not ctx['unsupported'],ctx['unsupported']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=ctx['words']));lines+=ctx['cases']
    constants=list(old['constant_ranges'])
    for p in (0x705123a,0x7051250,0x705126b,0x705127f,0x7051298,0x70af8dc,
              0x70508bd,0x70508d7,0x70508f5,0x7050922,0x7050936,0x705094f):
        a=B+p;data=bytearray();j=0
        while image.raw_byte(a+j):data.append(image.raw_byte(a+j));j+=1
        constants.append(dict(address=hex(a),data=(data+b'\0').hex(),role='actual immutable queried string'))
    # These initialized C globals are read when the absent bootarg leaves them
    # unchanged. Preserve their target-image initial values as explicit inputs.
    initialized=[dict(address=hex(a),data=bytes(image.raw_byte(a+j) for j in range(n)).hex(),
        role='target image C initializer for task suppression policy') for a,n in FIELDS[2:4]]
    source=dict(functions=functions,constant_ranges=constants,initialized_globals=initialized,
        kernel=str(kernel),command_line='',command_line_provenance='independent software empty-string control',
        reused_publication='8702EA0..8702EB0; existing typed-policy-startup and typed_cold pattern',
        retained_DT='inherited serialized firmware tree; native runtime boot policy remains uncommitted')
    directory=out/'map';directory.mkdir()
    (directory/'map.h').write_bytes((r77/'map.h').read_bytes())
    (directory/'map.c').write_text((r77/'map.c').read_text().replace('step==100000','step==1000000'))
    (directory/'lifted.inc').write_text('\n'.join(lines)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions),indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    subprocess.run(['gcc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',str(Path(__file__).with_suffix('.c')),
        '-o',str(out/'readable.so')],check=True)
    return source


def dt_defaults(state):
    root=int.from_bytes(bytes(state.memory[B+0x7ad53d8+j] for j in range(8)),'little')
    end=int.from_bytes(bytes(state.memory[B+0x7ad53e8+j] for j in range(8)),'little')
    raw=bytes(state.memory[a] for a in range(root,end));found={}
    def node(at,parent):
        np,nc=struct.unpack_from('<II',raw,at);at+=8;properties={}
        for _ in range(np):
            name=raw[at:at+32].split(b'\0')[0].decode();size=struct.unpack_from('<I',raw,at+32)[0]
            properties[name]=raw[at+36:at+36+size];at=(at+36+size+3)&~3
        path=parent+'/'+properties['name'].split(b'\0')[0].decode()
        if path.endswith('/defaults'):found.update(properties)
        for _ in range(nc):at=node(at,path)
        return at
    assert node(0,'')==len(raw)
    return found


def run_case(q,out,source,name,readable):
    artifacts=Path(__file__).resolve().parents[3]/'recovered-artifacts';abi=s.load_abi(artifacts)
    parent=q/'typed-task-memory-continue'/name/'checkpoint.json.gz'
    saved,restored,pending=policy.restore(parent,source,abi)
    assert pending.pc==ENTRY and pending.error==1
    state=logging.State(memory=restored.memory,proofs=restored.proofs,trace=[],source=source)
    extents=tuple((int(r['address'],16),int(r['end'],16)) for r in saved['output_extents'])
    state.output_extents=(extents+((pending.sp-0x2000,pending.sp+0x100),(PE,PE+4),(PE+0xa0,PE+0xa8))+
        tuple((a,a+n) for a,n in FIELDS))
    assert BOOT+0x6c not in state.memory and not any(PE+0xa0+j in state.memory for j in range(8))
    state.memory[BOOT+0x6c]=0
    for row in source['initialized_globals']:
        a=int(row['address'],16);data=bytes.fromhex(row['data'])
        assert not any(a+j in state.memory for j in range(len(data)))
        state.memory.update((a+j,b) for j,b in enumerate(data))
    constants={a for row in source['constant_ranges'] for a in range(int(row['address'],16)&~4095,
        (int(row['address'],16)+len(bytes.fromhex(row['data']))+4095)&~4095,4096)}
    keys={k:tuple(int(x,16) for x in p) for k,p in saved['software_LAB_keys'].items()}
    words=[w for f in source['functions'] for w in f['words']]
    code={int(w[0],16):bytes.fromhex(w[1]) for w in words}
    sites={int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2]) for w in words
        if w[2] in ('pacibsp','retab','autibsp','pacia','blraa','mrs')}
    def engine(*args,**kwargs):
        machine=Uc(*args,**kwargs);native=machine.mem_map;mapped=set()
        outputs={p for a,z in state.output_extents for p in range(a&~4095,(z+4095)&~4095,4096)}
        def pages(a,n,*args,**kwargs):
            for page in set(range(a,a+n,4096))|constants|outputs:
                if page not in mapped:native(page,4096,*args,**kwargs);mapped.add(page)
        machine.mem_map=pages;return machine
    oracle=types.FunctionType(policy.original.__code__,dict(policy.original.__globals__,
        s=types.SimpleNamespace(Bus=prior.SerialBus),Uc=engine,
        Architecture=lambda st,si,ke:prior.Architecture(st,si,ke,{})))
    phases=[]
    def phase(label,frame,stop):
        state.trace=[];frame.error=frame.detail=0
        initial=copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame))
        bus=prior.SerialBus(state);arch=prior.Architecture(state,sites,keys,{})
        abi.Native(bus,arch,frame,out/'map/map.so').run(stop)
        required=bus.required or arch.required
        count=oracle(initial,code,sites,frame,state,keys)
        row=dict(name=label,new_original_instructions=count,stop=hex(frame.pc),required=required,
            full_Frame_RAM_ordered_accesses_equal=True,accesses=len(state.trace))
        phases.append(row);return row
    publisher=abi.Frame.from_buffer_copy(bytes(pending));publisher.pc=PUBLISH;publisher.x[19]=BOOT
    row=phase('publish-empty-command-line-pointer',publisher,PUBLISHED)
    assert row['required'] is None and publisher.error==0
    assert int.from_bytes(bytes(state.memory[PE+0xa0+j] for j in range(8)),'little')==BOOT
    defaults=dt_defaults(state)
    output=Policy()
    percent=defaults.get('kern.max_cpumon_percentage');interval=defaults.get('kern.max_cpumon_interval')
    seed=[int.from_bytes(bytes(state.memory[a+j] for j in range(n)),'little') for a,n in FIELDS[2:4]]
    readable.task_cpumon_defaults(bool(percent),int.from_bytes(percent or b'\0','little'),
        bool(interval),int.from_bytes(interval or b'\0','little'),*seed,C.byref(output))
    row=phase('retained-cpumon-and-task-default-queries',pending,HANDOFF)
    actual=[]
    for a,n in FIELDS:
        actual.append(int.from_bytes(bytes(state.memory[a+j] for j in range(n)),'little'))
    expected=[getattr(output,n) for n,_ in Policy._fields_]
    assert not pending.error and row['required'] is None and pending.pc==HANDOFF,row
    assert actual==expected,(actual,expected)
    assert not any(B+0x7ad2790+j in state.memory for j in range(8))
    report=dict(status='PASS',parent=str(parent),phases=phases,policy=dict(zip([n for n,_ in Policy._fields_],actual)),
        DT_percentage=percent.hex() if percent else None,DT_interval=interval.hex() if interval else None,
        command_line='explicit independent software empty string at 4D006C',
        pointer_published_by_original_block=True,handwritten_C_policy_equal=True,
        stop=hex(pending.pc),uncommitted_footprint_callback_preserved=True,kernel_task_published=False)
    folder=out/name;folder.mkdir()
    metadata={k:x for k,x in saved.items() if k not in ('frame','memory','proofs','trace','check','source','output_extents')}
    metadata.update(check=report,source=str(out/'source.json'),parent_checkpoint=str(parent),
        output_extents=[dict(address=hex(a),end=hex(z)) for a,z in state.output_extents],
        command_line_component_input=dict(address=hex(BOOT+0x6c),data='00'),native_committed_policy_known=False)
    # Long DT traversal traces were compared above; retain their counts and the
    # complete resulting RAM/Frame, keeping only the final 128 accesses on disk.
    state.trace=state.trace[-128:]
    metadata['trace_policy']='last 128 accesses; complete full-trace comparison recorded in phases'
    s.save(folder/'checkpoint.json.gz',pending,state,metadata)
    return report


def run(q,kernel):
    out=q/'typed-task-cpumon';out.mkdir(exist_ok=False)
    source=build(q,kernel,out)
    readable=C.CDLL(str(out/'readable.so'))
    readable.task_cpumon_defaults.argtypes=[C.c_uint,C.c_uint64,C.c_uint,C.c_uint64,C.c_uint32,C.c_uint32,C.POINTER(Policy)]
    reports={name:run_case(q,out,source,name,readable) for name in ('vm','8g')}
    result=dict(status='PASS_TASK_CPUMON_CONTINUE',reports=reports,
        software_control=True,old_checkpoints_overwritten=False,supplied_success_services=0,
        boundary='handoff at 80590DC before proc_struct_size read; DT footprint bootarg callback remains pending')
    (out/'compact.json').write_text(json.dumps(result,indent=2)+'\n')
    for name,r in reports.items():print(name,r['policy'],r['stop'],flush=True)
    print(result['status'],flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    parser.add_argument('--kernel',type=Path,default=v.DEFAULT_KERNEL);args=parser.parse_args();run(args.q,args.kernel)
