"""New kernel interrupt/spin primitives on the retained ASC controller map."""
import argparse,ast,json,subprocess,textwrap
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from capstone.arm64 import *
from target import B,DEFAULT_KERNEL,image_binding

INTERRUPTS,SPIN,UNSPIN,UNSPIN_BODY=B+0x815AB30,B+0x8156844,B+0x81568CC,B+0x802FB84
WINDOWS=[('ml_set_interrupts_enabled',INTERRUPTS,B+0x815AB98),
    ('lck_spin_lock',SPIN,B+0x8156880),('lck_spin_unlock_trampoline',UNSPIN,B+0x81568D4),
    ('hw_lock_unlock',UNSPIN_BODY,B+0x802FBD0)]

def build(kernel,artifacts,q):
    out=q/'sep-interrupt-lock';out.mkdir(parents=True,exist_ok=True)
    _,_,image,_=image_binding(kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    r77=artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift=artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns=dict(globals());exec(compile(ast.Module(body=[n for n in ast.parse(lift.read_text()).body
        if isinstance(n,ast.FunctionDef)],type_ignores=[]),str(lift),'exec'),ns)
    old=(r77/'build.py').read_text();loop=next(n for n in ast.walk(ast.parse(old))if isinstance(n,ast.For)
        and isinstance(n.target,ast.Name)and n.target.id=='i'and isinstance(n.iter,ast.Name)and n.iter.id=='decoded')
    translate=textwrap.dedent(ast.get_source_segment(old,loop))
    translate=translate.replace("if i.mnemonic in ('ldp','ldnp') and","if False and i.mnemonic in ('ldp','ldnp') and",1)
    base=q/'sep-asc-v6';cases=[];functions=[]
    for name,a,z in WINDOWS:
        data=bytes(image.raw_byte(a+n)for n in range(z-a))
        context=dict(globals(),ns=ns,raw=data,off=0,va=a,decoded=list(cs.disasm(data,a)),
            cases=[],words=[],unsupported=[],calls=set(),emitted=set())
        exec(compile(translate,__file__+':generic-R77-element-pairs','exec'),context)
        assert not context['unsupported'],context['unsupported'];cases+=context['cases']
        functions.append(dict(name=name,entry=hex(a),end=hex(z),words=context['words']))
    directory=out/'map';directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n'+(base/'map/lifted.inc').read_text())
    for name in('map.c','map.h'):(directory/name).write_bytes((r77/name).read_bytes())
    source=dict(kernel=str(kernel),functions=functions,
        bound_new_words=sum(len(f['words'])for f in functions),retained_base=str(base/'source.json'),
        public_sources=['osfmk/arm/machine_routines_common.c:1023..1073',
            'osfmk/arm/locks_arm.c:423..487','iokit/IOKit/IOLocks.h:465'],
        external_boundaries=['802f9cc contended spin slow path after WFE',
            '8736d80 preemption-underflow panic','815e44c preemption urgent-AST handling',
            '7ff5684 ast_taken_kernel'])
    (out/'source.json').write_text(json.dumps(source,indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w)for f in functions for w in f['words'])+'\n')
    prior=json.loads((base/'map/source-receipt.json').read_text())
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions+prior['functions'],
        retained_base=str(base),new_instructions=source['bound_new_words']),indent=2)+'\n')
    subprocess.run(['cc','-shared','-fPIC','-O0','-o',str(directory/'map.so'),str(directory/'map.c')],check=True)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(out/'interrupt_lock.so'),
        str(Path(__file__).with_name('interrupt_lock.c'))],check=True)
    return out,source
