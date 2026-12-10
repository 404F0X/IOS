"""Bounded AP boot-thread / SMR-domain producer provenance."""
import argparse
import bisect
import json
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM64
from initializer_got import loader,macho,RejectImagePAC
from initializer_registry_discover import kernel_functions,original

B=0xFFFFFE0000000000
CPU=B+0xAB4C630
THREAD=B+0xAC15D88
TEMPLATE=B+0x79D3488
SMR=B+0xAB3E180
SMR_INIT=B+0x87309B8
STARTUP_ARG=B+0xAC70468


def discover(kernel,artifact_root,output):
    raw,outer,ap,image,fx=loader(kernel,artifact_root)
    inner,starts=kernel_functions(raw,outer)
    ke=next(e for e in outer['entries'] if e['id']=='com.apple.kernel')
    ki=type(image)(raw,ke['file_offset'],fx,RejectImagePAC())
    cs=Cs(CS_ARCH_ARM64,0)
    p=bisect.bisect_right(starts,SMR_INIT);a,z=starts[p-1:p+1]
    assert a==SMR_INIT and fx[STARTUP_ARG]['target']==SMR
    words=lambda a,z:[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in cs.disasm(original(raw,inner,a,z-a),a)]
    report=dict(publishers=[dict(entry=hex(a),end=hex(z),words=words(a,z))],dependencies=[],
        reused_boot_producers=[dict(entry=hex(a),end=hex(z),words=words(a,z)) for a,z in
            [(B+0x814F730,B+0x814F818),(B+0x814F998,B+0x814F9A4),
             (B+0x814F9FC,B+0x814FA50),(B+0x7FC5A44,B+0x7FC5A64)]],
        cpu=hex(CPU),thread=hex(THREAD),thread_template=hex(TEMPLATE),template_size=0x578,
        template_fixups=[hex(k) for k in fx if TEMPLATE<=k<TEMPLATE+0x578],
        boot_thread_pointer_fixup=fx[B+0xAB2C7F0],
        smr=hex(SMR),startup_arg_fixup=fx[STARTUP_ARG],startup_function_fixup=fx[STARTUP_ARG-8],
        startup_table_entry_raw=original(raw,inner,STARTUP_ARG-16,24).hex(),
        cold_startup_phase_bytes=ki.read(B+0x7A92E04,4).hex(),
        cold_cpu_number_bytes=ki.read(B+0x7A78DB8,4).hex(),
        smr_image_bytes=ki.read(SMR,64).hex(),
        consumer_abi=dict(tpidr='AP current thread',thread_1a8='preemption_count u32',
            thread_1a0='CpuDatap',cpu_0='cpu_number s16',smr_8='s_wr_seq u64',
            smr_10='smr_pcpu pointer',per_cpu_stride=128),
        public_source=dict(tag='xnu-10063.141.1; target 10063.142.1',
            arm_init='research/xnu_bootstrap/public-arm_init.c:438-461',
            smr_c='osfmk/kern/smr.c:534-554,630-679',smr_h='osfmk/kern/smr.h:824-845,1075-1083'))
    assert not report['template_fixups']
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(report,indent=2)+'\n')
    (output/'producers.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in f['words']) for f in report['reused_boot_producers']+report['publishers'])+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('publishers','dependencies','reused_boot_producers')}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','artifact-root','output'):p.add_argument('--'+n,required=True,type=Path)
    discover(**vars(p.parse_args()))
