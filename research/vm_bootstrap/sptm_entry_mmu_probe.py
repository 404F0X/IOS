"""One new architecture probe: actual SCTLR/ISB then a translated source NOP.

This is preparation for the physical cold continuation, not a substitute for
PAuth/key production. The saved original table/control outputs continue only
the original CPU probe. No high virtual memory alias is installed.
"""
from __future__ import annotations
import argparse,copy
from pathlib import Path
import unicorn
from unicorn import arm64_const as A
import sptm_entry_tables_check as tables
from sptm_loader_backing import LoaderBacking

Q=tables.loader.RESULT_ROOT;OUT=Q/'sptm-entry-mmu-probe';U64=(1<<64)-1

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--aarch64-controls',action='store_true');args=parser.parse_args()
    out=OUT/'aarch64-controls'if args.aarch64_controls else OUT;out.mkdir(parents=True,exist_ok=True)
    if(out/'target.json').exists():print(tables.load(out/'target.json'));return
    tables.save(out/'experiment.json',dict(
        hypothesis='Unicorn CPU translation can consume actual16KiB cold-entry roots and fetch a high-VA original instruction after real MSR SCTLR/ISB',
        expected='physical-only image backing; two actual enable words and one translated source NOP; no high-VA alias',
        reject='virtual mapping alias, guessed page tables, probe presented as complete PAuth/native boot, wrong physical source bytes or missing MMU translation'))
    c=tables.load(Q/'sptm-entry-tables/inputs.json.gz')[0]
    p=tables.load(Q/'sptm-entry-tables/aligned-target.json.gz')
    t=tables.load(Q/'sptm-entry-source-control/source-SPRR-complete-host-target.json.gz')
    reader=LoaderBacking(c['plan'])
    for span in p['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
    base=c['image_load_base'];regs=copy.deepcopy(t['architecture']['registers']);f=t['frame']
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.ctl_set_tlb_mode(unicorn.UC_TLB_CPU)
    if args.aarch64_controls:
        # Generic MAX has EL3/EL2. Their width controls must explicitly select
        # nonsecure AArch64 EL1; PSTATE by itself does not select its MMU format.
        u.cpr_write(3,6,1,1,0,0x501);u.cpr_write(3,4,1,1,0,0x80000000)
    u.reg_write(A.UC_ARM64_REG_PSTATE,f['PSTATE'])
    u.mem_map(base,c['plan']['images']['SPTM']['image_size']);u.mem_write(base,reader.read(base,c['plan']['images']['SPTM']['image_size']))
    for name,encoding in {'tcr_el1':(3,0,2,0,2),'ttbr0_el1':(3,0,2,0,0),
        'ttbr1_el1':(3,0,2,0,1),'mair_el1':(3,0,10,2,0),'vbar_el1':(3,0,12,0,0)}.items():u.cpr_write(*encoding,regs[name])
    u.cpr_write(3,0,1,0,0,0);u.reg_write(A.UC_ARM64_REG_SP,f['sp'])
    # An explicit diagnostic input, known from the four following MOVKs.
    # Full PAuth metadata/key production is a separate continuation.
    sctlr=0x10001000fc14713d;u.reg_write(A.UC_ARM64_REG_X0,sctlr)
    trace=[];failures=[]
    def code(machine,pc,n,_):
        root=regs['ttbr1_el1']if pc>>63 else regs['ttbr0_el1']
        address,path=tables.walk(reader,root,pc)
        assert address is not None
        trace.append(dict(pc=pc,physical_address=address,word=reader.read(address,n).hex(),walk=path))
    def invalid(machine,kind,address,width,value,_):
        failures.append(dict(kind=kind,address=address,width=width,pc=machine.reg_read(A.UC_ARM64_REG_PC)));return False
    u.hook_add(unicorn.UC_HOOK_CODE,code);u.hook_add(unicorn.UC_HOOK_MEM_INVALID,invalid)
    start=tables.physical(c,tables.B+0x6b748)
    try:u.emu_start(start,start+8,count=2)
    except unicorn.UcError as error:
        failure=dict(error=str(error),trace=trace,invalid=failures,pc=u.reg_read(A.UC_ARM64_REG_PC),
            PSTATE=u.reg_read(A.UC_ARM64_REG_PSTATE),SCTLR_EL1=u.cpr_read(3,0,1,0,0),
            ESR_EL1=u.cpr_read(3,0,5,2,0),FAR_EL1=u.cpr_read(3,0,6,0,0),
            TCR_EL1=u.cpr_read(3,0,2,0,2),TTBR0_EL1=u.cpr_read(3,0,2,0,0),
            TTBR1_EL1=u.cpr_read(3,0,2,0,1),MAIR_EL1=u.cpr_read(3,0,10,2,0))
        tables.save(out/'failure.json',failure);print(failure,flush=True);raise
    after=u.cpr_read(3,0,1,0,0);assert after==sctlr
    nop_pa=tables.physical(c,tables.B+0x73664)
    nop_va=(nop_pa+c['fields']['virt_base']-c['fields']['phys_base'])&U64
    assert reader.read(nop_pa,4).hex()=='1f2003d5'
    u.emu_start(nop_va,nop_va+4,count=1)
    result=dict(status='PASS_ACTUAL_CPU_MMU_SOURCE_FETCH',trace=trace,failures=failures,
        physical_image_mapping_only=True,high_VA_alias_installed=False,
        MMU_enabled=bool(after&1),SCTLR_EL1=after,TCR_EL1=regs['tcr_el1'],
        TTBR0_EL1=regs['ttbr0_el1'],TTBR1_EL1=regs['ttbr1_el1'],translated_NOP_VA=nop_va,
        translated_NOP_PA=nop_pa,final_pc=u.reg_read(A.UC_ARM64_REG_PC),
        actual_original_probe_words=len(trace),full_PAuth_predecessor_reconstructed=False,native_boot_admission=False,
        SCR_EL3=u.cpr_read(3,6,1,1,0),HCR_EL2=u.cpr_read(3,4,1,1,0),
        ID_AA64MMFR0_EL1=u.cpr_read(3,0,0,7,0))
    assert len(trace)==3 and trace[-1]['physical_address']==nop_pa and result['final_pc']==nop_va+4 and not failures
    tables.save(out/'target.json',result);reader.close();print(result)

if __name__=='__main__':main()
