"""Bounded Unicorn 2.1.4 PSTATE/hflags and SPSel probe on fresh ARM64 MAX CPUs.

Only parent scalar metadata is read. No parent CPU, RAM context, or guest prefix
is restored or executed. The cold probe builds a tiny fresh mapping fixture from
explicit MMU control and three descriptor scalars. CP-register refreshes always
write their own old value.
"""
from __future__ import annotations
import argparse,gzip,inspect,json,platform,sys,urllib.request
from pathlib import Path
import unicorn as uc
from unicorn import arm64_const as A
from unicorn.unicorn_py3.arch.arm64 import UcAArch64

HERE=Path(__file__).resolve().parent
Q=HERE.parents[3]
OUT=Q/'sptm-xnu-spsel-probe'
PARENT=Q/'sptm-boot-entry-targets/new-source-abi/positive/handoff/exit/xnu-entry/vbar-source'
SOURCE='https://raw.githubusercontent.com/unicorn-engine/unicorn/2.1.4/qemu/target/arm/unicorn_aarch64.c'
ENC=dict(CurrentEL=(3,0,4,2,2),SPSel=(3,0,4,2,0),SP_EL0=(3,0,4,1,0),
         SP_EL1=(3,4,4,1,0),HCR_EL2=(3,4,1,1,0),SCR_EL3=(3,6,1,1,0),
         TCR_EL1=(3,0,2,0,2),SCTLR_EL1=(3,0,1,0,0))
# Unique addresses avoid reusing a previous instruction's translation block.
WORDS={
 'CurrentEL':(0x10000,0xd5384240,'mrs x0, CurrentEL'),
 'SPSel':(0x10004,0xd5384201,'mrs x1, SPSel'),
 'select1':(0x10008,0xd50041bf,'msr SPSel, #1'),
 'select0':(0x1000c,0xd50040bf,'msr SPSel, #0'),
 'read_SP_EL0':(0x10010,0xd5384102,'mrs x2, SP_EL0'),
 'read_SP_EL1':(0x10014,0xd53c4103,'mrs x3, SP_EL1'),
 'write_SP_EL0':(0x10018,0xd5184105,'msr SP_EL0, x5'),
 'ISB':(0x1001c,0xd5033fdf,'isb'),
}

def save(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data,indent=2)+'\n')

def load(path):
    with gzip.open(path,'rt')as f:return json.load(f)

def snapshot(cpu):
    return dict(PSTATE=cpu.reg_read(A.UC_ARM64_REG_PSTATE),
        PC=cpu.reg_read(A.UC_ARM64_REG_PC),SP=cpu.reg_read(A.UC_ARM64_REG_SP),
        SP_EL0=cpu.reg_read(A.UC_ARM64_REG_SP_EL0),
        SP_EL1=cpu.reg_read(A.UC_ARM64_REG_SP_EL1),
        SP_EL2=cpu.reg_read(A.UC_ARM64_REG_SP_EL2),
        cpr={name:cpu.cpr_read(*enc)for name,enc in ENC.items()},
        x=[cpu.reg_read(getattr(A,'UC_ARM64_REG_X'+str(j)))for j in range(6)])

def step(cpu,name):
    pc,word,assembly=WORDS[name];before=snapshot(cpu)
    try:
        cpu.emu_start(pc,0,count=1)
        error=None
    except uc.UcError as ex:
        error=dict(errno=ex.errno,message=str(ex))
    return dict(name=name,pc=pc,word=word,assembly=assembly,
                before=before,after=snapshot(cpu),error=error)

def new_cpu(tlb,controls):
    cpu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    if tlb!='default':cpu.ctl_set_tlb_mode(uc.UC_TLB_CPU if tlb=='CPU'else uc.UC_TLB_VIRTUAL)
    cpu.mem_map(0x10000,0x1000)
    for pc,word,_ in WORDS.values():cpu.mem_write(pc,word.to_bytes(4,'little'))
    cpu.mem_map(0x200000,0x1000)
    for name,value in controls.items():cpu.cpr_write(*ENC[name],value)
    assert not cpu.cpr_read(*ENC['SCTLR_EL1'])&1
    return cpu

def refresh(cpu,name):
    before=snapshot(cpu);operations=[]
    if name in ('HCR_EL2','SCR_EL3','TCR_EL1'):
        value=cpu.cpr_read(*ENC[name]);cpu.cpr_write(*ENC[name],value)
        assert cpu.cpr_read(*ENC[name])==value
        operations.append(dict(api='cpr_write',name=name,value=value,unchanged=True))
    elif name=='PC':cpu.reg_write(A.UC_ARM64_REG_PC,before['PC'])
    elif name=='TB-flush':cpu.ctl_flush_tb()
    elif name=='context-roundtrip':cpu.context_restore(cpu.context_save())
    elif name=='actual-ISB':operations.append(step(cpu,'ISB'))
    else:assert name=='none'
    after=snapshot(cpu)
    assert after['PSTATE']==before['PSTATE']
    assert after['cpr']==before['cpr']
    assert all(after[key]==before[key]for key in ('SP','SP_EL0','SP_EL1','SP_EL2'))
    return dict(name=name,before=before,after=after,operations=operations)

def mode_case(name,tlb,controls,target,seed=None,resync='none'):
    cpu=new_cpu(tlb,controls);reset=snapshot(cpu)
    if seed is not None:
        cpu.reg_write(A.UC_ARM64_REG_PSTATE,seed)
        # Establish an intentional, internally synchronized prior EL using a
        # no-op CP write. Only the following PSTATE write creates the mismatch.
        refresh(cpu,'HCR_EL2')
    seeded=snapshot(cpu)
    if target is not None:cpu.reg_write(A.UC_ARM64_REG_PSTATE,target)
    requested=snapshot(cpu);synced=refresh(cpu,resync)
    steps=[step(cpu,n)for n in ('CurrentEL','SPSel','select1')]
    return dict(name=name,tlb=tlb,controls=controls,target=target,seed=seed,
        reset=reset,seeded=seeded,requested=requested,refresh=synced,steps=steps)

def sp_case(tlb,controls,target):
    cpu=new_cpu(tlb,controls)
    cpu.reg_write(A.UC_ARM64_REG_PSTATE,target);refresh(cpu,'TCR_EL1')
    cpu.reg_write(A.UC_ARM64_REG_SP_EL0,0x200100)
    cpu.reg_write(A.UC_ARM64_REG_SP_EL1,0x200900)
    cpu.reg_write(A.UC_ARM64_REG_SP,0x200900 if target&1 else 0x200100)
    initial=snapshot(cpu)
    rows=[step(cpu,n)for n in ('CurrentEL','SPSel','select1','read_SP_EL0')]
    cpu.reg_write(A.UC_ARM64_REG_X5,0x200180)
    rows.append(step(cpu,'write_SP_EL0'));rows.append(step(cpu,'select0'))
    switched=snapshot(cpu)
    # These are actual privilege/access checks, unlike raw API bank reads.
    rows.extend(step(cpu,n)for n in ('read_SP_EL0','read_SP_EL1'))
    assert not any(row['error']for row in rows[:6])
    assert rows[2]['after']['SP']==0x200900
    assert rows[3]['after']['x'][2]==0x200100
    assert switched['SP']==0x200180 and not switched['PSTATE']&1
    assert switched['SP_EL1']==0x200900
    assert rows[-2]['error']['errno']==uc.UC_ERR_EXCEPTION
    assert rows[-1]['error']['errno']==uc.UC_ERR_EXCEPTION
    return dict(tlb=tlb,target=target,controls=controls,initial=initial,
                switched=switched,steps=rows)

def cold_sequence_case(context,word_rows,*,translated,materialize,cache,count):
    """A new tiny MMU fixture; no parent CPU, RAM blocks or context restore."""
    cpu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX);cpu.ctl_set_tlb_mode(uc.UC_TLB_CPU)
    pages=set();writes=[];trace=[]
    def mapped(address):
        page=address&~0xfff
        if page not in pages:cpu.mem_map(page,4096);pages.add(page)
    def store(address,data,role):
        mapped(address);cpu.mem_write(address,data)
        writes.append(dict(address=address,data=data.hex(),role=role))
    for name in ('SCR_EL3','HCR_EL2'):cpu.cpr_write(*ENC[name],context['backend'][name])
    cpu.cpr_write(*ENC['SCTLR_EL1'],0)
    start=context['virtual']if translated else 0x10048
    physical=context['physical']if translated else start
    mapped(physical)
    if translated:
        # Three explicit descriptor scalars from the saved failure's fetch
        # metadata. All other bytes in these new table pages start at zero.
        for row in context['path']:
            store(row['slot'],row['descriptor'].to_bytes(8,'little'),'diagnostic single-leaf table fixture')
        for name in ('TCR_EL1','TTBR0_EL1','TTBR1_EL1','MAIR_EL1'):
            enc=ENC.get(name,{'TTBR0_EL1':(3,0,2,0,0),'TTBR1_EL1':(3,0,2,0,1),'MAIR_EL1':(3,0,10,2,0)}.get(name))
            cpu.cpr_write(*enc,context['controls'][name])
    cpu.reg_write(A.UC_ARM64_REG_PSTATE,0x600003c4)
    refresh(cpu,'HCR_EL2')
    cpu.reg_write(A.UC_ARM64_REG_SP_EL0,context['SP_EL0'])
    cpu.reg_write(A.UC_ARM64_REG_SP_EL1,0)
    cpu.reg_write(A.UC_ARM64_REG_SP,context['SP_EL0'])
    if materialize=='block':
        store(physical,b''.join(bytes.fromhex(row['raw'])for row in word_rows),'whole immutable five-word block')
    if translated:cpu.cpr_write(*ENC['SCTLR_EL1'],context['controls']['SCTLR_EL1'])
    def hook(machine,pc,size,_):
        address=physical+pc-start
        trace.append(dict(pc=pc,physical=address,raw=bytes(machine.mem_read(address,4)).hex(),
                          PSTATE=machine.reg_read(A.UC_ARM64_REG_PSTATE),SP=machine.reg_read(A.UC_ARM64_REG_SP)))
    cpu.hook_add(uc.UC_HOOK_CODE,hook)
    initial=snapshot(cpu);steps=[]
    for j in range(len(word_rows)if count==1 else 1):
        pc=start+4*j;pa=physical+4*j
        if materialize=='word':store(pa,bytes.fromhex(word_rows[j]['raw']),'next immutable word only')
        if cache=='VA':cpu.ctl_remove_cache(pc,pc+4)
        elif cache=='PA':cpu.ctl_remove_cache(pa,pa+4)
        elif cache=='all':cpu.ctl_flush_tb()
        before=snapshot(cpu);trace_start=len(trace)
        try:cpu.emu_start(pc,0,count=count);error=None
        except uc.UcError as ex:error=dict(errno=ex.errno,message=str(ex))
        after=snapshot(cpu)
        steps.append(dict(pc=pc,physical=pa,expected_word=word_rows[j]['raw'],
            backing_word=bytes(cpu.mem_read(pa,4)).hex(),before=before,after=after,error=error,
            code_hooks=trace[trace_start:],ESR_EL1=cpu.cpr_read(3,0,5,2,0),
            FAR_EL1=cpu.cpr_read(3,0,6,0,0)))
        if error:break
    failed=next((row for row in steps if row['error']),None)
    final=snapshot(cpu)
    if not failed:
        raw=int.from_bytes(bytes.fromhex(word_rows[1]['raw']),'little')
        imm=((raw>>5)&0x7ffff)*4+((raw>>29)&3)
        if imm&(1<<20):imm-=1<<21
        expected_sp1=(((start+4)&~0xfff)+(imm<<12))&((1<<64)-1)
        assert final['PC']==start+20 and final['PSTATE']==0x600003c4
        assert final['SP']==context['SP_EL0']and final['SP_EL1']==expected_sp1
        assert cpu.reg_read(A.UC_ARM64_REG_X10)==expected_sp1
    return dict(translated=translated,materialize=materialize,cache=cache,count=count,
        status='exception'if failed else'completed',initial=initial,steps=steps,final=final,
        writes=writes,trace=trace,parent_RAM_or_CPU_imported=False)

def cold_sequence_main(a):
    out=a.output/'cold-sequence';out.mkdir(parents=True,exist_ok=True)
    saved=load(a.parent/'input-state.json.gz')
    parent=load(a.parent/'target.json.gz')
    failure=json.loads((a.parent/'cold-stacks/cold-native-failure.json').read_text())
    row=next(row for row in failure['words']if row['word']=='bf4100d5')
    backend=next(row for row in parent['architecture_events']if row.get('word')==0xd50041bf)['native_context_before']
    names={'sctlr_el1':'SCTLR_EL1','tcr_el1':'TCR_EL1','ttbr0_el1':'TTBR0_EL1',
           'ttbr1_el1':'TTBR1_EL1','mair_el1':'MAIR_EL1'}
    context=dict(virtual=row['pc'],physical=row['physical'],path=row['path'],
        backend={key:backend[key]for key in ('HCR_EL2','SCR_EL3')},
        controls={names[key]:saved['architecture']['registers'][key]for key in names},
        SP_EL0=saved['frame']['sp'],PSTATE=0x600003c4)
    sys.path.insert(0,str(HERE.parent/'recovery'))
    from rebind_21g93 import KC
    from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
    k=KC(HERE.parents[1].parent/'recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload')
    decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM);word_rows=[]
    for j in range(5):
        source=0xfffffe000a8c4048+j*4;raw=k.word(source)[0]
        inst=next(decoder.disasm(raw,context['virtual']+j*4))
        word_rows.append(dict(source=source,raw=raw.hex(),assembly=inst.mnemonic+' '+inst.op_str))
    assert [row['raw']for row in word_rows]==['bf4100d5','4a1a0090','4a010091','5f010091','bf4000d5']
    save(out/'input.json',dict(context=context,words=word_rows,
        table_input='only three descriptor scalars from failure fetch metadata, on new zeroed pages',
        whole_parent_CPU_or_RAM_imported=False,old_probe_cases_reexecuted=0,main_guest_words_reexecuted=0))
    if(out/'results.json').exists():results=json.loads((out/'results.json').read_text())
    else:
        results=[]
        for translated in (False,True):
            for materialize in ('block','word'):
                for cache in ('none','VA','PA','all'):
                    results.append(cold_sequence_case(context,word_rows,translated=translated,
                        materialize=materialize,cache=cache,count=1))
            results.append(cold_sequence_case(context,word_rows,translated=translated,
                materialize='block',cache='none',count=5))
        save(out/'results.json',results)
    summaries=[]
    for row in results:
        expect_bad=row['materialize']=='word'and(row['cache']=='none'or(row['translated']and row['cache']=='PA'))
        assert(row['status']=='exception')==expect_bad
        if expect_bad:
            assert len(row['steps'])==2
            fault=row['steps'][-1]
            assert fault['pc']==(context['virtual']if row['translated']else 0x10048)+4
            assert fault['backing_word']=='4a1a0090'and fault['error']['errno']==uc.UC_ERR_EXCEPTION
            assert fault['before']['PSTATE']==0x600003c5 and fault['before']['SP']==0
        summaries.append(dict(translated=row['translated'],materialize=row['materialize'],cache=row['cache'],
            count=row['count'],status=row['status'],stop=hex(row['final']['PC']),
            error=row['steps'][-1]['error'],backing_word=row['steps'][-1]['backing_word']))
    checks=dict(result='PASS_MINIMAL_TRANSLATED_CODE_MATERIALIZATION_TB_REPRO',cases=len(results),rows=summaries,
        finding='word-at-a-time writes leave a stale TB after SPSel1 even with MMU off; with MMU on, physical cache-range removal also fails while virtual removal works',
        fixes=['materialize full immutable block before first instruction','after physical write, ctl_remove_cache(actual_virtual_PC,actual_virtual_PC+4)','ctl_flush_tb'],
        ineffective='ctl_remove_cache(physical_PC,physical_PC+4)',
        old_probe_cases_reexecuted=0,main_guest_words_reexecuted=0,whole_parent_CPU_or_RAM_imported=False)
    save(out/'checks.json',checks);print(json.dumps(checks,indent=2))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,default=OUT)
    p.add_argument('--parent',type=Path,default=PARENT)
    p.add_argument('--fetch-source',action='store_true')
    p.add_argument('--cold-sequence-only',action='store_true')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    assert uc.__version__=='2.1.4',uc.__version__
    if a.cold_sequence_only:cold_sequence_main(a);return
    parent=load(a.parent/'target.json.gz')
    event=next(row for row in parent['architecture_events']if row.get('word')==0xd50041bf)
    context=event['native_context_before']
    controls={
        'reset':{},
        'explicit-AArch64':dict(HCR_EL2=0x80000000,SCR_EL3=0x501),
        'parent-backend':{key:context[key]for key in ('HCR_EL2','SCR_EL3')},
    }
    save(a.output/'input.json',dict(unicorn=uc.__version__,package=uc.__file__,platform=platform.platform(),
        CPU='UC_CPU_ARM64_MAX',words=WORDS,encodings=ENC,parent=str(a.parent/'target.json.gz'),
        parent_context=context,parent_import='only scalar PSTATE/HCR/SCR metadata',
        parent_CPU_or_RAM_restored=False,parent_guest_words_executed=0,
        CP_read_signature=str(inspect.signature(UcAArch64.cpr_read)),
        CP_read_source=inspect.getsource(UcAArch64.cpr_read),
        CP_write_source=inspect.getsource(UcAArch64.cpr_write),
        hypothesis='PSTATE API write leaves cached translator EL/hflags stale; a value-preserving CP write rebuilds them',
        expected='stale EL0 -> EL1t faults at actual SPSel; no-op CP write restores actual CurrentEL4 and SPSel success without changing architectural inputs'))
    if a.fetch_source:
        raw=urllib.request.urlopen(SOURCE,timeout=20).read()
        (a.output/'unicorn_aarch64-2.1.4.c').write_bytes(raw)
        save(a.output/'source.json',dict(url=SOURCE,
             raw_CP_read='read_cp_reg:99..112 calls read_raw_cp_reg',
             PSTATE='383..386 pstate_write only',CP_write='403..406 write_cp_reg then arm_rebuild_hflags'))
    modes=[]
    for tlb in ('default','CPU','VIRTUAL'):
        for profile,values in controls.items():
            for target in (None,0x600003c4,0x600003c5,4,5,0):
                modes.append(mode_case(profile,tlb,values,target))
    save(a.output/'reset-pstate-matrix.json',modes)
    transitions=[]
    for tlb in ('CPU','VIRTUAL'):
        for profile in ('explicit-AArch64','parent-backend'):
            for seed in (0,8):
                for target in (0x600003c4,0x600003c5):
                    for resync in ('none','HCR_EL2','SCR_EL3','TCR_EL1','PC','TB-flush','context-roundtrip','actual-ISB'):
                        transitions.append(mode_case(profile,tlb,controls[profile],target,seed,resync))
    save(a.output/'cached-mode-transitions.json',transitions)
    stacks=[sp_case(tlb,controls[profile],target)for tlb in ('CPU','VIRTUAL')
            for profile in ('explicit-AArch64','parent-backend')for target in (0x600003c4,0x600003c5)]
    save(a.output/'sp-banks.json',stacks)
    # Assertions describe only this fresh-CPU diagnostic, not the retained main.
    for row in modes:
        assert row['requested']['cpr']['CurrentEL']==0
        assert row['steps'][0]['after']['x'][0]==4 and not row['steps'][0]['error']
        assert not row['steps'][2]['error']
    grouped={}
    for row in transitions:
        first,last=row['steps'][0],row['steps'][-1]
        key=(row['seed'],row['refresh']['name'])
        outcome=(first['error']['errno']if first['error']else first['after']['x'][0],
                 last['error']['errno']if last['error']else 0)
        grouped.setdefault(str(key),set()).add(outcome)
        if row['refresh']['name'] in ('HCR_EL2','SCR_EL3','TCR_EL1'):
            assert not first['error']and first['after']['x'][0]==4 and not last['error']
            assert last['after']['PSTATE']==row['target']|1
        elif row['seed']==0:
            assert first['error']['errno']==uc.UC_ERR_EXCEPTION
            assert last['error']['errno']==uc.UC_ERR_EXCEPTION
        else:
            assert not first['error']and first['after']['x'][0]==8 and not last['error']
    checks=dict(result='PASS_UNICORN_2_1_4_PSTATE_HFLAGS_SPSel_PROBE',
        reset_matrix_cases=len(modes),transition_cases=len(transitions),SP_bank_cases=len(stacks),
        transition_results={key:[list(v)for v in sorted(values)]for key,values in grouped.items()},
        outcome_encoding='[actual MRS CurrentEL value or UC errno, actual SPSel errno or 0]',
        cpr_CurrentEL='raw CP_REG view returns0 at reset EL1 and synchronized EL1/EL2; actual MRS is required',
        fix='after external PSTATE projection, rebuild Unicorn hflags; public API no-op CP_REG write does this without changing its value',
        CP_unchanged=True,SP_bank_semantics='SPSel1 loads SP_EL1; SPSel0 loads SP_EL0; raw API SP_EL slots are not an implicit active-SP transfer',
        parent_CPU_or_RAM_restored=False,parent_guest_words_executed=0,
        source_url=SOURCE,main_scope_modified=False)
    save(a.output/'checks.json',checks);print(json.dumps(checks,indent=2))

if __name__=='__main__':main()
