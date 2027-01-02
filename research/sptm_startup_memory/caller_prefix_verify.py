"""Original-word check of the changed ABI; no producer or business rerun."""
import argparse,copy,ctypes as C,json,os,re,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.recovery.sptm_loader_restore import read_frame
from research.sptm_startup_memory.ctrr_control_tail_check import restore as restore_source
from research.sptm_startup_memory.ctrr_control import READ_SITES,SOURCE_REGISTERS
from research.sptm_startup_memory.ctrr_control_tail import SITES as TAIL_SITES,ISB
from research.sptm_startup_memory.post_counter import MSRS as POST_MSRS
from research.sptm_startup_memory.post_counter_oracle import original
from research.sptm_startup_memory.device_tree import project_template
from research.sptm_startup_memory.caller_prefix import B,PRODUCER,PRODUCER_END,CALLER_ENTRY,new_invocation
from research.sptm_startup_memory.caller_prefix_check import restore
U=C.c_uint64


def run(a):
    p,arch,s=restore(a,expected_pc=B+0x947d4);meta=s['caller_prefix'];out=a.checkpoint.parent
    source=(out/meta['source_checkpoint']).resolve()
    p0,a0,s0=restore_source(argparse.Namespace(artifact_root=a.artifact_root,checkpoint=source))
    a0,_=new_invocation(p0,a0)
    physical=bytes(p0.backing.data);stack=bytes(p0.backing.storages[0]['data'])
    dt=(source.parent/s0['loader_layout']['runtime_dt']).read_bytes()
    prefix=read_frame(meta['prefix_initial'])
    rawprefix=original(physical,stack,prefix,p0.backing.abi,a0.key_b,B+0x410000,dt,a0.code_words,PRODUCER_END)
    entry=read_frame(meta['callee_initial'])
    expected=dict(rawprefix['frame'],pc=CALLER_ENTRY)
    assert expected=={k:entry[k]for k in expected}
    assert rawprefix['physical']==physical and rawprefix['stack']==stack and not rawprefix['writes']
    counters=copy.deepcopy(a0.counter_state['registers']);samples=[];control_reads=[];maintenance=[]
    tail={name:a0.ctrr_control_tail_state[name]for name in(
        'raw_s3_6_c15_c8_5','pmcr1_gl1','gxf_enter_el1','sptm_vbar_gl1','active_mmu_gxf_config')}
    post=[None]*4;tail_writes=[];post_writes=[]
    counter_writes={B+pc:(name,slot)for pc,name,slot in(
        (0x75318,'s3_1_c15_c1_5','agt_el1'),(0x7531c,'s3_4_c15_c14_6','agt_el12'),
        (0x75340,'ttbr0_el1','ttbr0_el1'),(0x75354,'tpidr_el2','tpidr_el2'),(0x75374,'vbar_el1','vbar_el1'))}
    def architecture(u,pc,word,text,reg):
        op=text.split()[0];rt=word&31
        if op=='mrs':
            name=text.split(', ')[1]
            if pc in READ_SITES:
                group,field=READ_SITES[pc]
                value=(a0.ctrr_control_state['controls'][group]if field==0 else
                    a0.ctrr_registers[SOURCE_REGISTERS[group][field-1]]&~0xfff)
                control_reads.append(dict(pc=pc,value=value))
            elif pc==B+0x75328 and name=='ttbr0_el1':value=counters[name]
            elif pc in(B+0x75378,B+0x75394,B+0x754d8)and name=='s3_6_c15_c8_0':value=1
            elif pc in(B+0x75380,B+0x7539c,B+0x754e0)and name=='s3_6_c15_c11_1':value=a0.genter_state['tpidr_gl2']
            elif pc==B+0x753a0 and name=='midr_el1':
                sample=a0.counter_context['read_samples'][len(samples)]
                assert(sample['pc'],sample['word'],sample['register'])==(pc,word,name)
                value=sample['value'];samples.append(sample)
            else:raise AssertionError(('new unknown architecture read',hex(pc),text))
            if rt!=31:u.reg_write(reg('x'+str(rt)),value)
        elif op=='msr':
            name=text.split()[1].rstrip(',');value=u.reg_read(reg('x'+str(rt)))if rt!=31 else 0
            if pc in counter_writes:
                encoded,slot=counter_writes[pc];assert name==encoded;counters[slot]=value
            elif pc in TAIL_SITES:
                w,encoded,slot=TAIL_SITES[pc];assert(word,name)==(w,encoded)
                tail[slot]=value;tail_writes.append(dict(pc=pc,value=value))
            elif pc in POST_MSRS:
                slot,encoded=POST_MSRS[pc];assert name==encoded
                post[slot]=value;post_writes.append(dict(pc=pc,value=value))
            else:raise AssertionError(('new unknown architecture write',hex(pc),text))
        elif op=='ldapr':
            dst,base=re.fullmatch(r'ldapr ([xw][0-9]+), \[([xw][0-9]+)\]',text).groups()
            address=u.reg_read(reg(base));width=4 if dst[0]=='w'else 8
            u.reg_write(reg(dst),int.from_bytes(u.mem_read(address,width),'little'))
        elif op in('dsb','isb','dmb','tlbi'):
            row=dict(pc=pc,word=word,operation=text)
            if op=='tlbi'and', 'in text:row['operand']=u.reg_read(reg(text.split(', ')[1]))
            maintenance.append(row)
        else:return False
        u.reg_write(reg('pc'),pc+4);return True
    raw=original(physical,stack,entry,p0.backing.abi,a0.key_b,B+0x410000,dt,a0.code_words,B+0x947d4,architecture=architecture)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}
    assert raw['physical']==bytes(p.backing.data)and raw['stack']==bytes(p.backing.storages[0]['data'])
    assert counters==arch.counter_state['registers']
    assert tail=={name:arch.ctrr_control_tail_state[name]for name in tail}
    assert post==arch.post_counter_state['ctxr_el1']
    assert control_reads==[dict(pc=r['pc'],value=r['value'])for r in arch.ctrr_control_state['reads']]
    assert tail_writes==[dict(pc=r['pc'],value=r['value'])for r in arch.ctrr_control_tail_state['writes']]
    assert post_writes==[dict(pc=r['pc'],value=r['value'])for r in arch.post_counter_state['writes']]
    new_requests=p.finite.requests[len(s0['finite_requests']):]
    tlbis=[r for r in maintenance if r['operation'].startswith('tlbi ')]
    assert [(r['pc'],r['word'])for r in tlbis]==[(r['pc'],r['word'])for r in new_requests]
    for r,q in zip(tlbis,new_requests):
        if'operand'in r:assert r['operand']==q['operand']
    assert sum(r['operation']=='isb'for r in maintenance)==arch.local_epoch-a0.local_epoch
    # Independent readable check explains the actual resource diagnostic.
    so=out/'caller_prefix.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('caller_prefix.c'))],check=True,env=dict(os.environ,TMPDIR=str(out)))
    c=C.CDLL(str(so));c.caller_prefix_io_check.argtypes=[C.POINTER(U),C.c_size_t,U,U,C.POINTER(C.c_size_t)]
    _,_,nodes=project_template(dt);ranges=nodes['/device-tree/defaults']['pmap-io-ranges']
    rows=(U*(len(ranges)//8)).from_buffer_copy(ranges);index=C.c_size_t()
    low=p.backing.integer(B+0x5bb40);high=p.backing.integer(B+0x5bb48)
    assert c.caller_prefix_io_check(rows,len(ranges)//24,low,high,C.byref(index))==4 and index.value==1
    # Diagnostic94a84 saved the original format argument in its own frame;
    # the visible X0 and stack now belong to947d4's finite service boundary.
    resource=dict(index=index.value,address=rows[index.value*3],length=rows[index.value*3+1],
        managed_base=low,managed_end=high,meaning='runtime DT pmap-io-ranges overlaps declared managed RAM')
    checks=dict(result='PASS',changed_input='actual736f8 X20 producer before new74fa8 BL and75300 prologue',
        prefix_original_instructions=len(rawprefix['visited']),integrated_original_instructions=len(raw['visited']),
        original_full_frame_physical_stack_match=True,readable_c_io_overlap_match=True,
        target_x20_save=meta['target_x20_save'],new_function_call_PAC=s['proofs']['new_75300_pac'],
        discarded_MIDR_samples=samples,ordered_control_reads=len(control_reads),new_finite_requests=len(new_requests),
        isb_epoch_increment=arch.local_epoch-a0.local_epoch,resource_boundary=resource,
        stop=meta['stop'],zero_target_restore='PASS',physical_payload_copies=0,
        unrelated_business_checks_run=False,ttbr_transition_executed=False,
        explicit_omitted_caller_interval=meta['abi']['omitted_caller_interval'])
    (out/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
    print(json.dumps(dict(result='PASS',output=str(out),prefix_words=len(rawprefix['visited']),
        integrated_words=len(raw['visited']),resource=resource,stop=hex(p.state['pc']))))

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',required=True,type=Path);p.add_argument('--checkpoint',required=True,type=Path)
    run(p.parse_args())
