"""One new real74fac caller continuation; no old producer execution."""
import argparse,copy,ctypes as C,json,os,subprocess,sys
from pathlib import Path
from datetime import datetime,timezone
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from research.sptm import startup
from research.recovery.sptm_boot_base import jsonable
from research.recovery.sptm_loader_restore import overlays,relative_reference
from research.sptm_startup_memory.ctrr_control_tail_check import restore as restore_previous,rebase
from research.sptm_startup_memory.counter_setup import synchronize_component_pstate
from research.sptm_startup_memory.post_counter import B,ENTRY,MSRS,BARRIERS,TLBIS,ORDER,WORDS,install,lab_context
from research.sptm_startup_memory.post_counter_oracle import original
U=C.c_uint64
class Bank(C.Structure):_fields_=[('ctxr',U*4),('writes',C.c_uint)]
FAULT=dict(pc=B+0x74fbc,address=0x111109b4,width=8)


def restore(args,*,expected_pc=FAULT['pc']):
    p,old,saved=restore_previous(args,expected_pc=expected_pc)
    meta=saved['post_counter'];arch=install(p,old,meta['context'])
    arch.post_counter_state=copy.deepcopy(meta['state'])
    return p,arch,saved


def run(args):
    out=args.out;out.mkdir(parents=True,exist_ok=False)
    p,old,saved=restore_previous(args);arch=install(p,old,lab_context(p))
    initial=copy.deepcopy(p.state);physical=bytes(p.backing.data);stack=bytes(p.backing.storages[0]['data'])
    initial_acc=copy.deepcopy(arch.ctrr_control_state);initial_genter=copy.deepcopy(arch.genter_state)
    initial_request_count=len(p.finite.requests);epoch=arch.local_epoch
    assert initial['pc']==ENTRY and initial['x'][20]==0x11110014
    for off,row in WORDS.items():assert p.backing.read(0,B+off,4)==row[0].to_bytes(4,'little')
    try:startup.execute(p.route,p.token,ENTRY-B,limit=200)
    except Exception as exc:
        assert getattr(exc,'pc',None)==FAULT['pc']and exc.why=='NEED_EXPLICIT_MAPPED_VIEW_STORAGE_'+hex(FAULT['address'])
        stop=dict(pc=FAULT['pc'],reason=exc.why,address=FAULT['address'],width=8,
            instruction='ldr x2, [x20, #0x9a0]',missing_input='enclosing73638 caller X20; preserved LAB sentinel',
            actual_writer=dict(pc=B+0x736f8,word=0xb0ffff34,instruction='adrp x20, #0xfffffff027058000'))
    else:raise AssertionError('missing original caller register ABI must stop')
    finally:synchronize_component_pstate(arch)
    q=arch.post_counter_state
    assert q['operation_index']==len(ORDER)and len(q['writes'])==12 and len(q['requests'])==2
    assert q['tlbi']is None and q['dsb']is None and not arch.window
    assert arch.ctrr_control_state==initial_acc and arch.genter_state==initial_genter
    assert bytes(p.backing.storages[0]['data'])==stack
    assert arch.local_epoch==epoch+5
    new_requests=p.finite.requests[initial_request_count:]
    assert len(new_requests)==2 and all(r['status']=='completed'for r in new_requests)
    assert [r['pc']for r in new_requests]==sorted(TLBIS)
    assert p.backing.integer(initial['x'][19]+1,1)==1
    assert p.state['x'][2]==initial['x'][2]
    changes=overlays(physical,p.backing.data)
    assert sum(len(bytes.fromhex(row['bytes']))for row in changes)==1
    checkpoint=copy.deepcopy(saved)
    checkpoint.update(frame=p.state,stack_banks=p.bank_arch.stack_context,genter_state=arch.genter_state,
        gxf_control_bank=arch.control_bank,fetch_token=p.token,pipeline=arch.pipeline_arch.pipeline,finite_requests=p.finite.requests)
    checkpoint['maintenance'].update(local_epoch=arch.local_epoch,window=arch.window)
    base=(args.checkpoint.parent/saved['ram']['path']).read_bytes()
    checkpoint['ram']['overlays']=overlays(base,p.backing.data)
    rebase(checkpoint,args.checkpoint,out/'continued.json')
    checkpoint['ctrr_control_tail']['source_checkpoint']=relative_reference(out/'continued.json',
        args.checkpoint.parent/saved['ctrr_control_tail']['source_checkpoint'])
    checkpoint['post_counter']=dict(context=arch.post_counter_context,state=q,stop=stop,
        source_checkpoint=relative_reference(out/'continued.json',args.checkpoint),
        provenance='same PA-backed LAB Frame/Bus; actual caller and CTXR finalizer; no native TTBR transition')
    (out/'continued.json').write_text(json.dumps(jsonable(checkpoint),indent=2)+'\n')
    # From here onward verification can use this saved state without rerunning target.
    so=out/'post_counter.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(Path(__file__).with_name('post_counter.c'))],check=True,env=dict(os.environ,TMPDIR=str(out)))
    c=C.CDLL(str(so));c.post_counter_write.argtypes=[C.POINTER(Bank),U,C.c_uint32,U]
    bank=Bank();seen=[];operations=[]
    def architecture(u,pc,word,text,reg):
        if pc in MSRS:
            value=u.reg_read(reg('x8'));assert c.post_counter_write(C.byref(bank),pc,word,value)==0
            seen.append(dict(pc=pc,value=value))
        elif pc in BARRIERS or pc in TLBIS:pass
        else:return False
        operations.append(pc);u.reg_write(reg('pc'),pc+4);return True
    dt=(args.checkpoint.parent/saved['loader_layout']['runtime_dt']).read_bytes()
    raw=original(physical,stack,initial,p.backing.abi,arch.key_b,B+0x410000,dt,arch.code_words,None,
        architecture=architecture,expected_fault=FAULT)
    assert raw['frame']=={k:p.state[k]for k in raw['frame']}
    assert raw['physical']==bytes(p.backing.data)and raw['stack']==stack
    assert operations==list(ORDER)and seen==[dict(pc=r['pc'],value=r['value'])for r in q['writes']]
    assert bank.writes==12 and list(bank.ctxr)==q['ctxr_el1']
    assert raw['writes']==[['w',B+0x74fb4,initial['x'][19]+1,'01']]
    rp,ra,rs=restore(argparse.Namespace(artifact_root=args.artifact_root,checkpoint=out/'continued.json'))
    assert rp.state==p.state and ra.post_counter_state==q and ra.local_epoch==arch.local_epoch
    assert bytes(rp.backing.data)==bytes(p.backing.data)and rp.finite.requests==p.finite.requests
    checks=dict(result='PASS',source_checkpoint=checkpoint['post_counter']['source_checkpoint'],
        new_target_instructions=len(raw['visited']),visited=[hex(pc)for pc in raw['visited']],
        original_full_frame_physical_stack_match=True,original_precise_load_fault=raw['faults'],
        independent_c_twelve_shadow_writes_match=True,source_pin=arch.post_counter_context['source_pin'],
        new_finite_requests=new_requests,isb_epoch_increment=5,control_writes=q['writes'],
        physical_changes=changes,stack_bytes_written=0,physical_payload_copies=0,zero_target_restore='PASS',
        stop=stop,ttbr_transition_executed=False,real_boot_boundary='890b0 loader/TTBR gap remains')
    (out/'checks.json').write_text(json.dumps(jsonable(checks),indent=2)+'\n')
    print(json.dumps(dict(result='PASS',output=str(out),instructions=len(raw['visited']),stop=stop,new_finite_requests=2)))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',required=True,type=Path)
    parser.add_argument('--checkpoint',type=Path);parser.add_argument('--out',type=Path)
    a=parser.parse_args();a.checkpoint=a.checkpoint or a.artifact_root/'runs/sptm-ctrr-control-tail-20261210T194645.604923Z/continued.json'
    a.out=a.out or a.artifact_root/'runs'/('sptm-post-counter-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ'))
    run(a)
