"""Continue the source-workspace layout recipient into actual leaf commit."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,subprocess
from pathlib import Path
import sptm_layout_reserve_check as reserve
import sptm_layout_source_workspace_check as source_workspace
from vnode_reference_check import U,Call,Bus,Action,Invoke,load,save,compressed
live=reserve.live;Q=live.Q;HERE=Path(__file__).resolve().parent;State=reserve.State
SOURCE=Q/'sptm-layout-source-workspace'

class Result(C.Structure):
    _fields_=[('pending',Call)]+[(n,U)for n in
        'value stop missing width reads writes actions commit_calls pages_requested processed'.split()]+[(n,C.c_uint)for n in ('status','returned')]

def build(out):
    out.mkdir(parents=True,exist_ok=True)
    names=['sptm_boot_layout_commit.c','sptm_boot_layout_commit.h','sptm_boot_tables.c',
        'sptm_boot_tables.h','sptm_boot_allocate.c','sptm_boot_allocate.h',
        'sptm_page_permissions.c','sptm_page_permissions.h']
    for name in names:
        p=out/name
        if not p.exists():p.write_bytes((HERE/name).read_bytes())
        assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires a fresh reference-name'
    so=out/'reference.so'
    if not so.exists():
        cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(HERE/n)for n in names if n.endswith('.c')]+['-o',str(so)]
        p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
    lib=C.CDLL(str(so.resolve()))
    lib.vm_sptm_boot_layout_commit_state_at_reference.argtypes=[C.POINTER(Bus),U,U,
        C.POINTER(State),C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)]
    lib.vm_sptm_boot_layout_commit_state_at_reference.restype=C.c_int
    return lib

def original(c,parent,t,out,*,serialized=False):
    source=inspect.getsource(reserve.original);real_inspect=inspect
    class WithBarriers:
        @staticmethod
        def getsource(fn):
            text=real_inspect.getsource(fn)
            if fn is live.original:
                text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", "virtual=(start+(before['x'][int(inst.reg_name(mem.index)[1:])]if mem.index else 0)+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M")
                marker='    ns=dict(vars(fixups));'
                check="""  if op in('dmb','dsb','isb'):
   word=int.from_bytes(w[pc],'little');events.append(dict(kind=11,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)"""
                if serialized:
                    check="""  if op in('dmb','dsb','isb'):
   word=int.from_bytes(w[pc],'little');barrier_event=barriers.event(pc,word,accesses);events.append(barrier_event)
   if not barrier_event['known']:strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)"""
                patch="    text=text.replace('  try:u.emu_start(pc,0,count=1)',"+repr(check)+")\n"
                if serialized:
                    old=" initial=copy.deepcopy(resume['initial_frame'])if resume else frame();boundary="
                    new=" from sptm_boot_barriers import SerialDomain\n barriers=SerialDomain(c)\n"+old
                    patch+="    text=text.replace("+repr(old)+","+repr(new)+")\n"
                assert marker in text;text=text.replace(marker,patch+marker)
            return text
    ns=dict(vars(reserve));ns['inspect']=WithBarriers
    exec(compile(source,__file__+':same-recipient-original','exec'),ns)
    cc=copy.deepcopy(c);cc['helper_abi']=copy.deepcopy(c['layout_abi'])
    if serialized:
        t=copy.deepcopy(t);last=t['architecture_events'].pop()
        assert last==dict(kind=11,pc=live.fixups.base(c)+0x88208,operand=0xd5033bbf,known=False)
    return ns['original'](cc,parent,t,out)

def continuation(c,lib,*,barriers=None,continuation=None):
    serial=live.fixups.main.image.vr.pl.serial
    def run(h):
        state=h['reserve_state'];previous=h['reserve_result'];B=live.fixups.base(c)
        assert not previous.status and previous.stop==B+0x89028
        groups=[h[k]for k in('helper_accesses','helper_translated','helper_events','helper_errors','helper_strict','helper_calls')];start=[len(v)for v in groups]
        old_bus=h['helper_bus'];old_action=old_bus.action
        @Action
        def action(opaque,kind,pc,operand,out):
            if kind==11:
                if barriers is not None:
                    event=barriers.event(pc,operand,groups[0]);groups[2].append(event)
                    if event['known']:out[0]=0;return 1
                    groups[4].append([3,pc,operand,0]);return 0
                groups[2].append(dict(kind=11,pc=pc,operand=operand,known=False))
                groups[4].append([3,pc,operand,0]);return 0
            return old_action(opaque,kind,pc,operand,out)
        bus=Bus(old_bus.opaque,old_bus.read,old_bus.physical,old_bus.write,action)
        r=Result();s=State()
        lib.vm_sptm_boot_layout_commit_state_at_reference(C.byref(bus),B,B+0x89028,
            C.byref(state),8,h['helper_invoke'],None,C.byref(r),C.byref(s))
        if r.status and len(groups[4])==start[4]:groups[4].append([r.status,r.stop,r.missing,r.width])
        data=dict(scope='layout-commit',result=serial(r),final_state=serial(s),entry_state=serial(state),
            overlays=h['reader'].state()['overlays'],
            standard_pauth_keys={n:h['domain'].cpu.cpr_read(*enc)for n,enc in live.fixups.mmu.prior.KEY_ENCODINGS.items()})
        for key,group,j in zip(('accesses','translated_accesses','architecture_events','errors','strict','calls'),groups,start):data[key]=group[j:]
        data=copy.deepcopy(data)
        if continuation is not None:data['continuation']=continuation(dict(h,
            helper_bus=bus,commit_result=r,commit_state=s))
        return data
    return run

def compare(c,t,own,out,*,serialized=False):
    r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
    for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
        if t[key]!=own[key]:
            errors.append(key);a,b=t[key],own[key]
            if isinstance(a,list)and key!='overlays':
                j=next((j for j,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)))
                diff[key]=dict(index=j,original=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
            else:diff[key]='different'
    if(t['status'],t['stop'],[v[:4]for v in t['strict']])!=(r['status'],r['stop'],[v[:4]for v in own['strict']]):errors.append('strict/stop')
    if t['pending']or own['calls']:errors.append('unexpected callee dependency')
    f=t['strict_before_frame']if t['status']in(1,2)else t['frame']
    wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
    if wrong:errors.append('known GPR '+str(wrong))
    if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
    if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
    B=live.fixups.base(c)
    if serialized:
        if r['status']or r['stop']!=B+0x89094 or r['returned']:errors.append('descriptor commit boundary')
        barriers=[e for e in own['architecture_events']if e['kind']==11]
        if len(barriers)!=2*r['commit_calls']or any(not e['known']for e in barriers):errors.append('software barrier retirement')
    elif t['strict'][0][:4]!=[3,B+0x88208,0xd5033bbf,0]or r['returned']:errors.append('first commit DMB boundary')
    row=dict(status='FAIL'if errors else('PASS_LAYOUT_COMMIT_SERIAL_DOMAIN'if serialized else'PASS_LAYOUT_COMMIT_STRICT_DMB'),errors=errors,
        new_original_words=t['newly_executed_words'],total_original_scope_words=t['instructions'],
        ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(16,17,18,19)for e in t['architecture_events']),
        all_mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),stop=hex(r['stop']),
        known_mask=hex(s['known_mask']),commit_calls=r['commit_calls'],pages_requested=r['pages_requested'],
        serialized_software_domain=serialized,native_hardware_completion=False,
        same_live_layout_recipient=True,outer_layout_frame_active=True,
        target_RAM_or_CPU_imported_into_C=False,old_passed_guest_words_reexecuted=0,
        native_boot_admission=False,actual_main_caller_continuity=False)
    save(out/'difference.json',dict(errors=errors,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f))
    save(out/'checks.json',row);return row

def context(out,source_dir=SOURCE):
    c=copy.deepcopy(load(source_dir/'input.json.gz'));t=load(source_dir/'target.json.gz');B=live.fixups.base(c)
    assert not t['status']and t['stop']==B+0x89028,'source workspace reserve must complete first'
    c['layout_abi']['ret']=B+0x89094
    c['helper_ranges'] += [[0x89028,0x89094],[0x8810c,0x8829c],[0x87100,0x87334]]
    c['commit_scope']='same live source-BootKC-rs workspace/layout recipient; first descriptor commit to strict DMB88208'
    ip=out/'input.json.gz'
    if not ip.exists():compressed(ip,c)
    assert load(ip)==c,'changed raw input requires fresh output'
    _,_,receipt=source_workspace.bind(c);save(out/'source.json',receipt)
    stages,parent=live.boot.replay_prefix(c,out)
    save(out/'parent-checkpoint.json',dict(source=str(source_dir/'target.json.gz'),
        stop=t['stop'],instructions=t['instructions'],old_passed_guest_words_reexecuted=0,
        changed_inputs=['bound commit/leaf words','later layout stop boundary'],
        raw_caller_and_storage_unchanged=True,target_RAM_or_CPU_imported_into_C=False))
    return c,stages,parent,t

def reference(c,stages,out):
    lib=build(out/'commit')
    return source_workspace.reference(c,stages,out,continuation=continuation(c,lib))

def composed(g):
    prefix=source_workspace.composed(g);last=prefix['continuation'];assert last['scope']=='layout-commit'
    own=copy.deepcopy(last)
    for key in('accesses','translated_accesses','architecture_events','errors','strict','calls'):
        own[key]=prefix[key]+last[key]
    return own

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-layout-commit')
    p.add_argument('--source',type=Path,default=SOURCE);p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true')
    a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed result junction required'
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='the source-BootKC-rs producer and matching descriptor let the same layout recipient finish table reservation and reach actual leaf commit',
        expected='same recipient first descriptor PTE/refcounts commit, then strict DMB88208 with complete RAM/VA-PA/PAuth/knownCPU equality',
        reject='target state imported into C, raw workspace outputs redeclared, original passed scopes replayed, hardware barrier success assumed',native_boot_admission=False))
    c,stages,parent,t=context(out,a.source);tp=out/'target.json.gz'
    if not tp.exists():compressed(tp,original(c,parent,t,out))
    t=load(tp);print(dict(words=t['instructions'],new_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;co.mkdir(exist_ok=True);cp=co/'C.json.gz'
    if not cp.exists():compressed(cp,reference(c,stages,co))
    result=compare(c,t,composed(load(cp)),co);save(out/'checks.json',result);print(result,flush=True);assert not result['errors'],result
if __name__=='__main__':main()
