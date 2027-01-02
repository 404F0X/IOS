"""Execute actual physical SCTLR enable/tail using CPU-translated source tables.

The independent C path regenerates seed/tables/control/PAuth in the same Bus.
Only the original CPU path resumes saved original state. m1n1 supplies the
named Apple shadow semantics; standard stage1 translation belongs to Unicorn,
not the unavailable m1n1 MMU-on hypervisor shadow-table builder.
"""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
import unicorn
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import sptm_entry_pauth_check as prior
from sptm_entry_sprr_source import build as source_build,PIN
from sptm_loader_backing import LoaderBacking,Unbacked
from vnode_reference_check import U,Bus,Read,Write,Action

control=prior.control;tables=prior.tables;load,save,compressed=prior.load,prior.save,prior.compressed
HERE=Path(__file__).resolve().parent;Q=prior.Q;DEFAULT=Q/'sptm-entry-mmu'
PROFILE=dict(processing_elements=1,memory='source-backed Normal RAM',commit='synchronous program order',
             translation='Unicorn UC_TLB_CPU using actual produced 16KiB tables',
             high_VA_alias=False,device_DMA_observers=[],other_async_operations=[],native_observation=False)
class Result(C.Structure):_fields_=control.Result._fields_+[('waiting',C.c_uint),('reached_main',C.c_uint)]

def bind(c):
    words=prior.bind(c);r=LoaderBacking(c['plan'])
    try:
        for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(r.read(prior.pa(c,0x6b748),0x64),prior.pa(c,0x6b748)):
            words[i.address]=(bytes(i.bytes),i.mnemonic,i.op_str)
    finally:r.close()
    return words

class Domain(prior.Domain):
    def __init__(self,*args,**kw):
        super().__init__(*args,**kw)
        self.regs.update(self.c['mmu_standard_inputs'])
    def call(self,kind,pc,operand):
        if not prior.pa(self.c,0x6b748)<=pc<=prior.pa(self.c,0x6b7a8):return super().call(kind,pc,operand)
        raw,mnemonic,op=self.words[pc];word=int.from_bytes(raw,'little')
        name=op.split(',')[-1 if kind==12 else 0].strip();value=0;before=None;reason=None;source=None
        if kind==11:
            assert operand==word and mnemonic=='isb'
            if self.c.get('mmu_ordering')!=PROFILE:reason='explicit MMU-on serialized Normal-RAM context missing'
            else:self.fetch_epoch+=1
        elif name=='s3_4_c15_c12_0':
            if not self.c['mmu_community_shadow']:reason='native S3_4_C15_C12_0 context missing'
            else:
                source=self.source.call('guest_shadow',self.host,register='S3_4_C15_C12_0',
                                        value=operand,is_read=kind==12,spsr=self.pstate)
                value=source['result']
                if not source['completed']:reason='pinned m1n1 dependency pending: '+source['pending']['name']
        elif kind==12:
            assert operand==word and mnemonic=='mrs'
            if name=='currentel':value=self.pstate&0xc
            elif name in self.regs:value=self.regs[name]
            else:reason='standard MMU-tail CPU input missing: '+name
        elif kind==13:
            assert mnemonic=='msr'
            if name in ('sctlr_el1','mdscr_el1'):
                before=self.regs.get(name);self.regs[name]=operand
            else:reason='unsupported MMU-tail CPU write: '+name
        else:reason='unsupported MMU-tail architecture action'
        event=dict(kind=kind,pc=pc,word=word,operand=operand,known=reason is None,before=before,value=value,
            order_epoch=self.order,fetch_epoch=self.fetch_epoch,committed_accesses=len(self.accesses),
            committed_writes=sum(a[0]=='w'for a in self.accesses))
        if source is not None:event.update(community_source=PIN,source_events=source['events'])
        if reason:event['reason']=reason;self.failure=[3,pc,word,0,reason]
        self.events.append(event);return reason is None,value
    def state(self):
        d=super().state()
        self.source.lib.adapter_extra_get.argtypes=[C.c_void_p,C.c_uint]
        self.source.lib.adapter_extra_get.restype=C.c_uint64
        d.update(mmu_tail_shadow=self.source.lib.adapter_extra_get(self.source.handle,200),
                 standard_stage1_owner='actual CPU backend; community hypervisor MMU-on shadow builder not invoked')
        return d

def rid(i):return A.UC_ARM64_REG_X0+i if i<29 else A.UC_ARM64_REG_FP if i==29 else A.UC_ARM64_REG_LR

def original(c,parent,cp,tp,out):
    r=LoaderBacking(c['plan'])
    for span in parent['overlays']:r.write(span['address'],bytes.fromhex(span['data']))
    accesses=copy.deepcopy(parent['accesses']);words=bind(c)
    d=Domain(c,words,accesses,continuation=True,parent=tp)
    for event in cp['architecture_events']+parent['architecture_events']:
        ok,value=d.call(event['kind'],event['pc'],event['operand']);assert ok and value==event['value'],event
    d.events=[];d.flags(parent['frame']['nzcv'])
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    u.ctl_set_tlb_mode(unicorn.UC_TLB_CPU)
    f=parent['frame'];u.cpr_write(3,6,1,1,0,f['backend_SCR_EL3']);u.cpr_write(3,4,1,1,0,f['backend_HCR_EL2'])
    u.reg_write(A.UC_ARM64_REG_PSTATE,f['PSTATE'])
    for name,enc in {'sctlr_el1':(3,0,1,0,0),'tcr_el1':(3,0,2,0,2),'ttbr0_el1':(3,0,2,0,0),
                     'ttbr1_el1':(3,0,2,0,1),'mair_el1':(3,0,10,2,0),'vbar_el1':(3,0,12,0,0)}.items():
        u.cpr_write(*enc,d.regs[name])
    for name,enc in prior.KEY_ENCODINGS.items():u.cpr_write(*enc,f['standard_pauth_keys'][name])
    for name,enc in {'mdscr_el1':(2,0,0,2,2)}.items():
        if name in c['mmu_standard_inputs']:u.cpr_write(*enc,c['mmu_standard_inputs'][name])
    for i in range(31):u.reg_write(rid(i),f['x'][i])
    u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])
    base=c['image_load_base'];size=c['plan']['images']['SPTM']['image_size'];u.mem_map(base,size);u.mem_write(base,r.read(base,size))
    trace=[];cpu=[];emulated=[];fetches=[];strict=[];invalid=[]
    delta=(f['x'][22]-f['x'][23])&((1<<64)-1);main_va=(prior.pa(c,0x73638)+delta)&((1<<64)-1)
    def frame():return dict(pc=u.reg_read(A.UC_ARM64_REG_PC),x=[u.reg_read(rid(i))for i in range(31)],
        sp=u.reg_read(A.UC_ARM64_REG_SP),nzcv=u.reg_read(A.UC_ARM64_REG_NZCV),PSTATE=u.reg_read(A.UC_ARM64_REG_PSTATE),
        SCTLR_EL1=u.cpr_read(3,0,1,0,0),MDSCR_EL1=u.cpr_read(2,0,0,2,2),
        standard_pauth_keys={n:u.cpr_read(*enc)for n,enc in prior.KEY_ENCODINGS.items()})
    def code(machine,pc,n,_):
        enabled=bool(machine.cpr_read(3,0,1,0,0)&1);root=d.regs['ttbr1_el1'if pc>>63 else 'ttbr0_el1']
        address,path=tables.walk(r,root,pc)if enabled else(pc,[])
        assert address is not None and r.read(address,n)==words[pc][0]
        fetches.append(dict(pc=pc,physical_address=address,word=r.read(address,n).hex(),MMU_enabled=enabled,walk=path))
    def bad(machine,kind,address,n,value,_):
        invalid.append(dict(kind=kind,address=address,width=n,pc=machine.reg_read(A.UC_ARM64_REG_PC)));return False
    u.hook_add(unicorn.UC_HOOK_CODE,code);u.hook_add(unicorn.UC_HOOK_MEM_INVALID,bad)
    for _ in range(64):
        pc=u.reg_read(A.UC_ARM64_REG_PC)
        if pc==main_va:break
        raw,mnemonic,op=words[pc];word=int.from_bytes(raw,'little');kind=None;operand=0
        if mnemonic=='isb':kind,operand=11,word
        elif mnemonic=='mrs':kind,operand=12,word
        elif mnemonic=='msr':
            source=op.split(',')[1].strip();kind,operand=13,0 if source=='xzr'else u.reg_read(rid(int(source[1:])))
        if kind is not None:
            known,value=d.call(kind,pc,operand)
            if not known:strict.append(d.failure);break
        if 's3_'in op:
            if kind==12:u.reg_write(rid(int(op.split(',')[0][1:])),value)
            u.reg_write(A.UC_ARM64_REG_PC,pc+4);emulated.append([pc,raw.hex()])
        else:
            try:u.emu_start(pc,0,count=1)
            except unicorn.UcError as error:
                compressed(out/(c['name']+'-failure.json.gz'),dict(error=str(error),frame=frame(),trace=trace,invalid=invalid,
                    fetches=fetches,architecture=d.state()));raise
            cpu.append(pc)
            if kind==12:assert u.reg_read(rid(int(op.split(',')[0][1:])))==value,(hex(pc),value)
            if kind==13 and op.startswith('sctlr_el1,'):assert u.cpr_read(3,0,1,0,0)==operand
            if kind==13 and op.startswith('mdscr_el1,'):assert u.cpr_read(2,0,0,2,2)==operand
        trace.append([pc,raw.hex()]);d.flags(u.reg_read(A.UC_ARM64_REG_NZCV))
        assert d.pstate==u.reg_read(A.UC_ARM64_REG_PSTATE)
    else:raise AssertionError('MMU tail word budget')
    assert not invalid
    translated_main,path=tables.walk(r,d.regs['ttbr1_el1'],main_va)
    data=dict(name=c['name'],frame=frame(),status=3 if strict else 0,strict=strict,trace=trace,
        new_original_words=len(trace),actual_Unicorn_words=len(cpu),source_emulated_words=emulated,
        architecture_events=d.events,architecture=d.state(),accesses=accesses,overlays=r.state()['overlays'],
        fetches=fetches,MMU_enabled=bool(u.cpr_read(3,0,1,0,0)&1),reached_main=u.reg_read(A.UC_ARM64_REG_PC)==main_va,
        main_translation=dict(VA=main_va,PA=translated_main,path=path,word=r.read(translated_main,4).hex()),
        physical_image_mapping_only=True,high_VA_alias_installed=False,native_boot_admission=False,
        original_prefix_reexecuted=False)
    compressed(out/(c['name']+'-target.json.gz'),data);d.source.close();r.close();return data

def build(out):
    out.mkdir(parents=True,exist_ok=True);units=[HERE/('sptm_entry_'+n+'.c')for n in ('seed','tables','control','pauth','mmu')]
    for unit in units+[p.with_suffix('.h')for p in units]:
        dst=out/unit.name
        if not dst.exists():dst.write_bytes(unit.read_bytes())
        assert dst.read_bytes()==unit.read_bytes(),'changed C requires a new --reference-name'
    so=out/'reference.so'
    if not so.exists():
        p=subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(x)for x in units],'-o',str(so)],capture_output=True,text=True)
        save(out/'build.json',dict(returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
    lib=C.CDLL(str(so));lib.vm_sptm_entry_seed_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(control.SeedInput),C.POINTER(control.Result)]
    lib.vm_sptm_entry_tables_reference.argtypes=[C.POINTER(Bus),U,U,U,U,C.POINTER(tables.Result)]
    lib.vm_sptm_entry_control_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(control.ControlInput),C.POINTER(control.Result)]
    lib.vm_sptm_entry_pauth_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(prior.Input),C.POINTER(prior.Result)]
    lib.vm_sptm_entry_mmu_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(prior.Input),C.POINTER(Result)]
    return lib

def reference(lib,c,tp,pp,*,continuation=None,domain_type=Domain,prepublish=None):
    r=LoaderBacking(c['plan']);r.write(c['bootargs_address'],bytes.fromhex(c['partial_bootargs']))
    publication=prepublish(r,c)if prepublish is not None else None
    accesses=[];strict=[];d=domain_type(c,bind(c),accesses)
    @Read
    def read(_,pc,a,n,out):
        try:raw=r.read(a,n)
        except Unbacked as e:strict.append([1,pc,e.address,e.width,e.reason]);return 0
        out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
    @Write
    def write(_,pc,a,n,value):
        raw=(value&((1<<(n*8))-1)).to_bytes(n,'little')
        try:r.write(a,raw)
        except Unbacked as e:strict.append([2,pc,e.address,e.width,e.reason]);return 0
        accesses.append(['w',pc,a,n,raw.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):
        ok,value=d.call(kind,pc,operand);out[0]=value;return int(ok)
    b=Bus(None,read,read,write,action);seed=control.Result();si=control.SeedInput(c['bootargs_address'],0x77770000,0)
    lib.vm_sptm_entry_seed_reference(C.byref(b),c['image_load_base'],C.byref(si),C.byref(seed));assert not seed.status
    d.flags(seed.nzcv);tr=tables.Result();lib.vm_sptm_entry_tables_reference(C.byref(b),c['image_load_base'],seed.x[22],seed.x[23],seed.x[24],C.byref(tr));assert not tr.status
    assert accesses==tp['accesses'],'reused raw table-producer read/write proof'
    d.flags(tr.exit_nzcv);cr=control.Result();ci=control.ControlInput(seed.x[20],tr.virt_base,tr.phys_base,tr.root0,tr.root1,seed.sp,tr.exit_nzcv)
    lib.vm_sptm_entry_control_reference(C.byref(b),c['image_load_base'],C.byref(ci),C.byref(cr));assert not cr.status
    inp=prior.Input();inp.x[:]=cr.x[:];inp.defined_mask=cr.defined_mask;inp.sp=cr.sp;inp.nzcv=cr.nzcv
    pr=prior.Result();lib.vm_sptm_entry_pauth_reference(C.byref(b),c['image_load_base'],C.byref(inp),C.byref(pr));assert not pr.status and pr.reached_mmu
    assert accesses==pp['accesses'],'reused PAuth producer read/write proof'
    d.events=[];inp.x[:]=pr.x[:];inp.defined_mask=pr.defined_mask;inp.sp=pr.sp;inp.nzcv=pr.nzcv
    result=Result();lib.vm_sptm_entry_mmu_reference(C.byref(b),c['image_load_base'],C.byref(inp),C.byref(result));d.flags(result.nzcv)
    if d.failure:strict.append(d.failure)
    data=dict(name=c['name'],result=control.serial(result),strict=strict,architecture=d.state(),architecture_events=d.events,
        accesses=accesses,overlays=r.state()['overlays'],prefix_original_read_proof=True,target_state_imported=False,
        independently_recomputed_PAuth_keys={n:d.regs[n]for n in prior.KEYS})
    if prepublish is not None:data['prepublication']=publication
    if continuation is not None:
        data['continuation']=continuation(dict(bus=b,reader=r,domain=d,result=result,library=lib,
            producer_results=dict(seed=seed,tables=tr,control=cr,pauth=pr),callbacks=(read,write,action),strict=strict,
            **({'prepublication':publication}if prepublish is not None else{})))
    d.source.close();r.close();return data

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=DEFAULT)
    p.add_argument('--reference-name',default='C');p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='real physical PAuth predecessor can enable the actual CPU MMU, consume its produced tables, and RET to high-VA main using pinned source vendor shadow semantics',
        expected='same-domain raw C producers and actual CPU standard instructions agree; missing vendor/debug/order contexts stop exactly; no high-VA alias',
        reject='original target RAM/Frame copied into C, invented native vendor value, identity PAC, bypassed actual CPU translation or mismatched architecture/accesses'))
    ip=out/'inputs.json.gz'
    if not ip.exists():
        library=source_build(out/'source-build');base=load(Q/'sptm-entry-pauth/inputs.json.gz')[0]
        u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
        software_regs=dict(mdscr_el1=u.cpr_read(2,0,0,2,2),midr_el1=u.cpr_read(3,0,0,0,0))
        save(out/'new-standard-inputs.json',dict(values=software_regs,provenance='fresh Unicorn ARM64_MAX read before new scope; no native observation; old prefix has no reads of these inputs'))
        cases=[]
        for name in ('community-shadow','native-vendor-unknown','missing-debug-input','missing-ordering'):
            c=copy.deepcopy(base);c.update(name=name,source_library=str(library),mmu_standard_inputs=copy.deepcopy(software_regs),
                mmu_community_shadow=name!='native-vendor-unknown',mmu_ordering=copy.deepcopy(PROFILE)if name!='missing-ordering'else None)
            if name=='missing-debug-input':del c['mmu_standard_inputs']['mdscr_el1']
            cases.append(c)
        compressed(ip,cases)
    cases=load(ip);pp=load(Q/'sptm-entry-pauth/cold-source-ready-target.json.gz')
    cp=load(Q/'sptm-entry-source-control/source-SPRR-complete-host-target.json.gz');tp=load(Q/'sptm-entry-tables/aligned-target.json.gz')
    targets=[]
    for c in cases:
        path=out/(c['name']+'-target.json.gz');t=load(path)if path.exists()else original(c,pp,cp,tp,out)
        targets.append(t);print(dict(name=c['name'],words=t['new_original_words'],pc=hex(t['frame']['pc']),strict=t['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;lib=build(co);checks=[]
    for c,t in zip(cases,targets):
        path=co/(c['name']+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c,tp,pp))
        g=load(path);rr=g['result'];errors=[]
        for name in ('strict','architecture','architecture_events','accesses','overlays'):
            if g[name]!=t[name]:errors.append(name)
        for name in ('pc','sp','nzcv'):
            if rr[name]!=t['frame'][name]:errors.append(name)
        if rr['status']!=t['status']or bool(rr['reached_main'])!=t['reached_main']:errors.append('boundary')
        wrong=[i for i in range(31)if rr['defined_mask']&(1<<i)and rr['x'][i]!=t['frame']['x'][i]]
        if wrong:errors.append('defined GPR '+str(wrong))
        if g['independently_recomputed_PAuth_keys']!=t['frame']['standard_pauth_keys']:errors.append('standard PAuth keys')
        save(co/(c['name']+'-difference.json'),dict(errors=errors));assert not errors,(c['name'],errors)
        checks.append(dict(name=c['name'],status='PASS',new_original_words=t['new_original_words'],actual_Unicorn_words=t['actual_Unicorn_words'],
            source_words=len(t['source_emulated_words']),actions=rr['actions'],MMU_enabled=t['MMU_enabled'],reached_main=t['reached_main'],strict=t['strict']))
    result=dict(status='PASS',cases=checks,new_original_words=sum(t['new_original_words']for t in targets),
        actual_Unicorn_words=sum(t['actual_Unicorn_words']for t in targets),source_words=sum(len(t['source_emulated_words'])for t in targets),
        original_prefix_reexecuted=False,C_recomputed_raw_seed_tables_control_PAuth=True,high_VA_alias_installed=False,native_boot_admission=False)
    save(out/'checks.json',result);save(co/'checks.json',result);print(json.dumps(result,indent=2))

if __name__=='__main__':main()
