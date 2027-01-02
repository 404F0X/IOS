"""Continue real physical SPTM PAuth setup; independently rebuild raw C prefix."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
import unicorn
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import sptm_entry_source_control_check as prior
from sptm_entry_sprr_source import build as source_build,PIN
from sptm_loader_backing import LoaderBacking,Unbacked
from vnode_reference_check import U,Bus,Read,Write,Action

control=prior.control;tables=control.tables
load,save,compressed=control.load,control.save,control.compressed
HERE=Path(__file__).resolve().parent;Q=tables.loader.RESULT_ROOT
DEFAULT=Q/'sptm-entry-pauth'
KEYS=('apiakeylo_el1','apiakeyhi_el1','apibkeylo_el1','apibkeyhi_el1',
      'apdakeylo_el1','apdakeyhi_el1','apdbkeylo_el1','apdbkeyhi_el1','apgakeylo_el1','apgakeyhi_el1')
# PAuth key op2 is LO/HI=0/1 for A,2/3 for B within CRm1/2; GA is0/1.
KEY_ENCODINGS={
 'apiakeylo_el1':(3,0,2,1,0),'apiakeyhi_el1':(3,0,2,1,1),
 'apibkeylo_el1':(3,0,2,1,2),'apibkeyhi_el1':(3,0,2,1,3),
 'apdakeylo_el1':(3,0,2,2,0),'apdakeyhi_el1':(3,0,2,2,1),
 'apdbkeylo_el1':(3,0,2,2,2),'apdbkeyhi_el1':(3,0,2,2,3),
 'apgakeylo_el1':(3,0,2,3,0),'apgakeyhi_el1':(3,0,2,3,1)}
VENDOR={'s3_4_c15_c15_4':'S3_4_C15_C15_4','s3_4_c15_c1_0':'KERNKEYLO_EL1',
        's3_4_c15_c1_1':'KERNKEYHI_EL1',**{f's3_4_c15_c10_{i}':f'S3_4_C15_C10_{i}'for i in range(4)}}
BACKEND_ACCESS=dict(SCR_EL3=0x30401,HCR_EL2=0x30080000000,
    provenance='explicit Unicorn backend NS/AArch64/PAuth access controls; separate from community callback host bank')

class Input(C.Structure):_fields_=[('x',U*31)]+[(n,U)for n in 'defined_mask sp nzcv'.split()]
class Pending(C.Structure):_fields_=[('pc',U),('target',U),('arguments',U*8),('defined_argument_mask',U),('return_pc',U)]
class Result(C.Structure):_fields_=control.Result._fields_+[('pending',Pending),('waiting',C.c_uint),('reached_mmu',C.c_uint)]
def serial(r):
    result=control.serial(r)
    result['pending']={n:list(getattr(r.pending,n))if n=='arguments'else getattr(r.pending,n)for n,_ in Pending._fields_}
    return result
def pa(c,off):return control.pa(c,off)


def bind(c):
    words=control.bind(c);r=LoaderBacking(c['plan'])
    try:
        for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(r.read(pa(c,0x6b610),0x13c),pa(c,0x6b610)):
            words[i.address]=(bytes(i.bytes),i.mnemonic,i.op_str)
    finally:r.close()
    return words


class Domain(prior.SourceDomain):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.source.extended=True
    def call(self,kind,pc,operand):
        raw,mnemonic,op=self.words[pc];name=op.split(',')[-1 if kind==12 else 0].strip()
        source=None;before=None;value=0;reason=None
        if kind in (12,13)and name=='s3_6_c15_c12_4':
            source=self.source.call('guest_shadow',self.host,register='APSTS_EL1',value=operand,is_read=kind==12,spsr=self.pstate)
        elif kind in (12,13)and name=='s3_4_c15_c0_4':
            source=self.source.call('sysreg',self.host,register='APCTL_EL1',value=operand,is_read=kind==12,spsr=self.pstate)
        elif kind in (12,13)and name in VENDOR:
            source=self.source.call('guest_shadow',self.host,register=VENDOR[name],value=operand,is_read=kind==12,spsr=self.pstate)
        elif kind==13 and name in KEYS:
            before=self.regs.get(name)
            start=len(self.host.events)
            if self.c.get('pauth_backend_access')!=BACKEND_ACCESS:
                reason='explicit Unicorn PAuth backend access context missing'
            else:
                admitted=self.host.event('msr',name.upper(),operand)
                if admitted is None:reason='standard key host write admission missing: '+name
                else:self.regs[name]=operand
            host_events=self.host.events[start:]
        elif kind==12 and name=='mpidr_el1':
            value=self.c.get('pauth_mpidr')
            if value is None:reason='explicit software MPIDR input missing';value=0
        else:return super().call(kind,pc,operand)
        if source is not None:
            value=source.get('result',0)
            if not source['completed']:
                pending=source['pending'];reason='pinned m1n1 dependency pending: '+pending['kind']+' '+pending['name']
        event=dict(kind=kind,pc=pc,word=int.from_bytes(raw,'little'),operand=operand,known=reason is None,
            before=before,value=value,order_epoch=self.order,fetch_epoch=self.fetch_epoch,
            committed_accesses=len(self.accesses),committed_writes=sum(a[0]=='w'for a in self.accesses))
        if source is not None:event.update(community_source=PIN,source_events=source['events'])
        elif name in KEYS:event.update(standard_register_semantics='actual Unicorn instruction on original path',host_events=host_events)
        elif name=='mpidr_el1':event.update(input_provenance='explicit software CPU MPIDR')
        if reason:event['reason']=reason;self.failure=[3,pc,int.from_bytes(raw,'little'),0,reason]
        self.events.append(event);return reason is None,value


def configure_new_scope(domain,c):
    if c.get('pauth_poll_zero'):
        r=domain.source.call('guest_shadow',domain.host,register='APSTS_EL1',value=0)
        assert r['completed'],r


def original(c,parent,table_parent,out):
    """Reuse original prefix bytes/state; execute only new bound instructions."""
    words=bind(c);reader=LoaderBacking(c['plan'])
    for span in table_parent['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
    accesses=copy.deepcopy(table_parent['accesses'])
    domain=Domain(c,words,accesses,continuation=True,parent=table_parent)
    # Reconstruct the same source component from its actual recorded calls;
    # no predecessor machine instruction is executed again.
    for event in parent['architecture_events']:
        known,value=domain.call(event['kind'],event['pc'],event['operand'])
        assert known and value==event['value'],event
    domain.events=[];configure_new_scope(domain,c)
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    f=parent['frame'];u.reg_write(A.UC_ARM64_REG_PSTATE,f['PSTATE']);u.cpr_write(3,0,1,0,0,f['SCTLR_EL1'])
    if c.get('pauth_backend_access')==BACKEND_ACCESS:
        u.cpr_write(3,6,1,1,0,BACKEND_ACCESS['SCR_EL3'])
        u.cpr_write(3,4,1,1,0,BACKEND_ACCESS['HCR_EL2'])
    u.cpr_write(3,0,12,0,0,f['VBAR_EL1'])
    for name,enc in [('tcr_el1',(3,0,2,0,2)),('ttbr0_el1',(3,0,2,0,0)),('ttbr1_el1',(3,0,2,0,1)),('mair_el1',(3,0,10,2,0))]:
        u.cpr_write(*enc,parent['architecture']['registers'][name])
    if c.get('pauth_mpidr')is not None:u.cpr_write(3,0,0,0,5,c['pauth_mpidr'])
    def rid(i):return A.UC_ARM64_REG_X0+i if i<29 else A.UC_ARM64_REG_FP if i==29 else A.UC_ARM64_REG_LR
    for i in range(31):u.reg_write(rid(i),f['x'][i])
    if c.get('pauth_warm_component'):u.reg_write(rid(24),0)
    u.reg_write(A.UC_ARM64_REG_SP,f['sp']);u.reg_write(A.UC_ARM64_REG_PC,f['pc'])
    base=c['image_load_base'];size=c['plan']['images']['SPTM']['image_size']
    u.mem_map(base,size);u.mem_write(base,reader.read(base,size))
    trace=[];cpu=[];emulated=[];strict=[];fault=None;waiting=False;pending=None
    def frame():return dict(pc=u.reg_read(A.UC_ARM64_REG_PC),x=[u.reg_read(rid(i))for i in range(31)],
        sp=u.reg_read(A.UC_ARM64_REG_SP),nzcv=u.reg_read(A.UC_ARM64_REG_NZCV),PSTATE=u.reg_read(A.UC_ARM64_REG_PSTATE),
        VBAR_EL1=u.cpr_read(3,0,12,0,0),SCTLR_EL1=u.cpr_read(3,0,1,0,0),
        MPIDR_EL1=u.cpr_read(3,0,0,0,5),standard_pauth_keys={n:u.cpr_read(*enc)for n,enc in KEY_ENCODINGS.items()},
        backend_SCR_EL3=u.cpr_read(3,6,1,1,0),backend_HCR_EL2=u.cpr_read(3,4,1,1,0))
    def memory(machine,kind,a,n,value,_):
        nonlocal fault
        pc=machine.reg_read(A.UC_ARM64_REG_PC)
        try:
            if kind==unicorn.UC_MEM_READ:
                raw=reader.read(a,n);assert bytes(machine.mem_read(a,n))==raw;mode='r'
            else:
                raw=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(a,raw);mode='w'
            accesses.append([mode,pc,a,n,raw.hex()])
        except Unbacked as e:
            strict.append([1 if kind==unicorn.UC_MEM_READ else 2,pc,e.address,e.width,e.reason]);fault=frame();machine.emu_stop()
    u.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,memory)
    for _ in range(256):
        pc=u.reg_read(A.UC_ARM64_REG_PC)
        if pc==pa(c,0x6b748):break
        if pc==pa(c,0x6b610)and trace:waiting=True;break
        if pc==pa(c,0x6b6d4):
            strict.append([4,pc,pa(c,0x6b7ac),0,'real warm dependency6B7AC'])
            pending=dict(pc=pc,target=pa(c,0x6b7ac),return_pc=pa(c,0x6b6d8));break
        raw,mnemonic,op=words[pc];assert bytes(u.mem_read(pc,4))==reader.read(pc,4)==raw
        word=int.from_bytes(raw,'little');kind=None;operand=None
        if mnemonic in ('dsb','isb'):kind,operand=11,word
        elif mnemonic=='mrs':kind,operand=12,word
        elif mnemonic=='msr':kind,operand=13,u.reg_read(rid(int(op.split(',')[1].strip()[1:])))
        if kind is not None:
            known,value=domain.call(kind,pc,operand)
            if not known:strict.append(domain.failure);break
        vendor=kind in (12,13)and 's3_'in op
        if vendor:
            if kind==12:u.reg_write(rid(int(op.split(',')[0][1:])),value)
            u.reg_write(A.UC_ARM64_REG_PC,pc+4);emulated.append([pc,raw.hex()])
        else:
            try:u.emu_start(pc,0,count=1)
            except unicorn.UcError as error:
                failed=dict(name=c['name'],failed_pc=pc,word=raw.hex(),error=str(error),frame=frame(),trace=trace,
                    architecture=domain.state(),overlays=reader.state()['overlays'])
                compressed(out/(c['name']+'-Unicorn-failure.json.gz'),failed)
                raise
            cpu.append(pc)
            if kind==12:
                actual_value=u.reg_read(rid(int(op.split(',')[0][1:])))
                if actual_value!=value:
                    compressed(out/(c['name']+'-read-input-mismatch.json.gz'),dict(pc=pc,word=raw.hex(),expected=value,
                        actual=actual_value,frame=frame(),trace=trace,architecture=domain.state()))
                    raise AssertionError(('CPU read differs from explicit input',hex(pc),hex(actual_value),hex(value)))
            if kind==13 and op.split(',')[0]in KEYS:
                name=op.split(',')[0];assert u.cpr_read(*KEY_ENCODINGS[name])==operand
        if strict:break
        trace.append([pc,raw.hex()])
        assert u.reg_read(A.UC_ARM64_REG_PSTATE)==domain.pstate
        assert u.reg_read(A.UC_ARM64_REG_SP)==domain.sp[domain.pstate&1]
    else:raise AssertionError('new PAuth instruction budget')
    final=fault or frame()
    result=dict(name=c['name'],frame=final,status=strict[0][0]if strict else 0,strict=strict,trace=trace,
        waiting=waiting,reached_mmu=final['pc']==pa(c,0x6b748),pending=pending,
        new_original_words=len(trace),actual_Unicorn_words=len(cpu),source_emulated_words=emulated,
        architecture_events=domain.events,architecture=domain.state(),accesses=accesses,
        overlays=reader.state()['overlays'],inherited_original_overlays=table_parent['overlays'],
        raw_component_warm_override=c.get('pauth_warm_component',False),
        native_boot_admission=False,MMU_enabled=False)
    compressed(out/(c['name']+'-target.json.gz'),result)
    domain.source.close();reader.close();return result


def build_reference(out):
    out.mkdir(parents=True,exist_ok=True)
    units=[HERE/('sptm_entry_'+n+'.c')for n in ('seed','tables','control','pauth')]
    for unit in units+[p.with_suffix('.h')for p in units]:
        dst=out/unit.name
        if not dst.exists():dst.write_bytes(unit.read_bytes())
        assert dst.read_bytes()==unit.read_bytes(),'changed C requires new --reference-name'
    so=out/'reference.so'
    if not so.exists():
        p=subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(u)for u in units],'-o',str(so)],text=True,capture_output=True)
        save(out/'build.json',dict(returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
    lib=C.CDLL(str(so.resolve()))
    lib.vm_sptm_entry_seed_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(control.SeedInput),C.POINTER(control.Result)]
    lib.vm_sptm_entry_tables_reference.argtypes=[C.POINTER(Bus),U,U,U,U,C.POINTER(tables.Result)]
    lib.vm_sptm_entry_control_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(control.ControlInput),C.POINTER(control.Result)]
    lib.vm_sptm_entry_pauth_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(Input),C.POINTER(Result)]
    return lib


def reference(lib,c,table_parent):
    reader=LoaderBacking(c['plan']);reader.write(c['bootargs_address'],bytes.fromhex(c['partial_bootargs']))
    accesses=[];strict=[];domain=Domain(c,bind(c),accesses)
    @Read
    def read(_,pc,a,n,out):
        try:raw=reader.read(a,n)
        except Unbacked as e:strict.append([1,pc,e.address,e.width,e.reason]);return 0
        out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
    @Write
    def write(_,pc,a,n,value):
        raw=(value&((1<<(8*n))-1)).to_bytes(n,'little')
        try:reader.write(a,raw)
        except Unbacked as e:strict.append([2,pc,e.address,e.width,e.reason]);return 0
        accesses.append(['w',pc,a,n,raw.hex()]);return 1
    @Action
    def action(_,kind,pc,operand,out):
        known,value=domain.call(kind,pc,operand);out[0]=value;return int(known)
    bus=Bus(None,read,read,write,action)
    seed=control.Result();si=control.SeedInput(c['bootargs_address'],0x77770000,0)
    lib.vm_sptm_entry_seed_reference(C.byref(bus),c['image_load_base'],C.byref(si),C.byref(seed));assert not seed.status
    domain.flags(seed.nzcv);tr=tables.Result()
    lib.vm_sptm_entry_tables_reference(C.byref(bus),c['image_load_base'],seed.x[22],seed.x[23],seed.x[24],C.byref(tr));assert not tr.status
    assert accesses==table_parent['accesses'],'raw C prefix public-read/write proof'
    domain.flags(tr.exit_nzcv);cr=control.Result()
    ci=control.ControlInput(seed.x[20],tr.virt_base,tr.phys_base,tr.root0,tr.root1,seed.sp,tr.exit_nzcv)
    lib.vm_sptm_entry_control_reference(C.byref(bus),c['image_load_base'],C.byref(ci),C.byref(cr));assert not cr.status
    domain.events=[];configure_new_scope(domain,c)
    inp=Input();inp.x[:]=cr.x[:];inp.defined_mask=cr.defined_mask;inp.sp=cr.sp;inp.nzcv=cr.nzcv
    if c.get('pauth_warm_component'):inp.x[24]=0
    result=Result();lib.vm_sptm_entry_pauth_reference(C.byref(bus),c['image_load_base'],C.byref(inp),C.byref(result))
    if domain.failure:strict.append(domain.failure)
    if result.status==4 and result.pending.target:strict.append([4,result.pc,result.pending.target,0,'real warm dependency6B7AC'])
    data=dict(name=c['name'],result=serial(result),strict=strict,architecture_events=domain.events,
        architecture=domain.state(),accesses=accesses,overlays=reader.state()['overlays'],
        prefix=dict(seed=control.serial(seed),tables={n:getattr(tr,n)for n,_ in tr._fields_},control=control.serial(cr),
                    old_original_public_access_proof=True,target_state_imported=False))
    reader.close();domain.source.close();return data


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=DEFAULT)
    p.add_argument('--parent',type=Path,default=Q/'sptm-entry-source-control');p.add_argument('--table-parent',type=Path,default=Q/'sptm-entry-tables')
    p.add_argument('--reference-name',default='C');p.add_argument('--targets-only',action='store_true');args=p.parse_args()
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='actual physical610..748 can initialize PAuth/control/key state and relocate its own metadata using pinned community sysreg semantics plus real Unicorn standard registers',
        expected='cold stops before SCTLR; APSTS0 yields after one iteration; missingMPIDR and warmcallee remain strict; independent C rebuilds all earlier producers in one Bus',
        reject='target Frame/RAM/source state installed into C, hardware ready forced1, generic vendor regs assigned invented meanings, or mismatch in ordered access/CPU/source/host/RAM state'))
    inputs=out/'inputs.json.gz'
    if not inputs.exists():
        library=out/'source-build/source_adapter.so'
        if not library.exists():library=source_build(out/'source-build')
        base=load(args.parent/'inputs.json.gz')[0];cases=[]
        for label,poll,mpidr,warm in [('cold-source-ready',False,0x80000000,False),('APSTS-poll-zero',True,0x80000000,False),
                                      ('missing-MPIDR',False,None,False),('warm-raw-component',False,0x80000000,True),
                                      ('missing-backend-PAuth-access',False,0x80000000,False)]:
            c=copy.deepcopy(base);c.update(name=label,source_library=str(library),pauth_poll_zero=poll,
                pauth_mpidr=mpidr,pauth_warm_component=warm)
            c['pauth_backend_access']=copy.deepcopy(BACKEND_ACCESS)if label!='missing-backend-PAuth-access'else None
            c['source_host_writes']=sorted(set(c['source_host_writes'])|{n.upper()for n in KEYS})
            cases.append(c)
        compressed(inputs,cases)
    cases=load(inputs);parent=load(args.parent/'source-SPRR-complete-host-target.json.gz');tp=load(args.table_parent/'aligned-target.json.gz')
    targets=[]
    for c in cases:
        path=out/(c['name']+'-target.json.gz');t=load(path)if path.exists()else original(c,parent,tp,out)
        targets.append(t);print(dict(name=c['name'],words=t['new_original_words'],stop=hex(t['frame']['pc']),strict=t['strict']),flush=True)
    if args.targets_only:return
    co=out/args.reference_name;lib=build_reference(co);checks=[]
    for c,t in zip(cases,targets):
        path=co/(c['name']+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c,tp))
        g=load(path);r=g['result'];errors=[];expected=copy.deepcopy(t['architecture'])
        for name,value in control.predecessor_bank(tp)[0].items():expected['registers'].setdefault(name,value)
        for name in ('architecture_events','accesses','overlays'):
            if g[name]!=t[name]:errors.append(name)
        if g['architecture']!=expected:errors.append('source/host/guest architecture')
        if g['strict']!=t['strict']or r['status']!=t['status']or r['pc']!=t['frame']['pc']:errors.append('strict boundary')
        if bool(r['waiting'])!=t['waiting']or bool(r['reached_mmu'])!=t['reached_mmu']:errors.append('poll/MMU frontier')
        if r['sp']!=t['frame']['sp']or r['nzcv']!=t['frame']['nzcv']:errors.append('SP/NZCV')
        wrong=[i for i in range(31)if r['defined_mask']&(1<<i)and r['x'][i]!=t['frame']['x'][i]]
        if wrong:errors.append('defined GPR '+str(wrong))
        save(co/(c['name']+'-difference.json'),dict(errors=errors));assert not errors,(c['name'],errors)
        checks.append(dict(name=c['name'],status='PASS',new_original_words=t['new_original_words'],
            actual_Unicorn_words=t['actual_Unicorn_words'],source_model_words=len(t['source_emulated_words']),
            new_public_accesses=len(t['accesses'])-len(tp['accesses']),actions=r['actions'],stop=r['pc'],waiting=r['waiting'],strict=t['strict']))
    result=dict(status='PASS',cases=checks,new_original_words=sum(t['new_original_words']for t in targets),
        actual_Unicorn_words=sum(t['actual_Unicorn_words']for t in targets),
        source_model_words=sum(len(t['source_emulated_words'])for t in targets),
        independent_C_from_raw_seed_tables_control=True,native_boot_admission=False,MMU_enabled=False)
    save(out/'checks.json',result);save(co/'checks.json',result);print(json.dumps(result,indent=2))

if __name__=='__main__':main()
