"""Continue the same physical SPTM entry; independently compose C producers."""
from __future__ import annotations
import argparse,copy,ctypes as C,json,subprocess
from pathlib import Path
import unicorn
from unicorn import arm64_const as A
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
import sptm_entry_tables_check as tables
from sptm_loader_backing import LoaderBacking,Unbacked
from vnode_reference_check import U,Bus,Read,Write,Action,load,save,compressed

HERE=Path(__file__).resolve().parent;B=tables.B;M=(1<<64)-1
PROFILE=dict(processing_elements=1,memory='source-backed Normal RAM',commit='synchronous program order',
    device_DMA_observers=[],other_async_operations=[],MMU_enabled=False,native_observation=False)
class SeedInput(C.Structure):_fields_=[(n,U)for n in 'raw_bootargs sp nzcv'.split()]
class ControlInput(C.Structure):_fields_=[(n,U)for n in 'raw_bootargs virt_base phys_base root0 root1 sp nzcv'.split()]
class Result(C.Structure):
    _fields_=[('x',U*31)]+[(n,U)for n in 'defined_mask sp pc nzcv stop missing width reads writes actions failed_kind failed_operand'.split()]+[('status',C.c_uint)]
def serial(r):return {n:list(getattr(r,n))if n=='x'else getattr(r,n)for n,_ in r._fields_}
def pa(c,off):return tables.physical(c,B+off)

def predecessor_bank(parent):
    """Recover an omitted bookkeeping field from the saved actual instruction."""
    operations=parent['architecture_operations']
    writes=[o for o in operations if o['mnemonic']=='msr'and o['operands'].startswith('oslar_el1,')]
    assert len(writes)==1 and writes[0]['word']=='9f1010d5'and writes[0]['operands']=='oslar_el1, xzr'
    assert writes[0]['execution']=='actual Unicorn instruction'
    return {'oslar_el1':0},writes

def bind(c):
    reader=LoaderBacking(c['plan']);decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={}
    try:
        for off,n in [(0x68388,4),(0x6b000,0xd0),(0x6b374,0x30),(0x6b544,0xd0)]:
            address=pa(c,off)
            for i in decoder.disasm(reader.read(address,n),address):words[i.address]=(bytes(i.bytes),i.mnemonic,i.op_str)
    finally:reader.close()
    return words

class Domain:
    """One explicit synchronous physical-RAM domain, with strict SPRR gate.

    Standard CPU register effects are checked against actual Unicorn execution
    on the original path. Native SPRR activation has no implicit cold defaults.
    """
    def __init__(self,c,words,accesses,*,continuation=False,parent=None):
        self.c=c;self.words=words;self.accesses=accesses;self.events=[];self.order=0;self.fetch_epoch=0;self.tlbi=[]
        self.profile=c.get('barrier_domain');self.source=None
        self.pstate=0x5;self.sp=[0,0x77770000]
        self.regs={'sctlr_el1':0};self.failure=None
        if continuation:
            assert parent is not None and parent['frame']['SCTLR_EL1']==0
            self.pstate=parent['frame']['PSTATE'];self.sp[1]=parent['frame']['sp'];self.regs['vbar_el1']=parent['frame']['VBAR_EL1']
            self.regs.update(predecessor_bank(parent)[0])
    def flags(self,nzcv):self.pstate=(self.pstate&~(15<<28))|(nzcv&(15<<28))
    def call(self,kind,pc,operand):
        raw,mnemonic,op=self.words[pc];word=int.from_bytes(raw,'little');before=None;value=0;reason=None
        if self.c.get('CPU_context')is None and kind in (12,13):
            reason='native entry CPU/system-register context missing'
        elif kind==11:
            assert operand==word and mnemonic in ('dsb','isb')
            if self.profile!=PROFILE:reason='complete serialized physical RAM ordering context missing'
            elif self.regs['sctlr_el1']&1:reason='entry service requires the still-MMU-off physical domain'
            else:
                if mnemonic=='dsb':self.order+=1
                else:self.fetch_epoch+=1
        elif kind==12:
            assert operand==word and mnemonic=='mrs';name=op.split(',')[1].strip()
            if name=='currentel':value=self.pstate&0xc
            elif name in self.regs:value=self.regs[name]
            else:reason='CPU read input missing: '+name
        elif kind==13:
            assert mnemonic=='msr';name=op.split(',')[0].strip()
            if name=='daifset':before=self.pstate;self.pstate|=(operand&15)<<6
            elif name=='spsel':
                before=self.pstate;self.pstate=(self.pstate&~1)|(operand&1);value=self.sp[self.pstate&1]
            elif name=='oslar_el1':before=self.regs.get(name);self.regs[name]=operand
            elif name in ('vbar_el1','tcr_el1','ttbr0_el1','ttbr1_el1','mair_el1'):
                before=self.regs.get(name);self.regs[name]=operand
            elif name.startswith('s3_'):
                reason='SPRR prepare/activation runtime context missing: '+name
            else:reason='unsupported entry CPU write: '+name
        elif kind==14:
            assert mnemonic=='tlbi'and operand==word
            if self.profile!=PROFILE or self.regs['sctlr_el1']&1:reason='complete MMU-off local TLB context missing'
            else:self.tlbi.append(dict(pc=pc,valid_entries=[],outstanding_accesses=[],complete=True))
        elif kind==15:
            assert mnemonic=='mov'and op.startswith('sp,');before=self.sp[self.pstate&1];self.sp[self.pstate&1]=operand
        else:reason='unsupported action kind'
        event=dict(kind=kind,pc=pc,word=word,operand=operand,known=reason is None,
            before=before,value=value,order_epoch=self.order,fetch_epoch=self.fetch_epoch,
            committed_accesses=len(self.accesses),committed_writes=sum(a[0]=='w'for a in self.accesses))
        if reason:event['reason']=reason;self.failure=[3,pc,word,0,reason]
        self.events.append(event);return reason is None,value
    def state(self):
        return dict(PSTATE=self.pstate,SP_EL0=self.sp[0],SP_EL1=self.sp[1],registers=self.regs,
            order_epoch=self.order,fetch_epoch=self.fetch_epoch,TLBI_requests=self.tlbi,native_observation=False)

def original(c,parent,out):
    words=bind(c);reader=LoaderBacking(c['plan'])
    for span in parent['overlays']:reader.write(span['address'],bytes.fromhex(span['data']))
    assert parent['frame']['pc']==pa(c,0x6b374)and parent['reached_table_boundary']
    # The saved same-domain predecessor has no SIMD access or SP_EL0 read.
    # Declaring the unused private SP_EL0 slot therefore changes no old input.
    assert all(not op['operands'].startswith('spsel')for op in parent['architecture_operations'])
    u=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM);u.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    f=parent['frame'];u.reg_write(A.UC_ARM64_REG_PSTATE,f['PSTATE']);u.cpr_write(3,0,1,0,0,f['SCTLR_EL1'])
    u.cpr_write(3,0,12,0,0,f['VBAR_EL1']);u.cpr_write(3,0,4,1,0,0)
    for i in range(29):u.reg_write(A.UC_ARM64_REG_X0+i,f['x'][i])
    u.reg_write(A.UC_ARM64_REG_FP,f['x'][29]);u.reg_write(A.UC_ARM64_REG_LR,f['x'][30]);u.reg_write(A.UC_ARM64_REG_SP,f['sp'])
    base=c['image_load_base'];size=c['plan']['images']['SPTM']['image_size'];u.mem_map(base,size);u.mem_write(base,reader.read(base,size))
    u.reg_write(A.UC_ARM64_REG_PC,f['pc']);accesses=copy.deepcopy(parent['accesses']);domain=Domain(c,words,accesses,continuation=True,parent=parent)
    trace=[];cpu=[];emulated=[];stop=None
    def reg(n):return A.UC_ARM64_REG_X0+n if n<29 else A.UC_ARM64_REG_FP if n==29 else A.UC_ARM64_REG_LR
    def frame():return dict(pc=u.reg_read(A.UC_ARM64_REG_PC),x=[u.reg_read(reg(i))for i in range(31)],
        sp=u.reg_read(A.UC_ARM64_REG_SP),nzcv=u.reg_read(A.UC_ARM64_REG_NZCV),PSTATE=u.reg_read(A.UC_ARM64_REG_PSTATE),
        VBAR_EL1=u.cpr_read(3,0,12,0,0),SCTLR_EL1=u.cpr_read(3,0,1,0,0))
    for _ in range(256):
        pc=u.reg_read(A.UC_ARM64_REG_PC)
        if pc==pa(c,0x6b610):break
        assert pc in words,hex(pc);raw,mnemonic,op=words[pc]
        assert bytes(u.mem_read(pc,4))==reader.read(pc,4)==raw
        word=int.from_bytes(raw,'little');kind=None;operand=None
        if mnemonic in ('dsb','isb'):kind,operand=11,word
        elif mnemonic=='mrs':kind,operand=12,word
        elif mnemonic=='msr':
            kind=13;source=op.split(',')[1].strip();operand=int(source[1:],0)if source.startswith('#')else 0 if source=='xzr'else u.reg_read(reg(int(source[1:])))
        elif mnemonic=='tlbi':kind,operand=14,word
        elif mnemonic=='mov'and op.startswith('sp,'):kind,operand=15,u.reg_read(reg(int(op.split(',')[1].strip()[1:])))
        if kind is not None:
            known,value=domain.call(kind,pc,operand)
            if not known:stop=domain.failure;break
        if kind==13 and op.startswith('s3_')and domain.source is not None:
            # Unicorn does not implement these Apple registers. The pinned
            # community source is an explicit software CPU-model dependency.
            u.reg_write(A.UC_ARM64_REG_PC,pc+4);emulated.append([pc,raw.hex()])
        else:
            u.emu_start(pc,0,count=1);cpu.append(pc)
        trace.append([pc,raw.hex()])
        if kind==12:
            destination=int(op.split(',')[0][1:]);assert u.reg_read(reg(destination))==value
        if kind==13 and op.startswith('spsel,'):assert u.reg_read(A.UC_ARM64_REG_SP)==value
        assert u.reg_read(A.UC_ARM64_REG_PSTATE)==domain.pstate
        assert u.reg_read(A.UC_ARM64_REG_SP)==domain.sp[domain.pstate&1]
    else:raise AssertionError('entry control instruction budget')
    result=dict(name=c['name'],frame=frame(),status=3 if stop else 0,strict=[stop]if stop else[],trace=trace,
        new_original_words=len(trace),actual_Unicorn_words=len(cpu),source_emulated_words=emulated,
        architecture_events=domain.events,architecture=domain.state(),predecessor_original_words=parent['executed_original_words'],
        same_predecessor_physical_state=True,MMU_enabled=False,native_boot_admission=False)
    reader.close()
    if domain.source is not None:domain.source.close()
    compressed(out/(c['name']+'-target.json.gz'),result);return result

def build(out):
    out.mkdir(exist_ok=True);units=[HERE/('sptm_entry_'+name+'.c')for name in ('seed','tables','control')]
    for source in units+[p.with_suffix('.h')for p in units]:
        snapshot=out/source.name
        if not snapshot.exists():snapshot.write_bytes(source.read_bytes())
        assert snapshot.read_bytes()==source.read_bytes(),'changed sources require another --reference-name'
    so=out/'reference.so'
    if not so.exists():
        p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(s)for s in units],'-o',str(so)],capture_output=True,text=True)
        (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
    lib=C.CDLL(str(so.resolve()))
    lib.vm_sptm_entry_seed_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(SeedInput),C.POINTER(Result)]
    lib.vm_sptm_entry_tables_reference.argtypes=[C.POINTER(Bus),U,U,U,U,C.POINTER(tables.Result)]
    lib.vm_sptm_entry_control_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(ControlInput),C.POINTER(Result)]
    return lib

def reference(lib,c,parent):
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
    bus=Bus(None,read,read,write,action);seed=Result();si=SeedInput(c['bootargs_address'],0x77770000,0)
    lib.vm_sptm_entry_seed_reference(C.byref(bus),c['image_load_base'],C.byref(si),C.byref(seed));assert not seed.status,serial(seed)
    domain.flags(seed.nzcv);tr=tables.Result()
    lib.vm_sptm_entry_tables_reference(C.byref(bus),c['image_load_base'],seed.x[22],seed.x[23],seed.x[24],C.byref(tr));assert not tr.status
    domain.flags(tr.exit_nzcv)
    if accesses!=parent['accesses']:
        i=next((j for j,(a,b)in enumerate(zip(accesses,parent['accesses']))if a!=b),min(len(accesses),len(parent['accesses'])))
        raise AssertionError(('independent pre-control producer access difference',i,accesses[max(0,i-2):i+4],parent['accesses'][max(0,i-2):i+4]))
    assert tr.exit_nzcv==parent['frame']['nzcv']
    assert domain.pstate==parent['frame']['PSTATE']and domain.regs['vbar_el1']==parent['frame']['VBAR_EL1']
    event_start=len(domain.events);control=Result();ci=ControlInput(seed.x[20],tr.virt_base,tr.phys_base,tr.root0,tr.root1,seed.sp,tr.exit_nzcv)
    lib.vm_sptm_entry_control_reference(C.byref(bus),c['image_load_base'],C.byref(ci),C.byref(control))
    if domain.failure:strict.append(domain.failure)
    result=dict(name=c['name'],result=serial(control),strict=strict,architecture_events=domain.events[event_start:],architecture=domain.state(),
        prefix=dict(seed=serial(seed),tables={n:getattr(tr,n)for n,_ in tr._fields_},accesses=len(accesses),old_original_accesses_equal=True),
        overlays=reader.state()['overlays'],original_target_state_imported=False)
    reader.close()
    if domain.source is not None:domain.source.close()
    return result

def seed_prefix_reference(lib,c,target):
    """Check newly restored seed branches against already saved originals."""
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
    bus=Bus(None,read,read,write,action);seed=Result();si=SeedInput(c['bootargs_address'],0x77770000,0)
    lib.vm_sptm_entry_seed_reference(C.byref(bus),c['image_load_base'],C.byref(si),C.byref(seed))
    domain.flags(seed.nzcv);tr=None
    if not seed.status:
        tr=tables.Result();lib.vm_sptm_entry_tables_reference(C.byref(bus),c['image_load_base'],seed.x[22],seed.x[23],seed.x[24],C.byref(tr))
        domain.flags(tr.exit_nzcv)
    if domain.failure:strict.append(domain.failure)
    errors=[];r=tr if tr is not None else seed
    if accesses!=target['accesses']:errors.append('ordered public accesses')
    if strict!=target['strict']or r.status!=target['status']or r.stop!=target['frame']['pc']:errors.append('strict boundary')
    if domain.pstate!=target['frame']['PSTATE']:errors.append('PSTATE')
    if seed.sp!=target['frame']['sp']:errors.append('SP')
    if tr is None:
        wrong=[i for i in range(31)if seed.defined_mask&(1<<i)and seed.x[i]!=target['frame']['x'][i]]
        if wrong:errors.append('defined GPR '+str(wrong))
    else:
        for name,n in [('virt_base',22),('phys_base',23),('mem_size',24),('root0',25),('root1',26)]:
            if getattr(tr,name)!=target['frame']['x'][n]:errors.append(name)
    for span in target['overlays']:
        if reader.read(span['address'],len(bytes.fromhex(span['data'])))!=bytes.fromhex(span['data']):errors.append('RAM');break
    result=dict(name=c['name'],status='PASS'if not errors else'FAIL',errors=errors,seed=serial(seed),
        tables={n:getattr(tr,n)for n,_ in tr._fields_}if tr is not None else None,
        strict=strict,public_accesses=len(accesses),architecture=domain.state(),
        original_words_reused=target['executed_original_words'],new_original_words=0,target_state_imported=False)
    reader.close();return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=tables.loader.RESULT_ROOT/'sptm-entry-tables')
    p.add_argument('--output',type=Path,default=tables.loader.RESULT_ROOT/'sptm-entry-control');p.add_argument('--reference-name',default='C');p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same physical entry can continue DSB/SP/LR while independent C recreates BootArgs loads, metadata and initial tables from raw source bytes',
        expected='unknown ordering stops6B374; explicit serial domain produces real SP/LR and stops6B548 before unsupported SPRR activation; complete own C producer accesses equal saved original prefix',
        reject='old target Frame/RAM installed into C, skipped Apple activation, MMU/handoff completion claim, or public access/flags/bank/defined GPR mismatch'))
    pp=out/'inputs.json.gz'
    if not pp.exists():
        parent=load(a.parent/'inputs.json.gz')[0];cases=[]
        for label,profile in [('unknown-ordering',None),('serial-RAM-unknown-SPRR',PROFILE)]:
            c=copy.deepcopy(parent);c.update(name=label,barrier_domain=profile,known_private_SP_EL0_extension=0);cases.append(c)
        compressed(pp,cases)
    cases=load(pp);parent=load(a.parent/'aligned-target.json.gz');targets=[]
    for c in cases:
        path=out/(c['name']+'-target.json.gz');t=load(path)if path.exists()else original(c,parent,out);targets.append(t)
        print(dict(name=c['name'],new_original_words=t['new_original_words'],stop=hex(t['frame']['pc']),strict=t['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;lib=build(co);checks=[]
    prefix_checks=[]
    for c in load(a.parent/'inputs.json.gz'):
        path=co/(c['name']+'-seed-prefix-C.json.gz')
        if not path.exists():compressed(path,seed_prefix_reference(lib,c,load(a.parent/(c['name']+'-target.json.gz'))))
        check=load(path);assert not check['errors'],(c['name'],check['errors']);prefix_checks.append(check)
    save(co/'seed-prefix-checks.json',dict(status='PASS',cases=prefix_checks,new_original_words=0))
    for c,t in zip(cases,targets):
        path=co/(c['name']+'-C.json.gz')
        if not path.exists():compressed(path,reference(lib,c,parent))
        g=load(path);r=g['result'];errors=[]
        if g['architecture_events']!=t['architecture_events']:errors.append('architecture events')
        target_architecture=copy.deepcopy(t['architecture'])
        inherited,proof=predecessor_bank(parent)
        for name,value in inherited.items():
            if name in target_architecture['registers']:assert target_architecture['registers'][name]==value
            else:target_architecture['registers'][name]=value
        save(co/(c['name']+'-inherited-bank-proof.json'),dict(derived_registers=inherited,actual_predecessor_operations=proof,
            original_target_modified=False,new_original_execution=0))
        if g['architecture']!=target_architecture:errors.append('CPU/domain state')
        if g['strict']!=t['strict']or r['pc']!=t['frame']['pc']or r['status']!=t['status']:errors.append('strict boundary')
        if r['sp']!=t['frame']['sp']or r['nzcv']!=t['frame']['nzcv']:errors.append('SP/NZCV')
        wrong=[i for i in range(31)if r['defined_mask']&(1<<i)and r['x'][i]!=t['frame']['x'][i]]
        if wrong:errors.append('defined registers '+str(wrong))
        save(co/(c['name']+'-difference.json'),dict(errors=errors,defined_GPR_mask=r['defined_mask']))
        assert not errors,(c['name'],errors)
        checks.append(dict(name=c['name'],status='PASS',new_original_words=t['new_original_words'],stop=t['frame']['pc'],
            defined_GPR_mask=r['defined_mask'],prefix_public_accesses=g['prefix']['accesses'],architecture_actions=len(g['architecture_events']),strict=t['strict']))
    result=dict(status='PASS_SAME_DOMAIN_PHYSICAL_ENTRY_CONTROL',cases=checks,new_original_words=sum(t['new_original_words']for t in targets),
        predecessor_original_words_reused=parent['executed_original_words'],independent_C_seed_tables_control=True,
        target_RAM_or_Frame_imported_into_C=False,MMU_enabled=False,native_boot_admission=False)
    save(co/'checks.json',result);save(out/'checks.json',result);print(dict(status=result['status'],new_original_words=result['new_original_words']))

if __name__=='__main__':main()
