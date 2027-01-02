"""Actual SPTM control flow using the original m1n1 MMU-off SPRR model.

Ordinary AArch64 instructions are cross-checked against independent C. Apple
sysreg effects are a declared community software-model input, not a native
M4 hardware validation. Host trap state never replaces guest VBAR storage.
"""
from __future__ import annotations
import argparse,copy
from pathlib import Path
import sptm_entry_control_check as control
from sptm_entry_sprr_source import SourceSPRR,RuntimeArchInputs,PIN,OUTPUT

load,save,compressed=control.load,control.save,control.compressed
HOST_REGISTERS={
    'SYS_SCTLR_EL12':0,'SYS_TCR_EL12':0,'SYS_MAIR_EL12':0,'CPACR_EL12':0,
    'SYS_SMCR_EL12':0,'CNTKCTL_EL12':0,'SYS_TTBR0_EL12':0,'SYS_TTBR1_EL12':0,
    'HCR_EL2':0x80000000,'SYS_HFGITR_EL2':0,
    # These are independent guest exception registers, not the current trap's
    # SPSR_EL2/ELR_EL2. Their distinct software values are caller inputs.
    'SYS_SPSR_EL12':0x3c5,'SYS_ELR_EL12':0x51000400,
    'SYS_ESR_EL12':0x56000000,'SYS_FAR_EL12':0x52000000,'SYS_AFSR1_EL12':0x1234,
}
HOST_WRITES=set(HOST_REGISTERS)|{'SYS_VBAR_EL12'}
GUEST_MMU={'tcr_el1':'TCR_EL1','ttbr0_el1':'TTBR0_EL1',
           'ttbr1_el1':'TTBR1_EL1','mair_el1':'MAIR_EL1'}
APPLE={'s3_6_c15_c1_0':'SPRR_CONFIG_EL1','s3_6_c15_c1_6':'SPRR_PERM_EL1'}

class SourceDomain(control.Domain):
    def __init__(self,c,words,accesses,*,continuation=False,parent=None):
        super().__init__(c,words,accesses,continuation=continuation,parent=parent)
        self.source=SourceSPRR(Path(c['source_library']),software_cold=True)
        self.host=RuntimeArchInputs(registers=copy.deepcopy(c['source_host_registers']),
            writable=set(c['source_host_writes']),sysops=set(c['source_host_sysops']),
            symbols=copy.deepcopy(c['source_host_symbols']),capabilities=copy.deepcopy(c['source_host_capabilities']),
            provenance='explicit software host context for pinned m1n1; native state unknown')
        if continuation:
            # The cached original predecessor really executed this guest write.
            # The independent C path reaches the same call in its seed body.
            r=self.source.call('guest_vbar',self.host,value=self.regs['vbar_el1'])
            assert r['completed'],r

    def call(self,kind,pc,operand):
        raw,mnemonic,op=self.words[pc];name=op.split(',')[-1 if kind==12 else 0].strip()
        source_result=None
        if kind==13 and name in APPLE:
            source_result=self.source.call('sysreg',self.host,register=APPLE[name],value=operand,spsr=self.pstate)
        elif kind==13 and name in GUEST_MMU:
            source_result=self.source.call('sysreg',self.host,register=GUEST_MMU[name],value=operand,spsr=self.pstate)
        elif kind in (12,13)and name=='vbar_el1':
            source_result=self.source.call('guest_vbar',self.host,value=operand,is_read=kind==12,spsr=self.pstate)
        if source_result is not None and (name in APPLE or not source_result['completed']):
            known=source_result['completed'];reason=None
            if not known:
                pending=source_result['pending'];reason='pinned m1n1 dependency pending: '+pending['kind']+' '+pending['name']
                self.failure=[3,pc,int.from_bytes(raw,'little'),0,reason]
            event=dict(kind=kind,pc=pc,word=int.from_bytes(raw,'little'),operand=operand,known=known,
                before=None,value=source_result.get('result',0),order_epoch=self.order,fetch_epoch=self.fetch_epoch,
                committed_accesses=len(self.accesses),committed_writes=sum(a[0]=='w'for a in self.accesses),
                community_source=PIN,source_events=source_result['events'])
            if reason:event['reason']=reason
            self.events.append(event);return known,source_result.get('result',0)
        known,value=super().call(kind,pc,operand)
        if source_result is not None:
            assert source_result['completed']
            if kind==12:assert value==source_result['result'],('guest/host VBAR confusion',value,source_result)
            self.events[-1].update(community_source=PIN,source_events=source_result['events'])
        return known,value

    def state(self):
        state=super().state();state.update(community_SPRR=self.source.state(),
            host_registers=self.host.registers,host_events=self.host.events,
            vendor_semantics='pinned community emulator input; native hardware not independently verified')
        return state

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,default=control.tables.loader.RESULT_ROOT/'sptm-entry-tables')
    p.add_argument('--output',type=Path,default=control.tables.loader.RESULT_ROOT/'sptm-entry-source-control')
    p.add_argument('--source-library',type=Path,default=OUTPUT/'source_adapter.so')
    p.add_argument('--reference-name',default='C');p.add_argument('--targets-only',action='store_true');a=p.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    assert a.source_library.is_file(),'finish the pinned source adapter build first'
    if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
        hypothesis='original m1n1 MMU-off SPRR activation/deactivation plus explicit host inputs can continue actual physical cold control to6B610',
        expected='fresh source bank, original prepare/activate/deactivate; guest VBAR retained separately; missing HCR/AFSR1 strict with partial source state',
        reject='native completion claim, target state into C, host vector used as guest VBAR, shadow allocation or missing host reads silently completed'))
    path=out/'inputs.json.gz'
    if not path.exists():
        base=load(a.parent/'inputs.json.gz')[0];cases=[]
        for name,missing in [('source-SPRR-complete-host',None),('source-SPRR-missing-HCR','HCR_EL2'),('source-SPRR-missing-AFSR1','SYS_AFSR1_EL12')]:
            c=copy.deepcopy(base);registers=copy.deepcopy(HOST_REGISTERS)
            if missing:del registers[missing]
            c.update(name=name,barrier_domain=control.PROFILE,known_private_SP_EL0_extension=0,
                source_library=str(a.source_library.resolve()),source_host_registers=registers,
                source_host_writes=sorted(HOST_WRITES),source_host_sysops=['isb','dsb ishst','tlbi vmalle1','dsb nsh'],
                source_host_symbols={'hv_sprr_vectors':0x70000000},source_host_capabilities={'supports_gxf':0},
                source_model_assumption=True,native_boot_admission=False)
            cases.append(c)
        compressed(path,cases)
    cases=load(path);parent=load(a.parent/'aligned-target.json.gz');control.Domain=SourceDomain;targets=[]
    for c in cases:
        path=out/(c['name']+'-target.json.gz');target=load(path)if path.exists()else control.original(c,parent,out)
        targets.append(target);print(dict(name=c['name'],new_original_words=target['new_original_words'],
            Unicorn_words=target['actual_Unicorn_words'],source_model_words=len(target['source_emulated_words']),
            stop=hex(target['frame']['pc']),strict=target['strict']),flush=True)
    if a.targets_only:return
    co=out/a.reference_name;lib=control.build(co);checks=[]
    for c,t in zip(cases,targets):
        path=co/(c['name']+'-C.json.gz')
        if not path.exists():compressed(path,control.reference(lib,c,parent))
        g=load(path);r=g['result'];errors=[];expected=copy.deepcopy(t['architecture'])
        for name,value in control.predecessor_bank(parent)[0].items():expected['registers'].setdefault(name,value)
        if g['architecture_events']!=t['architecture_events']:errors.append('architecture/source events')
        if g['architecture']!=expected:errors.append('guest/source/host state')
        if g['strict']!=t['strict']or r['pc']!=t['frame']['pc']or r['status']!=t['status']:errors.append('strict boundary')
        if r['sp']!=t['frame']['sp']or r['nzcv']!=t['frame']['nzcv']:errors.append('SP/NZCV')
        wrong=[i for i in range(31)if r['defined_mask']&(1<<i)and r['x'][i]!=t['frame']['x'][i]]
        if wrong:errors.append('defined GPR '+str(wrong))
        save(co/(c['name']+'-difference.json'),dict(errors=errors));assert not errors,(c['name'],errors)
        checks.append(dict(name=c['name'],status='PASS',new_original_words=t['new_original_words'],
            actual_Unicorn_words=t['actual_Unicorn_words'],community_model_words=len(t['source_emulated_words']),
            architecture_actions=len(g['architecture_events']),stop=t['frame']['pc'],strict=t['strict']))
    result=dict(status='PASS_SOURCE_SPRR_PHYSICAL_CONTROL_FLOW',cases=checks,
        new_original_words=sum(t['new_original_words']for t in targets),
        actual_Unicorn_words=sum(t['actual_Unicorn_words']for t in targets),
        community_model_words=sum(len(t['source_emulated_words'])for t in targets),
        reused_predecessor_original_words=parent['executed_original_words'],
        independent_C_from_raw_inputs=True,target_state_imported_into_C=False,
        vendor_hardware_semantics_independently_verified=False,native_boot_admission=False,MMU_enabled=False)
    save(co/'checks.json',result);save(out/'checks.json',result);print(result['status'],flush=True)

if __name__=='__main__':main()
