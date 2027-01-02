"""Actual request9 ERROR method + independent readable C, explicit MMIO ABI."""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess

from context_handoff import S,segment_read,decode
from context_handoff_check import HandoffMethods,CTX,ROOT_META,REG,FEATURE
from target_driver import macho,save

ENTRY=S+0x7c190
READ_ERROR=S+0x7c20c
ASSERT_GENERAL=S+0x94a64
ASSERT_REGISTER=S+0x94a84
ASSERT_SECONDARY=S+0x94a44
DIAG_RECOVERY=S+0x7aa9c
EVENT_NAMES={1:'read32',2:'write32',3:'dsb',4:'cpu_feature'}
STATUS_NAMES=['returned','invalid_handle','invalid_instance','invalid_revision',
    'invalid_mask','secondary_unsupported','feature_write_trap',
    'need_error_readback','need_diag_recovery']


class Input(C.Structure):
    _fields_=[(n,C.c_uint32)for n in('revision','instances','instance','requested',
        'error','secondary','diag_lock','secondary_supported','registry_valid','w1c_service')]+[('cpu_features',C.c_uint64)]


class Event(C.Structure):
    _fields_=[('kind',C.c_uint32),('offset',C.c_uint32),('value',C.c_uint64)]


class Result(C.Structure):
    _fields_=[(n,C.c_uint32)for n in('status','count','effective_mask','final_error','final_secondary')]+[('events',Event*32)]


class ErrorMethods(HandoffMethods):
    """Unchanged target words, bounded registry and software MMIO services.

    A strict write records the CPU transaction, then invalidates ERROR's
    readable state. Only an explicitly selected W1C model supplies readback.
    """
    def __init__(self,kernel,sptm=None):
        super().__init__(kernel,sptm)
        self.mmio={};self.mmio_events=[];self.w1c=False
        self.strict_written=set();self.resolve_registry=False

    def _instruction(self,uc,pc,size,arg):
        if pc==S+0x7c1cc and self.resolve_registry:
            assert self.code[pc][:2]==['d0460094','bl']
            index=uc.reg_read(self.regs[0]);assert index==0
            self.trace.append([hex(pc),*self.code[pc]])
            self.events.append(dict(kind='software_resolved_registry_method_ABI',pc=hex(pc),
                input_index=index,record=hex(ROOT_META+0x80),
                origin='explicit same-Bus registry lookup service; native8dd0c execution pending'))
            uc.reg_write(self.regs[0],ROOT_META+0x80)
            uc.reg_write(self.regs[30],pc+4);uc.reg_write(self.PC,pc+4);return
        if pc in self.code and self.code[pc][1]=='dsb':
            self.mmio_events.append(['dsb',0,0])
        if pc in(S+0x7c228,S+0x7c26c,S+0x7c298):
            self.mmio_events.append(['cpu_feature',0,self.value(FEATURE+0x18)])
        return super()._instruction(uc,pc,size,arg)

    def _read(self,uc,access,address,size,value,arg):
        if size==4 and address in self.mmio:
            if address in self.strict_written:
                self._stop('missing_MMIO_write_side_effect_readback',address=hex(address),size=4,
                    last_CPU_write_recorded=True,native_hardware_completion_known=False);return
            v=self.mmio[address]
            self.supply(address,struct.pack('<I',v),origin='explicit software ERROR-register service')
            self.mmio_events.append(['read32',address-REG,v])
        return super()._read(uc,access,address,size,value,arg)

    def _write(self,uc,access,address,size,value,arg):
        if size==4 and address in self.mmio:
            self.mmio_events.append(['write32',address-REG,value&0xffffffff])
            result=super()._write(uc,access,address,size,value,arg)
            if self.w1c:
                self.mmio[address]&=~value&0xffffffff
                for n,b in enumerate(struct.pack('<I',self.mmio[address])):self.memory[address+n]=b
            else:
                self.strict_written.add(address)
                for n in range(4):self.memory.pop(address+n,None)
            return result
        return super()._write(uc,access,address,size,value,arg)

    def snapshot(self):
        state=super().snapshot()
        state['error_status_service']=dict(mmio={hex(k):hex(v)for k,v in self.mmio.items()},
            w1c=self.w1c,strict_written=[hex(x)for x in self.strict_written],
            resolve_registry=self.resolve_registry,events=self.mmio_events,
            kind='explicit software MMIO method ABI',native_hardware_completion_known=False)
        return state

    def provide_readback(self,address,value,*,origin):
        """Resume a strict pending MMIO read using a newly supplied value."""
        assert address in self.strict_written and origin
        assert 0<=value<=0xffffffff
        self.mmio[address]=value;self.strict_written.remove(address)
        self.supply(address,struct.pack('<I',value),origin=origin)
        self.events.append(dict(kind='explicit_new_MMIO_readback_input',address=hex(address),
            value=hex(value),origin=origin))

    @classmethod
    def restore(cls,kernel,state):
        obj=super().restore(kernel,state)
        service=state.get('error_status_service')
        if service:
            obj.mmio={int(k,16):int(v,16)for k,v in service['mmio'].items()}
            obj.w1c=service['w1c'];obj.strict_written={int(x,16)for x in service['strict_written']}
            obj.resolve_registry=service['resolve_registry'];obj.mmio_events=service['events']
        return obj


def build(sptm,output):
    raw=sptm.read_bytes();parsed=macho(raw)
    data,origin=segment_read(raw,parsed,ENTRY,0x7c4b8-0x7c190)
    following,_=segment_read(raw,parsed,S+0x7c4b8,4)
    assert following.hex()=='7f2303d5'
    receipt=dict(entry=hex(ENTRY),exclusive_next_function=hex(S+0x7c4b8),
        next_function_entry_word=following.hex(),source=origin,words=decode(data,ENTRY),
        normal_return=hex(S+0x7c2dc),diagnostic_tail=hex(S+0x7c2f4),
        external_helpers=[hex(x)for x in(ASSERT_GENERAL,ASSERT_REGISTER,ASSERT_SECONDARY,DIAG_RECOVERY)],
        native_GENTER_executed=False,
        community_source='m1n1-1c6e5d8914628250709350418546f6bdc426f8cd/proxyclient/m1n1/hw/dart8110.py:41-67,139,154')
    save(output/'source.json',receipt)
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
        '-o',str(output/'readable.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    return receipt


def run(kernel,sptm,parent,output):
    output.mkdir(parents=True,exist_ok=True)
    save(output/'experiment.json',dict(
        hypothesis='Actual request9 filters requested bits by revision, requires one allowed bit, performs an optional secondary W1C and two ordered primary W1Cs, then checks diagnostic lock.',
        expected='Same retained Frame reaches strict first readback; explicit software W1C service allows real normal return. Independent C must agree with all MMIO transactions and assert/recovery boundaries.',
        inputs='Caller-provided ERROR/secondary/diagnostic register values; bounded resolved-registry method service only for new full-function ABI cases.',
        parent=str(parent),native_ERROR_checkpoint_preserved=True,
        old_19_10_14_cases_executed=0,native_GENTER_executed=False))
    source=build(sptm,output)
    saved=json.loads(parent.read_text());assert int(saved['frame']['pc'],16)==READ_ERROR
    lib=C.CDLL(str(output/'readable.so'));lib.dart_error_status.argtypes=[C.POINTER(Input),C.POINTER(Result)]
    # The two retained-Frame cases start at the exact pending ERROR LDR. The
    # remaining cases are new full-function ABI inputs with the real prologue.
    defaults=dict(revision=0x201,instances=3,instance=0,requested=4,error=0x80000024,
        secondary=0x1234,diag_lock=0,secondary_supported=1,registry_valid=1,w1c_service=1,cpu_features=0)
    cases=[('retained-strict-first-readback',dict(w1c_service=0),'retained'),
        ('retained-W1C-complete-return',{},'retained'),
        ('rev100-no-diag-read',dict(revision=0x100,requested=1),'full'),
        ('rev101-excluded-bit1',dict(revision=0x101,requested=2),'full'),
        ('rev100-excluded-bit11',dict(revision=0x100,requested=0x800),'full'),
        ('rev201-accepts-bit11',dict(requested=0x800),'full'),
        ('filtered-extra-bits',dict(requested=0x80000004),'full'),
        ('zero-mask-rejected',dict(requested=0),'full'),
        ('multiple-allowed-bits-rejected',dict(requested=12),'full'),
        ('instance-at-count-boundary',dict(instance=3),'full'),
        ('revision-at-202-boundary',dict(revision=0x202),'full'),
        ('invalid-handle-sentinel',dict(registry_valid=0),'full'),
        ('secondary-unsupported',dict(error=0x80080004,secondary_supported=0),'full'),
        ('secondary-and-primary-clear',dict(error=0x80080004),'full'),
        ('primary-feature-bit36',dict(cpu_features=1<<36),'full'),
        ('secondary-feature-bit36',dict(error=0x80080004,cpu_features=1<<36),'full'),
        ('diag-lock-needs-real-recovery',dict(diag_lock=2),'full')]
    checks=[]
    for name,changes,mode in cases:
        passed=output/(name+'.json')
        if passed.exists():
            report=json.loads(passed.read_text());assert report['status']=='PASS';checks.append(report);continue
        spec=dict(defaults,**changes)
        save(output/(name+'-input.json'),dict(mode=mode,values={k:hex(v)for k,v in spec.items()},
            source='explicit software function/MMIO ABI, not device observation',same_ancestor=str(parent)))
        native=ErrorMethods.restore(kernel,saved);native.w1c=bool(spec['w1c_service'])
        native.mmio={REG+0x100:spec['error'],REG+0x1c0:spec['secondary'],REG+0x210:spec['diag_lock']}
        for a,v in native.mmio.items():native.u32(a,v,origin='explicit software register input; non-native')
        native.u32(FEATURE+0x18,spec['cpu_features']&0xffffffff,origin='explicit software CPU feature ABI low word')
        native.u32(FEATURE+0x1c,spec['cpu_features']>>32,origin='explicit software CPU feature ABI high word')
        native.u32(CTX+0xa2c,spec['instances'],origin='explicit software instance-count ABI')
        native.supply(CTX+0xa44,struct.pack('<H',spec['revision']),origin='explicit software revision ABI')
        native.supply(CTX+0xa58,bytes([spec['secondary_supported']]),origin='explicit software secondary-support ABI')
        if mode=='full':
            native.supply(S+0x58cb8+7*2,struct.pack('<H',0 if spec['registry_valid']else 0xffff),
                origin='explicit software handle7 registry-slot ABI; native registry remains unresolved')
            native.resolve_registry=True
        target_path=output/(name+'-target.json')
        if target_path.exists():
            target=json.loads(target_path.read_text())
        else:
            result=(native.resume()if mode=='retained'else native.invoke(ENTRY,(7,spec['instance'],spec['requested'])))
            target=dict(execution=result,state=native.snapshot(),abstract_MMIO_events=native.mmio_events)
            save(target_path,target)
        # The complete target state is on disk before independent readable C.
        c_input=Input(**spec);expected=Result();lib.dart_error_status(C.byref(c_input),C.byref(expected))
        events=[[EVENT_NAMES[e.kind],e.offset,e.value]for e in expected.events[:expected.count]]
        status=STATUS_NAMES[expected.status]
        execution=target['execution'];state=target['state'];pending=execution['pending']
        actual_status=None
        if execution['status']=='returned':actual_status='returned'
        elif pending:
            pc=int(pending['pc'],16);destination=int(pending.get('target','0'),16)
            if pending['kind']=='missing_MMIO_write_side_effect_readback':actual_status='need_error_readback'
            elif destination==DIAG_RECOVERY or pc==DIAG_RECOVERY:actual_status='need_diag_recovery'
            elif destination==ASSERT_REGISTER:actual_status='feature_write_trap'
            elif destination==ASSERT_SECONDARY:actual_status='secondary_unsupported'
            elif destination==ASSERT_GENERAL:
                actual_status={0x7c3c0:'invalid_handle',0x7c420:'invalid_instance',
                    0x7c474:'invalid_revision',0x7c370:'invalid_mask'}[pc-S]
        comparison=dict(expected_status=status,actual_status=actual_status,
            expected_MMIO_events=events,actual_MMIO_events=target['abstract_MMIO_events'])
        if events!=target['abstract_MMIO_events']or status!=actual_status:
            save(output/(name+'-mismatch.json'),comparison)
            raise AssertionError(name+': target/C mismatch; retained target not replayed')
        service=state['error_status_service']
        if spec['w1c_service']:
            assert int(service['mmio'][hex(REG+0x100)],16)==expected.final_error
            assert int(service['mmio'][hex(REG+0x1c0)],16)==expected.final_secondary
        report=dict(status='PASS',name=name,input=spec,input_mode=mode,
            semantic_status=status,MMIO_events=events,readable_C_comparisons='status, full ordered MMIO/barrier/CPU-feature sequence, final W1C register state',
            target_words_visited=len(execution['words']),final_frame=execution['final_frame'],pending=pending,
            native_GENTER_executed=False,native_hardware_completion_known=False)
        save(passed,report);checks.append(report)
    report=dict(status='PASS',new_cases=len(checks),old_19_10_14_cases_executed=0,
        target_words_visited=sum(x['target_words_visited']for x in checks),
        target_function_words=len(source['words']),normal_returns=sum(c['semantic_status']=='returned'for c in checks),
        full_prologue_normal_returns=sum(c['semantic_status']=='returned'and c['input_mode']=='full'for c in checks),
        cases=checks,native_GENTER_executed=False,native_hardware_completion_known=False,
        exact_native_next_input='DART instance ERROR at mapped_CPU_VA+0x100',
        remaining='native instance registry/world transition/MMIO values and W1C completion; DIAG_LOCK recovery helper when bit1 set')
    save(output/'checks.json',report)
    print(json.dumps({k:v for k,v in report.items()if k!='cases'}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('kernel','sptm','parent','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(**vars(parser.parse_args()))
