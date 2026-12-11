"""Continue real request9 DIAG_LOCK recovery, with strict hardware readback."""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess

from error_status import ErrorMethods
from context_handoff import S,segment_read,decode
from context_handoff_check import CTX,REG,CPU,FEATURE
from target_driver import macho,save

WINDOWS=((0x7aa9c,0x7b0b4),(0x7b0c8,0x7b418),(0x6dc28,0x6dc30),(0x6bb30,0x6bdfc))
OP_BASES=(REG,REG+0x10000,REG+0x20000)
NAMES={1:'need_cpu',2:'need_status',3:'need_postwrite',4:'need_timer',5:'returned',6:'owner_conflict'}
KINDS={1:'read_op',2:'write_op',3:'dsb',4:'cpu_feature'}


class Input(C.Structure):
    _fields_=[(n,C.c_uint32)for n in('cpu_known','cpu_id','resume_at_poll','status_known')]+[('status',C.c_uint32*3),('features',C.c_uint64)]


class Event(C.Structure):
    _fields_=[('kind',C.c_uint32),('instance',C.c_uint32),('value',C.c_uint64)]


class Result(C.Structure):
    _fields_=[('status',C.c_uint32),('count',C.c_uint32),('return_x0',C.c_uint32),('events',Event*32)]


class DiagnosticMethods(ErrorMethods):
    def __init__(self,kernel,sptm=None):
        super().__init__(kernel,sptm)
        # Unicorn's default Cortex-A57 lacks the target's LSE instructions.
        # MAX executes the original CAS/LDSET/SWP/LDCLR words directly.
        from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
        from unicorn.arm64_const import UC_CPU_ARM64_MAX
        previous=self.uc;self.uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
        for page in self.mapped:
            self.uc.mem_map(page,0x1000);self.uc.mem_write(page,bytes(previous.mem_read(page,0x1000)))
        for kind,hook in((UC_HOOK_CODE,self._instruction),(UC_HOOK_MEM_READ,self._read),
                         (UC_HOOK_MEM_WRITE,self._write),(UC_HOOK_MEM_INVALID,self._invalid)):
            self.uc.hook_add(kind,hook)
        raw=self.sptm.read_bytes();parsed=macho(raw)
        for a,z in WINDOWS:
            data,origin=segment_read(raw,parsed,S+a,z-a)
            self.add_words(S+a,data,'actual SPTM DIAG_LOCK continuation',origin)
        for a,n in((0x7b0b4,20),(0x58eb8,96)):
            data,origin=segment_read(raw,parsed,S+a,n)
            self.supply(S+a,data,origin='target file-backed __DATA_CONST poll/jump declaration '+str(origin))
        self.op_values={};self.op_written=set();self.effects=[]
        self.before_instruction=None;self.aborted_read_frame=None;self.engine_resume_repairs=[]

    def _instruction(self,uc,pc,size,arg):
        self.before_instruction=self.frame()
        if pc in self.code and self.code[pc][1]=='dsb':self.effects.append(['dsb',0,0])
        if pc in(S+0x7adb8,S+0x7ae28,S+0x7ae58,S+0x7ae84,S+0x7aee0,S+0x7af1c,S+0x7af60,S+0x7b394):
            self.effects.append(['cpu_feature',0,self.value(FEATURE+0x18)])
        return super()._instruction(uc,pc,size,arg)

    def _read(self,uc,access,address,size,value,arg):
        if size==4 and address in tuple(b+0x80 for b in OP_BASES):
            if address in self.op_written:
                self.aborted_read_frame=self.before_instruction
                self._stop('missing_TLB_OP_postwrite_hardware_state',address=hex(address),size=4,
                    original_command='0x400',completion_supplied=False);return
            if address not in self.op_values:
                self.aborted_read_frame=self.before_instruction
                self._stop('missing_TLB_OP_initial_hardware_state',address=hex(address),size=4);return
            v=self.op_values[address]
            self.supply(address,struct.pack('<I',v),origin='explicit software pre-command TLB_OP register ABI')
            self.effects.append(['read_op',OP_BASES.index(address-0x80),v])
        return super()._read(uc,access,address,size,value,arg)

    def _write(self,uc,access,address,size,value,arg):
        if size==4 and address in tuple(b+0x80 for b in OP_BASES):
            self.effects.append(['write_op',OP_BASES.index(address-0x80),value&0xffffffff])
            result=super()._write(uc,access,address,size,value,arg)
            self.op_written.add(address)
            for n in range(4):self.memory.pop(address+n,None)
            return result
        return super()._write(uc,access,address,size,value,arg)

    def resume(self):
        self.aborted_read_frame=None
        result=super().resume()
        if self.aborted_read_frame:
            # Unicorn can complete an LDR's register write after emu_stop from
            # its memory hook. A strict missing read has not retired.
            for register,value in zip(self.regs,self.aborted_read_frame['x']):self.uc.reg_write(register,int(value,16))
            for key,register in(('pc',self.PC),('sp',self.SP),('nzcv',self.NZCV)):
                self.uc.reg_write(register,int(self.aborted_read_frame[key],16))
            result['final_frame']=self.frame()
        return result

    def snapshot(self):
        state=super().snapshot()
        state['diagnostic_lock_service']=dict(precommand_values={hex(k):hex(v)for k,v in self.op_values.items()},
            written_unknown=[hex(x)for x in sorted(self.op_written)],effects=self.effects,
            engine_resume_repairs=self.engine_resume_repairs,
            native_hardware_state_known=False,postwrite_completion_supplied=False)
        return state

    @classmethod
    def restore(cls,kernel,state):
        obj=super().restore(kernel,state)
        service=state.get('diagnostic_lock_service')
        if service:
            obj.op_values={int(k,16):int(v,16)for k,v in service['precommand_values'].items()}
            obj.op_written={int(x,16)for x in service['written_unknown']};obj.effects=service['effects']
            obj.engine_resume_repairs=service.get('engine_resume_repairs',[])
        pending=state.get('pending')or{}
        if (pending.get('kind')in('missing_TLB_OP_initial_hardware_state','missing_TLB_OP_postwrite_hardware_state')
            and int(state['frame']['pc'],16)==S+0x7b190):
            before_base=int(pending['address'],16)-0x80
            if obj.uc.reg_read(obj.regs[17])!=before_base:
                obj.engine_resume_repairs.append(dict(register='x17',value=hex(before_base),
                    origin='exact prior effective address minus original LDR offset0x80; failed LDR did not retire',
                    archived_Unicorn_destination=state['frame']['x'][17]))
                obj.uc.reg_write(obj.regs[17],before_base)
        return obj


def run(kernel,sptm,parent,output):
    output.mkdir(parents=True,exist_ok=True)
    save(output/'experiment.json',dict(
        hypothesis='The real request9 DIAG_LOCK tail takes per-CPU ownership, queues the compiled TLB_OP0x400 command, dispatches it across DART instances and waits for fresh hardware status before releasing ownership.',
        expected='Preserve missing CPU/status branches; explicit software pre-command idle inputs may issue the command but cannot provide post-write completion.',
        parent=str(parent),old_975_words_executed=0,
        native_hardware_completion_supplied=False))
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(output/'readable.so'),str(Path(__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str(output/'readable.so'));lib.diagnostic_recovery.argtypes=[C.POINTER(C.c_uint8),C.POINTER(Input),C.POINTER(Result)]
    initial=json.loads(parent.read_text())['state'];assert int(initial['frame']['pc'],16)==S+0x7aa9c
    source=DiagnosticMethods.restore(kernel,initial)
    save(output/'source.json',dict(windows=WINDOWS,words=[r for f in source.sources if f.get('member')=='actual SPTM DIAG_LOCK continuation'for r in f['words']],
        command_descriptor='three uint64 values {0,0,0x40000000000}',actual_command_word='context+a70=0x400',
        immutable_poll_declaration='58eb8 three32B entries: delay100,total1000000,type0/1/2',
        semantic_domain='stable context metadata, three instances; serial original atomic instructions',
        inherited_W1C_service=initial['error_status_service'],native_GENTER_executed=False))
    checks=[]

    def context(m):return bytes(m.memory[CTX+i]for i in range(0x1000))
    def stage(name,state,spec,configure=None):
        cache=output/(name+'.json')
        if cache.exists():
            done=json.loads(cache.read_text());assert done['check']['status']=='PASS'
            checks.append(done['check']);return done['state']
        save(output/(name+'-experiment.json'),dict(hypothesis=spec['hypothesis'],input=spec,
            source='explicit software function/register ABI, no device observation',postwrite_completion_supplied=False))
        m=DiagnosticMethods.restore(kernel,state)
        if configure:configure(m)
        before=context(m);start_effect=len(m.effects)
        target_path=output/(name+'-target.json')
        if target_path.exists():target=json.loads(target_path.read_text())
        else:
            try:execution=m.resume()
            except Exception as exc:
                save(output/(name+'-CPU-exception.json'),dict(exception=repr(exc),state=m.snapshot(),
                    words=m.trace,effects=m.effects[start_effect:],initial_context=before.hex(),final_context=context(m).hex()))
                raise
            target=dict(execution=execution,state=m.snapshot(),effects=m.effects[start_effect:],initial_context=before.hex(),final_context=context(m).hex())
            save(target_path,target)
        assert target['initial_context']==before.hex()
        expected=(C.c_uint8*0x1000).from_buffer_copy(before)
        inp=Input(spec['cpu_known'],spec.get('cpu_id',3),spec.get('resume_at_poll',0),spec.get('status_known',0),
            (C.c_uint32*3)(*spec.get('status',[0,0,0])),0)
        result=Result();lib.diagnostic_recovery(expected,C.byref(inp),C.byref(result))
        c_effects=[[KINDS[e.kind],e.instance,e.value]for e in result.events[:result.count]]
        r=target['execution'];p=r['pending'];actual=None
        if r['status']=='returned':actual='returned'
        elif p:
            if p['kind']=='missing_arch_input':actual='need_timer'if p['register']=='cntvctss_el0'else'need_cpu'
            elif p['kind']=='missing_TLB_OP_initial_hardware_state':actual='need_status'
            elif p['kind']=='missing_TLB_OP_postwrite_hardware_state':actual='need_postwrite'
            elif p.get('target')==hex(S+0x94a64):actual='owner_conflict'
        same=(bytes(expected).hex()==target['final_context']and c_effects==target['effects']and NAMES[result.status]==actual)
        if not same:
            save(output/(name+'-mismatch.json'),dict(C_status=NAMES[result.status],target_status=actual,
                C_effects=c_effects,target_effects=target['effects'],
                context_differences=[[hex(i),a,b]for i,(a,b)in enumerate(zip(bytes(expected),bytes.fromhex(target['final_context'])))if a!=b],pending=p))
            raise AssertionError(name+': saved target/C mismatch')
        if actual=='returned':
            assert int(r['final_frame']['x'][0],16)==result.return_x0
            assert r['final_frame']['sp']==initial['frame']['sp']
            assert r['final_frame']['x'][19:23]==initial['frame']['x'][19:23]
        c=bytes(expected)
        check=dict(status='PASS',name=name,semantic_status=actual,target_words_visited=len(r['words']),
            effects=c_effects,full_context_4096_C_equal=True,
            owner=c[0xa47],scheduler_lock=c[0xa4a],pending_slots=int.from_bytes(c[0xa8c:0xa8e],'little'),
            inflight_slots=int.from_bytes(c[0xa8e:0xa90],'little'),descriptor=c[0xa5c:0xa74].hex(),
            final_frame=r['final_frame'],pending=p,postwrite_completion_supplied=False)
        done=dict(check=check,state=target['state']);save(cache,done);checks.append(check);return done['state']

    need_cpu=stage('strict-same-frame-needs-CPU',initial,dict(cpu_known=0,
        hypothesis='The original recovery function chooses TPIDR_EL2 from the retained GXF_STATUS0 and must stop before any ownership claim.'))
    def cpu(m):
        m.arch['tpidr_el2']=[CPU,'explicit software recovery CPU-context function ABI, non-native']
        m.supply(CPU+0xdc8,b'\x03',origin='explicit software CPU-index3 function ABI')
    need_status=stage('software-CPU-produces-queue-before-MMIO',need_cpu,dict(cpu_known=1,
        hypothesis='Explicit software CPU index3 makes the real owner token7; real memcpy and queue atomics create the recovery descriptor before missing TLB_OP.'),cpu)
    def idle(m):
        for i,b in enumerate(OP_BASES):
            m.u64(CTX+i*0x70+8,b,origin='explicit software instance MMIO-address function ABI')
            m.op_values[b+0x80]=0
            m.u32(b+0x80,0,origin='explicit software pre-command idle status; no post-command completion input')
    issued=stage('precommand-idle-issues-three-real-unlocks',need_status,dict(cpu_known=1,resume_at_poll=1,status_known=7,
        hypothesis='Explicit pre-command idle statuses allow actual0x400 issue to all three instances; the next read must stop because hardware post-write state is absent.'),idle)
    def busy(m):
        m.op_values[REG+0x80]=0x80000000
        m.u32(REG+0x80,0x80000000,origin='explicit software pre-command BUSY input; stays busy')
    stage('busy-status-stops-at-real-counter',need_status,dict(cpu_known=1,resume_at_poll=1,status_known=1,status=[0x80000000,0,0],
        hypothesis='A real BUSY branch reaches the actual counter read without an invented counter or completion.'),busy)
    def mode2(m):cpu(m);m.supply(CTX+0xa48,b'\x02',origin='explicit software context mode2 function input')
    stage('explicit-mode2-natural-tail-return',need_cpu,dict(cpu_known=1,
        hypothesis='The actual mode2 branch skips command dispatch, releases real CPU ownership and naturally returns through the request9 tail.'),mode2)
    def owner_busy(m):cpu(m);m.supply(CTX+0xa47,b'\x09',origin='explicit software existing owner-token9 function input')
    stage('owner-conflict-original-assert',need_cpu,dict(cpu_known=1,
        hypothesis='An occupied owner byte is rejected by the original CAS/assert, preserving token9.'),owner_busy)
    report=dict(status='PASS',new_cases=len(checks),target_words_visited=sum(c['target_words_visited']for c in checks),
        old_975_words_executed=0,cases=checks,native_GENTER_executed=False,
        inherited_ERROR_W1C='explicit software service from parent, not reexecuted',
        postwrite_completion_supplied=False,native_hardware_state_known=False)
    save(output/'checkpoint.json',dict(state=issued,parent=str(parent),check=report,
        strict_CPU_checkpoint='strict-same-frame-needs-CPU.json',
        strict_initial_MMIO_checkpoint='software-CPU-produces-queue-before-MMIO.json',
        native_ERROR_checkpoint='../dart-context-handoff/request9-error-register-frame.json'))
    save(output/'checks.json',report);print(json.dumps({k:v for k,v in report.items()if k!='cases'}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in('kernel','sptm','parent','output'):parser.add_argument('--'+n,type=Path,required=True)
    run(**vars(parser.parse_args()))
