"""Resume actual DART BUSY timing with finite clock and explicit WFE events."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess

from diagnostic_lock import DiagnosticMethods,S,CTX


def read(path):
    opener=gzip.open if path.suffix=='.gz' else open
    with opener(path,'rt',encoding='utf-8') as stream:return json.load(stream)


def save(path,value):
    opener=gzip.open if path.suffix=='.gz' else open
    with opener(path,'wt',encoding='utf-8') as stream:
        json.dump(value,stream,separators=(',',':'));stream.write('\n')


def ram(state):
    return {int(row['address'],16)+j:v for row in state['memory']
            for j,v in enumerate(bytes.fromhex(row['data']))}


class BusyMethods(DiagnosticMethods):
    """Finite MRS samples and a bounded, untrapped local WFE contract."""
    def __init__(self,kernel,sptm=None):
        super().__init__(kernel,sptm)
        self.counter_samples=[];self.counter_cursor=0;self.frequency=None
        self.event_register=None;self.wait_events=[];self.clock_reads=[]

    def sample(self,value):
        if type(value) is not int or not 0<=value<1<<64:raise ValueError('counter must be uint64')
        self.counter_samples.append(value)

    def set_frequency(self,value):
        if type(value) is not int or not 0<value<1<<32:raise ValueError('frequency must be a positive uint32')
        if self.frequency is not None and value!=self.frequency:raise ValueError('this input holds frequency stable')
        self.frequency=value

    def signal_event(self):
        self.event_register=1
        self.wait_events.append(dict(kind='explicit_software_local_event',native=False))

    def _instruction(self,uc,pc,size,arg):
        if pc in self.stop_pcs:return super()._instruction(uc,pc,size,arg)
        row=self.code.get(pc)
        if row and row[1]=='mrs':
            destination,name=(part.strip() for part in row[2].split(','))
            if name in ('cntvctss_el0','cntfrq_el0'):
                self.before_instruction=self.frame();self.trace.append([hex(pc),*row])
                if name=='cntfrq_el0':
                    value=self.frequency
                else:
                    value=self.counter_samples[self.counter_cursor] if self.counter_cursor<len(self.counter_samples) else None
                if value is None:
                    self._stop('missing_arch_input',register=name,finite_samples_exhausted=True);return
                if name=='cntvctss_el0':self.counter_cursor+=1
                self.clock_reads.append(dict(pc=hex(pc),register=name,value=hex(value),native=False))
                uc.reg_write(self.regs[int(destination[1:])],value)
                uc.reg_write(self.PC,pc+4);return
        if row and row[1]=='wfe':
            self.before_instruction=self.frame();self.trace.append([hex(pc),*row])
            if self.event_register!=1:
                kind='missing_WFE_event_register' if self.event_register is None else 'waiting_for_WFE_event'
                self._stop(kind,event_register=self.event_register,retired=False);return
            self.event_register=0
            self.wait_events.append(dict(kind='WFE_consumed_event',pc=hex(pc),native=False))
            uc.reg_write(self.PC,pc+4);return
        return super()._instruction(uc,pc,size,arg)

    def snapshot(self):
        state=super().snapshot()
        state['busy_wait_service']=dict(counter_samples=self.counter_samples,counter_cursor=self.counter_cursor,
            frequency=self.frequency,event_register=self.event_register,
            wait_events=self.wait_events,clock_reads=self.clock_reads,
            profile='explicit non-native counter and untrapped local WFE function ABI')
        return state

    @classmethod
    def restore(cls,kernel,state):
        obj=super().restore(kernel,copy.deepcopy(state))
        service=state.get('busy_wait_service')
        if service:
            for key in ('counter_samples','counter_cursor','frequency','event_register','wait_events','clock_reads'):
                setattr(obj,key,copy.deepcopy(service[key]))
        obj.pending=copy.deepcopy(state.get('pending'))
        obj.status='pending' if obj.pending else 'component_boundary'
        return obj


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    spec=dict(counter_start=args.counter_start,frequency=args.frequency,
              before_deadline=args.before_deadline,at_deadline=args.at_deadline)
    experiment=args.output/'experiment.json'
    if experiment.exists():assert read(experiment)['inputs']==spec
    else:save(experiment,dict(inputs=spec,native=False,parent=str(args.parent),
        hypothesis='actual deadline and WFE loop consume finite CPU samples/events without invented TLB completion',
        expected='missing frequency/event/next counter remain strict, full RAM unchanged, real elapsed comparison reaches next poll',
        profile='untrapped WFE, explicitly set local event flag consumed once per event'))
    original=read(args.parent)['state']
    assert int(original['frame']['pc'],16)==S+0x7b1b8
    if not (args.output/'native-counter-boundary.json.gz').exists():
        save(args.output/'native-counter-boundary.json.gz',original)
    reference_path=args.output/'reference.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',
                    '-o',str(reference_path),str(Path(__file__).with_suffix('.c'))],check=True)
    reference=C.CDLL(str(reference_path.resolve()))
    reference.dart_busy_deadline.argtypes=[C.c_uint64]*5+[C.c_void_p]
    reference.dart_busy_cmp.argtypes=[C.c_uint64,C.c_uint64];reference.dart_busy_cmp.restype=C.c_uint64
    reference.dart_busy_poll_result.argtypes=[C.c_uint64,C.c_uint64]
    reference.dart_busy_poll_result.restype=C.c_uint32
    x=[int(v,16) for v in original['frame']['x']]
    expected=(C.c_uint64*3)()
    reference.dart_busy_deadline(args.counter_start,args.frequency,x[14],x[15],x[13],expected)
    assert args.before_deadline<expected[2] and args.at_deadline>=expected[2]
    assert x[9]==1,'this retained caller requests a single poll iteration'
    stages=[]

    def stage(name,state,configure,pending=None,boundary=None):
        target_path=args.output/(name+'-target.json.gz')
        checked_path=args.output/(name+'.json.gz')
        m=BusyMethods.restore(args.kernel,state)
        if configure:configure(m)
        m.stop_pcs=set() if boundary is None else {boundary}
        before=m.snapshot()
        if checked_path.exists():
            saved=read(checked_path)
            assert saved['initial_frame']==before['frame']
            stages.append(saved['check']);return saved['state']
        if target_path.exists():target=read(target_path)
        else:
            execution=m.resume()
            target=dict(initial_frame=before['frame'],initial_state=before,
                        state=m.snapshot(),execution=execution)
            save(target_path,target)
        after=target['state'];execution=target['execution'];f=after['frame']
        assert target['initial_frame']==before['frame']
        assert ram(before)==ram(after),'entire own physical RAM'
        assert not any(e['kind']=='write' for e in execution['events'])
        assert after['diagnostic_lock_service']['written_unknown']==before['diagnostic_lock_service']['written_unknown']
        if pending is not None:assert execution['pending']['kind']==pending
        else:assert execution['status']=='component_boundary' and int(f['pc'],16)==boundary
        for address,word,mnemonic,operands in execution['words']:
            assert m.code[int(address,16)]==[word,mnemonic,operands]
        old=[int(v,16) for v in before['frame']['x']];now=[int(v,16) for v in f['x']]
        changed=set()
        if name=='counter-before-missing-frequency':
            assert now[16]==args.counter_start;changed={16}
        elif name=='actual-deadline-before-unknown-WFE':
            assert [now[4],now[2],now[16]]==list(expected);changed={2,4,16}
        elif name=='WFE-event-before-next-counter':
            assert after['busy_wait_service']['event_register']==0
        elif name in ('before-deadline-waits-again','at-deadline-exits-delay'):
            sample=args.before_deadline if name=='before-deadline-waits-again' else args.at_deadline
            assert now[2]==sample and now[16]==expected[2]
            assert int(f['nzcv'],16)==reference.dart_busy_cmp(sample,expected[2])
            changed={2}
        else:
            assert now[11]==old[11]+1 and int(f['pc'],16)==int(original['calls'][-1],16)
            assert now[0]==reference.dart_busy_poll_result(now[11],old[9])==1
            assert now[16]==0 and int(f['nzcv'],16)==reference.dart_busy_cmp(now[11],old[9])
            assert len(after['busy_wait_service']['clock_reads'])==len(before['busy_wait_service']['clock_reads'])
            stack=int(before['frame']['sp'],16);memory=ram(before)
            for register,offset in ((24,0x40),(23,0x48),(22,0x50),(21,0x58),
                                    (20,0x60),(19,0x68),(29,0x70),(30,0x78)):
                assert now[register]==int.from_bytes(bytes(memory[stack+offset+j] for j in range(8)),'little')
            assert int(f['sp'],16)==stack+0x80
            changed={0,8,11,16,19,20,21,22,23,24,29,30}
        assert all(now[j]==old[j] for j in range(31) if j not in changed)
        if name!='actual-poll-tail-return':assert f['sp']==before['frame']['sp']
        retired=len(execution['words'])-(1 if execution['pending'] else 0)
        check=dict(status='PASS',name=name,new_retired_original_words=retired,pc=f['pc'],
            pending=execution['pending'],entire_RAM_unchanged=True,independent_C_deadline=list(expected),
            native_counter_or_frequency=False,postwrite_completion_supplied=False)
        save(checked_path,dict(initial_frame=before['frame'],state=after,check=check))
        stages.append(check);print(name,retired,f['pc'],flush=True)
        return after

    state=stage('counter-before-missing-frequency',original,lambda m:m.sample(args.counter_start),'missing_arch_input')
    assert int(state['frame']['pc'],16)==S+0x7b1bc
    state=stage('actual-deadline-before-unknown-WFE',state,lambda m:m.set_frequency(args.frequency),'missing_WFE_event_register')
    assert int(state['frame']['pc'],16)==S+0x7b1d4
    state=stage('WFE-event-before-next-counter',state,lambda m:m.signal_event(),'missing_arch_input')
    assert int(state['frame']['pc'],16)==S+0x7b1dc
    state=stage('before-deadline-waits-again',state,lambda m:m.sample(args.before_deadline),'waiting_for_WFE_event')
    def finish(m):m.signal_event();m.sample(args.at_deadline)
    state=stage('at-deadline-exits-delay',state,finish,boundary=S+0x7b1e8)
    state=stage('actual-poll-tail-return',state,None,boundary=int(original['calls'][-1],16))
    check=dict(status='PASS',stages=stages,new_retired_original_words=sum(r['new_retired_original_words'] for r in stages),
        old_inputs_replayed=0,clock_samples_used=state['busy_wait_service']['counter_cursor'],
        events_consumed=sum(e['kind']=='WFE_consumed_event' for e in state['busy_wait_service']['wait_events']),
        native_hardware_state_known=False,TLB_command_completion_provided=False)
    save(args.output/'checkpoint.json.gz',dict(state=state,check=check))
    save(args.output/'checks.json',check)
    print(json.dumps({k:v for k,v in check.items() if k!='stages'}))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--parent',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    for name in ('counter-start','frequency','before-deadline','at-deadline'):
        parser.add_argument('--'+name,type=lambda v:int(v,0),required=True)
    run(parser.parse_args())
