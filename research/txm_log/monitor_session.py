"""Run the private SPTM publication and its ordinary recipients from one input."""
import argparse
import ctypes as C
import json
from pathlib import Path
import tempfile

from cold_check import U,I,Y,Read,log,load
from monitor_publication_check import (Source,MonitorRead,Publication,Run,Pending,
                                       Observe,caller,build,slots,P)
from monitor_constructor_publication_check import Prefix,body,ROOT,HANDOFF
from monitor_boot_cpu_c_check import Result as Cpu
from monitor_kernel_config_check import Result as Kernel
from monitor_boot_recipient_check import Result as BootRecipient
from arm_vm_handoff_check import SP as AP_STACK
from monitor_tree_check import Result as Tree
from model_layout_check import Layout
from model_bus_check import Result as Model
from boot_metadata_check import Metadata
from sptm_boot_args_tail_check import Counter

ROOTS={'caller':caller.preamble.PUBLISHER,'constructor':ROOT,'handoff':HANDOFF/'constructor'}
TAILS={'constructor':ROOT/'tail','handoff':HANDOFF/'tail'}


class Return(C.Structure):
    _fields_=[('result',body.dispatch.prior.parse.Result),('frame',caller.State)]


class Seed(C.Structure):
    _fields_=[('image',U),('state',log.State),('buffer',Y*log.N)]


class Firmware(C.Structure):
    _fields_=[('diagnostic',Seed),('file',Tree),('model',Model),('layout',Layout),
              ('tree_reads',U),('highest_exclusive',U),('initial_messages',I),('status',C.c_int)]


class Sample(C.Structure):
    _fields_=[('source',P),('size',C.c_size_t),('out',C.POINTER(Firmware))]


class Input(C.Structure):
    _fields_=[('features',U),('extra',U),('vector',U),('records',I),('entries',I),
              ('read',Read),('context',P),('ap_sp',U),('ap_fp',U),('ap',C.POINTER(BootRecipient))]


class Startup(C.Structure):
    _fields_=[('metadata',Metadata),('status',C.c_int),('attempted',I)]


class Session(C.Structure):
    _fields_=[('prefix',Prefix),('publication',Publication),('kernel',Kernel),
              ('txm',Run),('record',Pending),('layout',Layout),('tree',Tree),
              ('cpu',Cpu),('slots',slots.Slot*10),('kernel_config',Y*144),('kernel_written',Y*144),
              ('attempted',I),('failed',I),('producer_status',C.c_int),
              ('tree_status',C.c_int),('layout_status',C.c_int),('startup',Startup)]


def compile_session(tmp):
    units=('monitor_kernel_config','libsptm_initialize','monitor_tree','monitor_boot_cpu','secure_dt',
           'monitor_boot_recipient','monitor_kernel_copy','arm_vm_handoff')
    lib=build(tmp,('model_layout.c','monitor_session.c','monitor_firmware.c',
                   *('../vm_bootstrap/'+n+'.c' for n in units)))
    fn=lib.txm_monitor_session
    fn.argtypes=[C.POINTER(Source),I,C.POINTER(caller.State),C.POINTER(Input),
                 P,P,C.c_size_t,C.POINTER(Session)]
    fn.with_return=lib.txm_monitor_return_session
    fn.with_return.argtypes=[fn.argtypes[0],*fn.argtypes[2:],C.POINTER(Return)]
    fn.compare=lib.txm_monitor_compare_session
    fn.compare.argtypes=[*fn.argtypes,C.POINTER(Return),C.POINTER(Sample)]
    return fn


def open_input(name):
    root=ROOTS[name]
    case=load(root/'input.json.gz')
    if name=='caller':
        case['helper_ranges']+=[[caller.ENTRY,caller.SHARED_END],[0x72858,0x72924],
                                [0x726a0,0x727c4],[0x6dc94,0x6dc9c],[0x6be10,0x6bef8]]
        saved,_=caller.prepare(case,'C')
        return case,saved,caller.ENTRY,caller.cpu.prior.restore(case,saved,caller.ENTRY),None
    saved=load(root/'C-v1/input-state.json.gz')
    return case,saved,body.START,body.stacks.restore(case,saved,body.START),body.Reads(saved).read


def execute(fn,name,*,records=0,vector=b'',entries=2049,tail=None,observer=None,firmware=None,ap=None):
    if tail is not None and name not in TAILS:
        raise ValueError('the caller ABI has no constructor frame')
    case,saved,offset,domain,register_read=open_input(name)
    errors,actions,requests=[],[],[]
    try:
        base=body.f.base(case)
        frame=caller.cpu.prior.regions.state_from(saved['final_state'],caller.State)
        if tail is not None:
            metadata=load(TAILS[name]/'input.json.gz')['constructor_tail_ABI']
            if metadata['native_counter_sample'] or metadata['entry']!=body.END:
                raise ValueError('expected the saved software counter ABI')
            clock=Counter(saved,metadata['counter'])
            prefix_read=register_read
            def register_read(d,pc,word):
                return (clock.read if pc==base+body.END else prefix_read)(d,pc,word)
        @MonitorRead
        def physical(_,a,out,n):
            try:
                b=domain.main_reader.read(a,n)
                if len(b)!=n: return 0
                C.memmove(out,b,n)
                return 1
            except LookupError:
                return 0
            except Exception as exc:
                # A sparse backing may stop on an absent physical extent.
                errors.append((type(exc).__name__,n))
                return 0
        @Read
        def read_list(_,a,n,value):
            requests.append((a,n))
            off=a-(log.BOOT+0x800)
            if n!=8 or not 0<=off<=len(vector)-n: return 0
            value[0]=int.from_bytes(vector[off:off+n],'little')
            return 1
        action=caller.observed_actions(domain,actions,errors,register_read)
        anchors=[caller.cpu.prior.translate(domain,base+off)[0] for off in (0xa5a58,0xa5a60)]
        source=Source(base,*anchors,physical,action,Observe(observer) if observer else Observe(),None)
        inputs=Input(0,0,log.BOOT+0x800 if records else 0,records,entries,read_list,None)
        if ap is not None:
            # Same private stack and initial FP as arm_vm_handoff_check.abi(COPY).
            inputs.ap_sp,inputs.ap_fp,inputs.ap=AP_STACK,0,C.pointer(ap)
        state=Session()
        room=max(0xc000,((entries*8+0x3fff)&-0x4000)) if 0<entries<0x10000 else 0xc000
        space=(Y*(log.N+room)).from_buffer_copy(b'\xa5'*(log.N+room))
        args=(C.byref(frame),C.byref(inputs),space,C.byref(space,log.N),room,C.byref(state))
        if firmware is not None:
            original=Path(case['plan']['device_tree_input']['source']).read_bytes()
            raw=(Y*len(original)).from_buffer_copy(original)
            sample=Sample(C.addressof(raw),len(raw),C.pointer(firmware))
            rc=fn.compare(C.byref(source),offset,*args,C.byref(tail) if tail is not None else None,
                          C.byref(sample))
            if bytes(raw)!=original: raise RuntimeError('template source changed')
        elif tail is not None:
            rc=fn.with_return(C.byref(source),*args,C.byref(tail))
        else:
            rc=fn(C.byref(source),offset,*args)
        if rc<0: raise RuntimeError(('session input',rc))
        if errors and not rc: raise RuntimeError(('unexpected reader failure',len(errors)))
        return state,bytes(space),len(actions),requests
    finally:
        domain.main_reader.close()


def summary(name,state,tail=None,firmware=None,ap=None):
    cpu,txm=state.cpu,state.txm
    result=dict(source=name,failed_mask=state.failed,attempted_mask=state.attempted,
                monitor_stores=state.publication.stores,regions=state.publication.regions,
                monitor_status=state.producer_status,native_boot=False)
    if tail is not None:
        result['constructor_return']=dict(software_counter=True,returned=bool(tail.result.returned),
                                          frame_reads=tail.result.reads,stores=tail.result.writes)
    if state.attempted&2:
        result['xnu']=dict(published=bool(state.kernel.published),bytes=state.kernel.output_bytes)
    if ap is not None and state.attempted&256:
        result['ap_copy']=dict(status=ap.status,boot_bytes=sum(ap.boot_written),
            args_bytes=sum(ap.args_written),global_bytes=sum(ap.globals_written),
            stack_bytes=sum(ap.stack_written),source_reads=ap.copy.reads,
            copied_config_source=bool(state.kernel.published and state.kernel.source==ap.copy.copy.value+0xd0))
    if state.attempted&4:
        result['txm']=dict(images=txm.inventory.count,used_pages=txm.inventory.used_pages,
                           stop=hex(txm.cold.stop),page_requests=txm.cold.page_count,
                           messages=txm.cold.log.completed,waiting_for_list=bool(state.record.waiting))
    if state.attempted&8:
        result['tree']=dict(bytes=state.tree.consumed,nodes=state.tree.nodes,properties=state.tree.properties)
    if state.attempted&16:
        result['cpu']=dict(preallocated=cpu.slots.completed,status=cpu.status)
        if not cpu.status:
            result['cpu'].update(slot=cpu.slot,id=cpu.cpu_id,name=cpu.name.decode('ascii','replace'),
                                 declaration=cpu.state.decode('ascii','replace'))
    if state.attempted&32:
        result['txm'].update(identity=txm.model.identity,model_found=bool(txm.model.found),
                             device_bytes=state.layout.count,device_stop=hex(state.layout.stop))
    if state.attempted&128:
        m=state.startup.metadata
        result['txm']['startup_metadata']=dict(status=state.startup.status,stop=hex(m.lookup.stop),
            segments=m.segments,skipped_siblings=m.skipped,property_comparisons=m.lookup.properties,
            range_bytes=m.range.bytes,rounded_bytes=m.range.rounded,missing_width=m.lookup.width)
    if firmware is not None and state.attempted&64:
        result['firmware_diagnostic']=dict(status=firmware.status,template_bytes=firmware.file.consumed,
            length_markers=firmware.file.template_markers,model=firmware.file.model.decode('ascii','replace'),
            identity=firmware.model.identity,model_found=bool(firmware.model.found),
            messages_added=firmware.diagnostic.state.completed-firmware.initial_messages,
            device_bytes=firmware.layout.count,device_stop=hex(firmware.layout.stop))
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=ROOTS,default='handoff')
    parser.add_argument('--saved-counter',action='store_true',
                        help='Continue the constructor with its recorded software timer input')
    parser.add_argument('--compare-firmware',action='store_true',
                        help='Compare the model diagnostic with a private copy of the j717ap template')
    parser.add_argument('--ap-copy',action='store_true',
                        help='Run AP COPY with a private stack and initialize XNU from its copied Args')
    args=parser.parse_args()
    if args.saved_counter and args.phase not in TAILS:
        parser.error('--saved-counter requires constructor or handoff')
    with tempfile.TemporaryDirectory() as tmp:
        tail=Return() if args.saved_counter else None
        firmware=Firmware() if args.compare_firmware else None
        ap=BootRecipient() if args.ap_copy else None
        state,*_=execute(compile_session(tmp),args.phase,tail=tail,firmware=firmware,ap=ap)
        print(json.dumps(summary(args.phase,state,tail,firmware,ap),indent=2))
        if state.failed: raise SystemExit(1)
