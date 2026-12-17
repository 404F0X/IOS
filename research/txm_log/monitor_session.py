"""Run the private SPTM publication and its ordinary recipients from one input."""
import argparse
import ctypes as C
import json
import tempfile

from cold_check import U,I,Y,Read,log,load
from monitor_publication_check import (Source,MonitorRead,Publication,Run,Pending,
                                       Observe,caller,build,slots,P)
from monitor_constructor_publication_check import Prefix,body,ROOT,HANDOFF
from monitor_boot_cpu_c_check import Result as Cpu
from monitor_kernel_config_check import Result as Kernel
from monitor_tree_check import Result as Tree
from model_layout_check import Layout

ROOTS={'caller':caller.preamble.PUBLISHER,'constructor':ROOT,'handoff':HANDOFF/'constructor'}


class Input(C.Structure):
    _fields_=[('features',U),('extra',U),('vector',U),('records',I),('entries',I),
              ('read',Read),('context',P)]


class Session(C.Structure):
    _fields_=[('prefix',Prefix),('publication',Publication),('kernel',Kernel),
              ('txm',Run),('record',Pending),('layout',Layout),('tree',Tree),
              ('cpu',Cpu),('slots',slots.Slot*10),('kernel_config',Y*144),('kernel_written',Y*144),
              ('attempted',I),('failed',I),('producer_status',C.c_int),
              ('tree_status',C.c_int),('layout_status',C.c_int)]


def compile_session(tmp):
    units=('monitor_kernel_config','libsptm_initialize','monitor_tree','monitor_boot_cpu','secure_dt')
    lib=build(tmp,('model_layout.c','monitor_session.c',*('../vm_bootstrap/'+n+'.c' for n in units)))
    fn=lib.txm_monitor_session
    fn.argtypes=[C.POINTER(Source),I,C.POINTER(caller.State),C.POINTER(Input),
                 P,P,C.c_size_t,C.POINTER(Session)]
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


def execute(fn,name,*,records=0,vector=b'',entries=2049):
    case,saved,offset,domain,register_read=open_input(name)
    errors,actions,requests=[],[],[]
    try:
        base=body.f.base(case)
        frame=caller.cpu.prior.regions.state_from(saved['final_state'],caller.State)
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
        source=Source(base,*anchors,physical,action,Observe(),None)
        inputs=Input(0,0,log.BOOT+0x800 if records else 0,records,entries,read_list,None)
        state=Session()
        room=max(0xc000,((entries*8+0x3fff)&-0x4000)) if 0<entries<0x10000 else 0xc000
        space=(Y*(log.N+room)).from_buffer_copy(b'\xa5'*(log.N+room))
        rc=fn(C.byref(source),offset,C.byref(frame),C.byref(inputs),
              space,C.byref(space,log.N),room,C.byref(state))
        if rc<0: raise RuntimeError(('session input',rc))
        if errors and not rc: raise RuntimeError(('unexpected reader failure',len(errors)))
        return state,bytes(space),len(actions),requests
    finally:
        domain.main_reader.close()


def summary(name,state):
    cpu,txm=state.cpu,state.txm
    result=dict(source=name,failed_mask=state.failed,attempted_mask=state.attempted,
                monitor_stores=state.publication.stores,regions=state.publication.regions,
                monitor_status=state.producer_status,native_boot=False)
    if state.attempted&2:
        result['xnu']=dict(published=bool(state.kernel.published),bytes=state.kernel.output_bytes)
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
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=ROOTS,default='handoff')
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        state,*_=execute(compile_session(tmp),args.phase)
        print(json.dumps(summary(args.phase,state),indent=2))
        if state.failed: raise SystemExit(1)
