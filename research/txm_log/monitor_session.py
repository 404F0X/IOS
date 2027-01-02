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
from arm_vm_handoff_check import SP as AP_STACK,LAYOUT,BOOT_COPY,B as AP_BASE
from monitor_vm_prefix_check import Result as VMResult
from monitor_tree_check import Result as Tree
from model_layout_check import Layout
from model_bus_check import Result as Model
from boot_metadata_check import Metadata
from boot_extent_check import Extent
from monitor_range_check import Result as MonitorRange
from sptm_boot_args_tail_check import Counter
from monitor_boot_origin_check import Origin
from monitor_slot_fields_check import Row as SlotFieldRow,Result as SlotFieldResult
from monitor_command_check import Result as CommandResult
from monitor_cpu_inventory_check import Row as Declaration,Result as Inventory
from monitor_diagnostic_writes_check import Result as DiagnosticWrites
from monitor_cpu_first import Seed as CpuSeed,First as FirstCpu,Rows as CpuRows,RowObserve,cold_seed,Cursor
from monitor_cpu_pe import Seed as PeSeed,Platform,Revision,Observe as PeObserve,cold_platform
from monitor_cpu_pe import IdentitySeed,Identity,cold_identity
import monitor_arm_timer as arm_timer
import monitor_arm_matrix as arm_matrix
import monitor_cpu_request as cpu_request

ROOTS={'caller':caller.preamble.PUBLISHER,'constructor':ROOT,'handoff':HANDOFF/'constructor'}
TAILS={'constructor':ROOT/'tail','handoff':HANDOFF/'tail'}


class Return(C.Structure):
    _fields_=[('result',body.dispatch.prior.parse.Result),('frame',caller.State)]


class CurrentFields(C.Structure):
    _fields_=[('update',Return),('record',U),('word440',U),('byte410',Y),('byte438',Y)]


class Seed(C.Structure):
    _fields_=[('image',U),('state',log.State),('buffer',Y*log.N)]


class Firmware(C.Structure):
    _fields_=[('diagnostic',Seed),('file',Tree),('model',Model),('layout',Layout),
              ('tree_reads',U),('highest_exclusive',U),('initial_messages',I),('status',C.c_int)]


class Sample(C.Structure):
    _fields_=[('source',P),('size',C.c_size_t),('out',C.POINTER(Firmware))]


class VM(C.Structure):
    _fields_=[('registers',U*31),('sp',U),('compare_tail',I),
              ('primary',VMResult),('software',VMResult)]

    @classmethod
    def software_abi(cls,compare_tail=False):
        # The VM entry is a separate fragment with the uncapped AP ABI.
        vm=cls()
        vm.sp,vm.compare_tail=AP_STACK,int(compare_tail)
        vm.registers[1],vm.registers[30]=BOOT_COPY,LAYOUT
        return vm


AccountObserve=C.CFUNCTYPE(None,P,U,U,U,U,I)
GlobalObserve=C.CFUNCTYPE(None,P,I,I,I,U)
ProgressObserve=C.CFUNCTYPE(None,P,I,I)


class GlobalImage(C.Structure):
    _fields_=[('bytes',Y*380),('written',Y*380)]+[
        (n,I) for n in ('writes','bytes_stored','unique_bytes','cold_writes',
                       'metadata_writes','account_writes','stop')]+[('status',C.c_int)]


class Transfer(C.Structure):
    _fields_=[(n,I) for n in ('reads','bytes','missing','width')]+[('status',C.c_int)]


class Account(C.Structure):
    _fields_=[('extent',Extent),('missing',U),('width',U),('row_reads',U),
              ('initial',I),('stop',I),('status',C.c_int)]


class Input(C.Structure):
    _fields_=[('features',U),('extra',U),('vector',U),('records',I),('entries',I),
              ('read',Read),('context',P),('ap_sp',U),('ap_fp',U),('ap',C.POINTER(BootRecipient)),
              ('current_fields',C.POINTER(CurrentFields)),('vm',C.POINTER(VM)),
              ('account',C.POINTER(Account)),('observe_account',AccountObserve),('account_context',P),
              ('capture_state',I),('observe_global',GlobalObserve),('global_context',P),
              ('observe_progress',ProgressObserve),('progress_context',P),('cpu_seed',C.POINTER(CpuSeed)),
              ('project_rows',I),('observe_row',RowObserve),('row_context',P),('pe_seed',C.POINTER(PeSeed)),
              ('observe_pe',PeObserve),('pe_context',P),('identity_seed',C.POINTER(IdentitySeed)),
              ('observe_names',PeObserve),('names_context',P),('timer',C.POINTER(arm_timer.Input)),
              ('matrix',C.POINTER(arm_matrix.Input)),('request_action',cpu_request.Action),
              ('request_context',P)]


class Startup(C.Structure):
    _fields_=[('metadata',Metadata),('status',C.c_int),('attempted',I),('runtime',Seed)]


class Registration(C.Structure):
    _fields_=[('first',FirstCpu),('cursor',Cursor)]+[
        (key,U) for key in ('stop','sp','boot','cpus','tree_bytes','missing','width')
    ]+[('offsets',Y*16)]+[
        (key,I) for key in ('kernel_shift','user32_shift','pointer_reads','defaults_checked')
    ]+[('status',C.c_int)]

    def summary(self,root):
        x=dict(status=self.status,stop=hex(self.stop),projection_bytes=self.tree_bytes,
               boot_pointer_reads=self.pointer_reads,defaults_checked=self.defaults_checked,
               registration_pending=bool(self.first.registration_pending),registration_calls=0)
        if self.kernel_shift:
            x.update(kernel_page_bytes=1<<self.kernel_shift,user32_page_bytes=1<<self.user32_shift)
        if not self.status:
            x.update(cpus_offset=self.cpus-root,subtree_bytes=self.first.subtree_bytes,
                     visited=self.first.visited,logical=self.first.logical,physical=self.first.physical,
                     cluster=self.first.cluster,cluster_type=self.first.cluster_type,
                     boot_cpu_selected=bool(self.first.boot_cpu_selected),
                     remaining_mask_bits=self.cursor.mask.bit_count(),
                     adjacent_arm64_eventi=int.from_bytes(self.first.output.info[0x58:0x5c],'little'))
        return x


class Session(C.Structure):
    _fields_=[('prefix',Prefix),('publication',Publication),('kernel',Kernel),
              ('txm',Run),('record',Pending),('layout',Layout),('tree',Tree),
              ('cpu',Cpu),('slots',slots.Slot*10),('kernel_config',Y*144),('kernel_written',Y*144),
              ('attempted',I),('failed',I),('producer_status',C.c_int),
              ('tree_status',C.c_int),('layout_status',C.c_int),('startup',Startup),('range',MonitorRange),
              ('origin',Origin),('command',CommandResult),('slot_fields',SlotFieldRow*10),
              ('field_result',SlotFieldResult),('globals',GlobalImage),('transfer',Transfer),
              ('declarations',Declaration*10),('inventory',Inventory),('runtime_writes',DiagnosticWrites),
              ('firmware_writes',DiagnosticWrites),('first_cpu',FirstCpu),('cpu_rows',CpuRows),
              ('platform',Platform),('revision',Revision),
              ('runtime_identity',Identity),('template_identity',Identity),('timer',arm_timer.Result),
              ('matrix',arm_matrix.Result),('registration',Registration),('request',cpu_request.Result)]


def compile_session(tmp):
    units=('monitor_kernel_config','libsptm_initialize','monitor_tree','monitor_boot_cpu','secure_dt',
           'monitor_boot_recipient','monitor_kernel_copy','arm_vm_handoff','monitor_vm_prefix',
           'monitor_boot_origin','monitor_slot_fields','monitor_cpu_inventory',
           'monitor_cpu_first','pmap_bootstrap_cpu_selection','pe_bootstrap','monitor_cpu_pe',
           'monitor_platform_clock','monitor_arm_timer','monitor_arm_matrix','monitor_arm_registration',
           'sptm_register_cpu_entry','monitor_cpu_request')
    lib=build(tmp,('model_layout.c','monitor_session.c','monitor_firmware.c','../ane_sender/typed_cold.c',
                   'monitor_account.c','boot_extent.c','monitor_range.c','monitor_globals.c','monitor_command.c',
                   'monitor_diagnostic_writes.c',
                   *('../vm_bootstrap/'+n+'.c' for n in units)))
    fn=lib.txm_monitor_session
    fn.timer=arm_timer.bind(lib)
    fn.matrix=arm_matrix.bind(lib)
    fn.request=lib.vm_monitor_cpu_request
    fn.request.argtypes=[C.POINTER(Registration),cpu_request.Action,P,C.POINTER(cpu_request.Result)]
    fn.argtypes=[C.POINTER(Source),I,C.POINTER(caller.State),C.POINTER(Input),
                 P,P,C.c_size_t,C.POINTER(Session)]
    fn.with_return=lib.txm_monitor_return_session
    fn.with_return.argtypes=[fn.argtypes[0],*fn.argtypes[2:],C.POINTER(Return)]
    fn.compare=lib.txm_monitor_compare_session
    fn.compare.argtypes=[*fn.argtypes,C.POINTER(Return),C.POINTER(Sample)]
    fn.read_global=lib.txm_monitor_global_read
    fn.read_global.argtypes=[C.POINTER(GlobalImage),I,P,C.c_size_t]
    fn.resume_global=lib.txm_monitor_global_resume
    fn.resume_global.argtypes=[C.POINTER(GlobalImage),P,C.POINTER(Transfer)]
    fn.cold_globals=lib.txm_monitor_globals
    fn.cold_globals.argtypes=[C.POINTER(Run),P,P,GlobalObserve,P,C.POINTER(GlobalImage)]
    return fn


def open_input(name,include_fields=False):
    root=ROOTS[name]
    case=load(root/'input.json.gz')
    if name=='caller':
        case['helper_ranges']+=[[caller.ENTRY,caller.SHARED_END],[0x72858,0x72924],
                                [0x726a0,0x727c4],[0x6dc94,0x6dc9c],[0x6be10,0x6bef8]]
        saved,_=caller.prepare(case,'C')
        return case,saved,caller.ENTRY,caller.cpu.prior.restore(case,saved,caller.ENTRY),None
    if include_fields: case['helper_ranges']+=[[0x75d54,0x75de8]]
    saved=load(root/'C-v1/input-state.json.gz')
    return case,saved,body.START,body.stacks.restore(case,saved,body.START),body.Reads(saved).read


def execute(fn,name,*,records=0,vector=b'',entries=2049,tail=None,observer=None,firmware=None,ap=None,
            current_fields=None,observe_cpu=None,vm=None,account=None,observe_account=None,
            capture_state=False,observe_global=None,omit_range=None,observe_progress=None,cpu_seed=None,
            project_rows=False,observe_row=None,observe_pe=None,observe_names=None,timer=None,matrix=None,
            processor=None):
    if tail is not None and name not in TAILS:
        raise ValueError('the caller ABI has no constructor frame')
    if current_fields is not None and tail is None:
        raise ValueError('current CPU updates require the constructor return')
    if vm is not None and ap is None: raise ValueError('VM requires a private AP recipient')
    if cpu_seed is not None and (not capture_state or ap is None):
        raise ValueError('AP topology requires the AP copy and CPU inventory')
    if (project_rows and cpu_seed is None) or (observe_row is not None and not project_rows):
        raise ValueError('CPU row observation requires a seed and independent row projection')
    if observe_names is not None and (not project_rows or firmware is None):
        raise ValueError('name observation requires AP topology rows and a firmware projection')
    if timer is not None and (not project_rows or firmware is None):
        raise ValueError('timer setup requires the projected PE and libsptm result')
    if matrix is not None and timer is None:
        raise ValueError('matrix setup requires the timer stage')
    if processor is not None and matrix is None:
        raise ValueError('CPU request requires the projected registration input')
    case,saved,offset,domain,register_read=open_input(name,current_fields is not None)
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
                event=(clock.read if pc==base+body.END else prefix_read)(d,pc,word)
                if observe_cpu and base+0x75d54<=pc<base+0x75de8:
                    observe_cpu(event)
                return event
        @MonitorRead
        def physical(_,a,out,n):
            try:
                if omit_range is not None and a<omit_range[0]+omit_range[1] and omit_range[0]<a+n:
                    return 0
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
        inputs.capture_state=int(capture_state)
        if cpu_seed is not None:
            inputs.cpu_seed=C.pointer(cpu_seed)
            inputs.pe_seed=C.pointer(cold_platform())
            if observe_pe is not None: inputs.observe_pe=PeObserve(observe_pe)
        inputs.project_rows=int(project_rows)
        if project_rows: inputs.identity_seed=C.pointer(cold_identity())
        if timer is not None: inputs.timer=C.pointer(timer)
        if matrix is not None: inputs.matrix=C.pointer(matrix)
        if processor is not None: inputs.request_action=processor.action
        if observe_names is not None: inputs.observe_names=PeObserve(observe_names)
        if observe_row is not None: inputs.observe_row=RowObserve(observe_row)
        if observe_global is not None: inputs.observe_global=GlobalObserve(observe_global)
        if observe_progress is not None: inputs.observe_progress=ProgressObserve(observe_progress)
        if ap is not None:
            # Same private stack and initial FP as arm_vm_handoff_check.abi(COPY).
            inputs.ap_sp,inputs.ap_fp,inputs.ap=AP_STACK,0,C.pointer(ap)
        if current_fields is not None: inputs.current_fields=C.pointer(current_fields)
        if vm is not None: inputs.vm=C.pointer(vm)
        if account is not None:
            inputs.account=C.pointer(account)
            if observe_account is not None: inputs.observe_account=AccountObserve(observe_account)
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
        if processor is not None and processor.errors: raise processor.errors[0]
        if errors and not rc: raise RuntimeError(('unexpected reader failure',len(errors)))
        return state,bytes(space),len(actions),requests
    finally:
        domain.main_reader.close()


def vm_summary(r):
    row=dict(status=r.status,dependency=r.dependency,software_tail=bool(r.allow_software_tail),
             stop=hex(r.vm.stop-AP_BASE) if r.vm.stop else None,layout=bool(r.vm.reached_layout),
             covered_globals=sum(r.globals_written),covered_stack=sum(r.stack_written),
             config_reads=r.config_reads,monitor_reads=r.monitor_reads,missing_width=r.width)
    if r.dependency==1:
        row.update(missing_field='memSizeActual',boot_offset=hex(r.missing-BOOT_COPY))
    return row


def summary(name,state,tail=None,firmware=None,ap=None,current_fields=None,vm=None,account=None):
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
    if vm is not None and state.attempted&512:
        result['vm']=dict(public=vm_summary(vm.primary),native_capacity_known=False)
        if state.attempted&1024: result['vm']['software_tail']=vm_summary(vm.software)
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
        if current_fields is not None:
            f=current_fields
            result['cpu']['record_update']=dict(same_record=f.record==cpu.record,
                stores=f.update.result.writes,observations=f.update.result.actions,
                offset_410=f.byte410,offset_438=f.byte438,offset_440=f.word440)
    if state.attempted&32:
        result['txm'].update(identity=txm.model.identity,model_found=bool(txm.model.found),
                             device_bytes=state.layout.count,device_stop=hex(state.layout.stop))
    if state.startup.runtime.image:
        runtime=state.startup.runtime.state
        result['txm']['runtime_diagnostic']=dict(messages=runtime.completed,
            messages_added=(runtime.completed-txm.cold.log.completed)&0xffffffff,
            identity=txm.model.identity,model_found=bool(txm.model.found),stop=hex(txm.model.stop))
    if state.attempted&128:
        m=state.startup.metadata
        result['txm']['startup_metadata']=dict(status=state.startup.status,stop=hex(m.lookup.stop),
            segments=m.segments,skipped_siblings=m.skipped,property_comparisons=m.lookup.properties,
            range_bytes=m.range.bytes,rounded_bytes=m.range.rounded,missing_width=m.lookup.width)
    if account is not None and state.attempted&2048:
        result['txm']['caller_accounting']=dict(status=account.status,stop=hex(account.stop),
            requests=account.extent.requests,counter_before=account.initial,
            counter_after=account.extent.accounted,region_reads=account.row_reads,
            descriptor_length=account.extent.length,missing_width=account.width,service_effects=False)
    if state.attempted&4096:
        span=state.range
        result['txm']['range_source']=dict(status=span.status,images_examined=span.examined,
            name=span.name.decode('ascii','replace'),pages=span.pages,exact_matches=span.exact_matches,
            region_matches=span.region_matches,region_count=span.region_count,
            same_extent=bool(account is not None and state.attempted&2048 and not span.status and
                             not account.status and span.range_va==account.extent.base and
                             span.rounded==account.extent.capacity))
    if firmware is not None and state.attempted&64:
        result['firmware_diagnostic']=dict(status=firmware.status,template_bytes=firmware.file.consumed,
            length_markers=firmware.file.template_markers,model=firmware.file.model.decode('ascii','replace'),
            identity=firmware.model.identity,model_found=bool(firmware.model.found),
            messages=firmware.diagnostic.state.completed,
            messages_added=(firmware.diagnostic.state.completed-firmware.initial_messages)&0xffffffff,
            device_bytes=firmware.layout.count,device_stop=hex(firmware.layout.stop))
    if state.attempted&65536:
        result['boot_origin']=dict(status=state.origin.status,known=state.origin.known,
            reads=state.origin.reads,bytes=state.origin.bytes,independent_of_txm=True)
    if state.attempted&8192:
        f=state.field_result
        result['cpu_fields']=dict(status=f.status,rows=f.completed,fields=f.fields_read,
            evidence_used=f.evidence_used,reads=f.reads,bytes=f.bytes,
            observed_current_stores=sum(bool(v.evidence&8) for row in state.slot_fields for v in row.fields),
            inferred_online_cpus=None)
    if state.attempted&16384:
        c=state.command
        result['command_diagnostic']=dict(status=c.component_status,stage=c.stage,
            length=c.length.length,vectors=c.length.vectors,reads=c.reads,bytes=c.bytes,
            reused_cold_slot=bool(c.stage==4 and not c.publication.published))
    if state.attempted&32768:
        g=state.globals
        result['txm_globals']=dict(status=g.status,writes=g.writes,bytes_stored=g.bytes_stored,
            unique_bytes=g.unique_bytes,cold_writes=g.cold_writes,metadata_writes=g.metadata_writes,
            account_writes=g.account_writes,stop=hex(g.stop),
            transfer=dict(status=state.transfer.status,reads=state.transfer.reads,
                          bytes=state.transfer.bytes,missing_width=state.transfer.width))
    if state.attempted&131072:
        inv=state.inventory
        declarations=[]
        for d in state.declarations[:inv.completed]:
            declarations.append(dict(name=d.name.decode('ascii','replace') if d.fields&1 else None,
                id=d.cpu_id if d.fields&2 else None,cluster=d.cluster_id if d.fields&4 else None,
                reg=d.reg if d.fields&1024 else None,
                type=d.cluster_type.decode('ascii','replace') if d.fields&8 else None,
                state=d.state.decode('ascii','replace') if d.fields&32 else None,
                truncated=bool(d.fields&0x3c0)))
        result['cpu_declarations']=dict(status=inv.status,declared=inv.declared_children,
            completed=inv.completed,nodes=declarations,online_count=None,
            subtree_bytes=inv.cpus_end-inv.cpus if not inv.status else None)
    for bit,key,writes in ((262144,'runtime_diagnostic',state.runtime_writes),
                           (524288,'firmware_diagnostic',state.firmware_writes)):
        if state.attempted&bit:
            branch=result['txm'][key] if bit==262144 else result[key]
            branch['numeric_writes']=dict(status=writes.status,lanes=writes.writes,
                bytes=writes.bytes_stored,table_bytes=writes.table_bytes,links=writes.link_writes,
                stop=hex(writes.stop))
    if state.attempted&4194304:
        result['xnu_platform']=state.platform.summary()
    if state.attempted&1048576:
        x=state.first_cpu
        result['xnu_first_cpu']=dict(status=x.status,subtree_bytes=x.subtree_bytes,
            visited=x.visited,registration_pending=bool(x.registration_pending))
        if not x.status:
            result['xnu_first_cpu'].update(logical=x.logical,physical=x.physical,cluster=x.cluster,
                cluster_type=x.cluster_type,boot_cpu_selected=bool(x.boot_cpu_selected),
                boot_cluster_selected=bool(x.boot_cluster_selected),cpu_limit=x.arguments.limit,
                software_default_mask=not bool(x.arguments.mask_present),
                default_limit=not bool(x.arguments.limit_present),mask_from_ap_copy=True,
                command_bytes=x.arguments.command_bytes)
    if state.attempted&2097152:
        result['xnu_ordinary_rows']=state.cpu_rows.summary()
    if state.attempted&8388608:
        result['xnu_chip_revision']=state.revision.summary(state.platform.tree)
    if state.attempted&16777216:
        result['xnu_platform_clock']=state.runtime_identity.summary()
    if state.attempted&33554432:
        result['xnu_firmware_clock']=state.template_identity.summary()
    if state.attempted&67108864:
        result['xnu_firmware_timer']=state.timer.summary()
    if state.attempted&134217728:
        result['xnu_firmware_matrix']=state.matrix.summary()
    if state.attempted&268435456:
        result['xnu_firmware_registration']=state.registration.summary(state.platform.tree)
    if state.attempted&536870912:
        result['xnu_cpu_request']=state.request.summary()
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
    parser.add_argument('--cpu-fields',action='store_true',
                        help='Resume the returned caller through the three current CPU record stores')
    parser.add_argument('--vm-prefix',choices=('public','compare'),
                        help='Run AP COPY and VM with public bytes, optionally compare a separate software tail')
    parser.add_argument('--page-accounting',action='store_true',
                        help='Observe the next TXM caller accounting separately, without service effects')
    parser.add_argument('--state',action='store_true',
                        help='Compose boot origin, CPU stores, TXM globals and length diagnostics with the software counter')
    parser.add_argument('--ap-topology',action='store_true',
                        help='Include --state and build the XNU first CPU row using the AP command line')
    parser.add_argument('--ap-topology-rows',action='store_true',
                        help='Include --ap-topology, row and offset ABIs, chip revision and PE clock queries')
    parser.add_argument('--ap-timer',choices=('strict','record','software'),nargs='?',const='record',
                        help='Continue the projected arm_init through the WFE timer using the selected register inputs')
    parser.add_argument('--ap-matrix',nargs='?',const='strict',metavar='AMXIDR',
                        help='Continue the software timer to AMXIDR or provide an explicit software feature mask')
    parser.add_argument('--ap-cpu-request',nargs='?',const='strict',choices=('strict','software'),
                        help='Enter the first CPU registration stub using an explicit --ap-matrix input')
    args=parser.parse_args()
    matrix=None
    if args.ap_matrix is not None:
        if args.ap_timer not in (None,'software'):
            parser.error('--ap-matrix requires the software timer to complete')
        args.ap_timer='software'
        try: matrix=arm_matrix.Input.profile(args.ap_matrix)
        except ValueError as exc: parser.error(str(exc))
    if args.ap_cpu_request and args.ap_matrix in (None,'strict'):
        parser.error('--ap-cpu-request needs an explicit --ap-matrix AMXIDR')
    if args.ap_timer: args.ap_topology_rows=args.compare_firmware=True
    if args.ap_topology_rows: args.ap_topology=True
    if args.ap_topology: args.state=True
    if args.state:
        args.saved_counter=args.cpu_fields=args.ap_copy=args.page_accounting=True
        args.vm_prefix=args.vm_prefix or 'public'
    if args.saved_counter and args.phase not in TAILS:
        parser.error('--saved-counter requires constructor or handoff')
    if args.cpu_fields and not args.saved_counter:
        parser.error('--cpu-fields requires --saved-counter')
    with tempfile.TemporaryDirectory() as tmp:
        tail=Return() if args.saved_counter else None
        firmware=Firmware() if args.compare_firmware else None
        ap=BootRecipient() if args.ap_copy or args.vm_prefix else None
        vm=VM.software_abi(args.vm_prefix=='compare') if args.vm_prefix else None
        fields=CurrentFields() if args.cpu_fields else None
        account=Account() if args.page_accounting else None
        state,*_=execute(compile_session(tmp),args.phase,tail=tail,firmware=firmware,ap=ap,
                         current_fields=fields,vm=vm,account=account,capture_state=args.state,
                         cpu_seed=cold_seed() if args.ap_topology else None,project_rows=args.ap_topology_rows,
                         timer=arm_timer.Input.profile(args.ap_timer) if args.ap_timer else None,matrix=matrix,
                         processor=cpu_request.Processor(args.ap_cpu_request) if args.ap_cpu_request else None)
        print(json.dumps(summary(args.phase,state,tail,firmware,ap,fields,vm,account),indent=2))
        if state.failed: raise SystemExit(1)
