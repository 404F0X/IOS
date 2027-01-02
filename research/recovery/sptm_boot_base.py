"""Rebuild the lost SPTM LAB backing through its original target producers.

Only the producer engine is run.  The old check modules supply their exact
declared component inputs; their raw/C comparisons, business cases and dumps
are not invoked.  Intermediate RAM stays in memory.  Existing output is never
overwritten.  This is the staged LAB chain, with its 890b0/TTBR gap retained.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import importlib
import json
from pathlib import Path
import sys
import traceback
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
PREFIX = 'research.sptm_startup_memory.'


def module(name):
    return importlib.import_module(PREFIX + name)


def function_nodes(m, name='run'):
    tree = ast.parse(Path(m.__file__).read_text())
    return next(n.body for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)


def evaluate_nodes(m, nodes, extra):
    namespace = dict(vars(m)); namespace.update(extra)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), m.__file__, 'exec'), namespace)
    return namespace


def original_assignment(m, target, extra):
    nodes = [n for n in function_nodes(m) if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == target for t in n.targets)]
    if len(nodes) != 1:
        raise ValueError((m.__name__, target, len(nodes)))
    return evaluate_nodes(m, nodes, extra)[target]


def prepare_owner_return(api):
    """Original producer, adapting the legacy direct-barrier exception ABI.

    R178 metadata calls arch.barrier directly.  ISBError therefore escapes
    Route.need_arch's Stop translation; the original helper's narrower catch
    does not see it.  Preserve that exact stop and execute the original
    inventory publication/resume statements, without changing target effects.
    """
    m=importlib.import_module('research.sptm.caller_checks')
    nodes=function_nodes(m,'prepare_owner_return')
    split=next(i for i,n in enumerate(nodes)if isinstance(n,ast.Assert)and
               'stop(lambda:' in ast.unparse(n))
    ns=evaluate_nodes(m,nodes[:split],dict(api=api))
    try:
        ns['route'].invoke(0x60320,ns['owner_pac'].SIGN,0x60324)
    except (ns['Stop'],ns['owner_pac'].OwnerPACError,ns['sync'].ISBError) as exc:
        if isinstance(exc,ns['sync'].ISBError):
            pc,why=ns['sync'].PC,str(exc)
        else:pc,why=exc.pc,exc.why
        assert (pc,why)==(ns['sync'].PC,'NEED_COMPLETE_ISB_CONTEXT_INVENTORY')
        ns['state']['pc']=pc
    else:raise RuntimeError('original owner producer did not reach ISB boundary')
    ns=evaluate_nodes(m,[n for n in nodes[split+1:]if not isinstance(n,ast.Return)],ns)
    return SimpleNamespace(**ns)


def jsonable(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [jsonable(v) for v in value]
    return value


def finish_receipt(args, out):
    """Small provenance/old-binding comparison; executes no target code."""
    path=out/'production-receipt.json'
    receipt=json.loads(path.read_text())
    for row in receipt.get('explicit_inputs',[]):
        if 'bytes' in row:
            data=bytes.fromhex(row.pop('bytes'))
            row.update(size=len(data),sha256=hashlib.sha256(data).hexdigest())
    receipt['input_files']={}
    for name,source in (
        ('R26-normal-before',args.artifact_root/'reconstruction/monitors/sptm-interface-r26/normal-before.bin'),
        ('SPTM',args.artifact_root/'firmware/sptm.t8132.release.im4p.payload'),
        ('TXM',args.artifact_root/'firmware/txm.iphoneos.release.im4p.payload'),
        ('DeviceTree',args.device_tree)):
        data=source.read_bytes()
        receipt['input_files'][name]=dict(path=str(source),size=len(data),sha256=hashlib.sha256(data).hexdigest())
    receipt['legacy_direct_ISB_exception_abi']='Original R178 direct arch.barrier ISBError mapped to its fixed86c0c boundary; original inventory/resume unchanged'
    snapshot=out/'continued.json'
    if snapshot.exists():
        saved=json.loads(snapshot.read_text());receipt['output_ram']=saved['ram']
        physical=(out/saved['ram']['path']).read_bytes()
        B=0xfffffff027000000
        receipt['produced_fields']={hex(B+off):hex(int.from_bytes(physical[off:off+n],'little'))
            for off,n in ((0xa53f8,8),(0xa5408,8),(0x59204,4),(0x5bb30,8),(0x5bb38,8),
                          (0x594d0,8),(0x594e0,8),(0x9ce68,8),(0x9c458,8),(0x58818,8))}
        oldpath=args.artifact_root.parent.parent/'sptm-loader-layout/continued.json'
        if oldpath.exists():
            old=json.loads(oldpath.read_text());keys=('finite_context','finite_entries','finite_accesses',
                'mapped_view_abi','gxf_control_context','gxf_control_bank','guarded_permission_context',
                'guarded_permission_state','cpu_register_context','counter_state')
            matches={key:saved.get(key)==old.get(key)for key in keys}
            oldinputs=[dict(address=row['address'],reason=row['reason'],size=len(bytes.fromhex(row['bytes'])),
                sha256=hashlib.sha256(bytes.fromhex(row['bytes'])).hexdigest())for row in old['explicit_inputs']]
            matches.update(explicit_inputs=receipt['explicit_inputs']==oldinputs,
                descriptors=receipt['descriptors']==old['descriptors'],
                cpu_saved_lr=saved['proofs']['cpu_saved_lr']==old['cpu_constructor_tail']['produced_pac_receipt'],
                pac_75300=saved['proofs']['new_75300_pac']==old['guarded_permissions']['new_75300_pac'],
                finite_request_prefix=saved['finite_requests']==old['finite_requests'][:len(saved['finite_requests'])])
            receipt['old_loader_binding']=dict(checkpoint=str(oldpath),declared_binding_matches=matches,
                old_ram_reference=old['ram']['path'],old_base_digest=old['ram'].get('sha256'),
                exact_old_backing_bytes_confirmed=False,
                overlay_reconnection='pending: old checkpoint stores path/size/55 overlay bytes but no base digest or preimage bytes',
                overlays_applied=False)
    path.write_text(json.dumps(receipt,indent=2)+'\n')


class Rebuild:
    def __init__(self, args):
        self.args = args
        self.p = None
        self.phases = []
        self.proofs = {}
        self.sources = {}
        self.last_stop = None

    def source(self, name):
        m = module(name)
        data = Path(m.__file__).read_bytes()
        self.sources[str(Path(m.__file__).relative_to(ROOT))] = hashlib.sha256(data).hexdigest()
        return m

    def run(self, name, boundary=None, expected=None, limit=2000000, engine=None):
        p = self.p
        initial = copy.deepcopy(p.state)
        first = len(p.domain.events)
        outcome = None
        try:
            if engine is None:
                self.source('boot_layout').resume(p.route, p.token, boundary=boundary, limit=limit)
            else:
                engine(p.route, p.token)
        except Exception as exc:
            pc = getattr(exc, 'pc', p.state['pc'])
            why = getattr(exc, 'why', str(exc))
            outcome = dict(pc=hex(pc), reason=why, exception=type(exc).__name__)
            self.last_stop = outcome
            if expected is None or (pc not in (expected[0], expected[0]-self.B)
                                    or why != expected[1]):
                self.phases.append(dict(name=name, entry=hex(initial['pc']), stop=outcome))
                raise
        else:
            if expected is not None:
                raise RuntimeError('expected source boundary absent: '+name)
            outcome = dict(pc=hex(p.state['pc']), reason='TARGET_BOUNDARY')
        events = p.domain.events[first:]
        record = dict(name=name, entry=hex(initial['pc']), stop=outcome,
                      domain_events=len(events))
        self.phases.append(record)
        print(json.dumps(record), flush=True)
        return record, initial, events

    def wrap(self, cls, **extra):
        p = self.p; old = p.route.a
        kwargs = dict(key_b=old.key_b, key_a=old.key_a, cpu_context=old.cpu_context,
                      finite=p.finite, pipeline_arch=old.pipeline_arch,
                      scope_inventory=old.scope_inventory)
        for field in ('cold_inventory', 'control_context', 'genter_context', 'permission_context'):
            if hasattr(old, field):
                kwargs[field] = getattr(old, field)
        kwargs.update(extra)
        arch = cls(old.provider, p.bank_arch, p.memory, p.state, **kwargs)
        for field in ('local_epoch', 'window', 'last_dsb', 'completed_requests', 'layout_dmb',
                      'unmap_window', 'control_bank', 'control_operation', 'control_window',
                      'control_request_ids', 'genter_state', 'genter_done', 'permission_state'):
            if hasattr(old, field):
                setattr(arch, field, getattr(old, field))
        p.route.a = arch; arch.token = p.token
        return arch

    def boot(self):
        m = self.source('boot_layout_check'); self.B = m.B
        # Replay the original run prefix through the target88770 root producer.
        # Stop at the first independent C comparison, then run its target-only
        # mapping continuation.  Fixture values stay in the original source.
        selected = []
        for node in function_nodes(m):
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Tuple) and
                    any(isinstance(e, ast.Name) and e.id == 'readable' for e in t.elts)
                    for t in node.targets):
                break
            selected.append(node)

        def phase(p, arch, kb, ka, boundary, name, out, stop=False):
            self.p = p
            expected = (self.B+0x947d4, 'NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4') if stop else None
            report, initial, events = self.run(name, boundary, expected)
            if name == 'layout-metadata-root-producer':
                self.proofs['layout_entry'] = initial
                self.proofs['layout_saves'] = [dict(pc=e['pc'], address=e['address'], bytes=e['value'])
                    for e in events if e['kind']=='write' and self.B+0x88778 <= e['pc'] <= self.B+0x8878c]
            return report, None, initial

        ns = evaluate_nodes(m, selected, dict(a=self.args, out=None, phase=phase,
                                             prepare_owner_return=prepare_owner_return))
        phase(self.p, self.p.route.a, ns['kb'], ns['ka'], None,
              'layout-mapping-continuation', None, stop=True)
        self.layout_frame = copy.deepcopy(self.p.state)
        self.inputs = ns['inputs']; self.descriptors = ns['descriptors']
        self.dt = dict(size=len(ns['blob']), nodes=len(ns['nodes']),
                       length_flags_projected=len(ns['changes']), missing_properties=ns['missing'])

    def shared_cpu(self):
        p=self.p; B=self.B
        m=self.source('shared_export_check')
        arch=self.wrap(m.SharedExportArch)
        p.state['pc']=m.ENTRY
        for reg,off in ((8,0xa5070),(19,0x59000),(20,0x5b000)):
            p.state['x'][reg]=B+off
        arch.admit_compiled_fetch(m.ENTRY,p.token,p.state)
        self.run('shared-export',m.BOUNDARY)
        # Original constructor_tail restore rejoins the bank annotations.  Its
        # separate timer consumer was not an ancestor of the CPU producer RAM.
        p.state.update(current_el=p.context['current_el'],guarded=p.context['guarded'],
            pstate_bank=p.context['bank'],daif=p.context['banks'][p.context['bank']]['daif'])
        for key in ('pstate_sp','sp_world_bank','active_sp_bank'):
            if key=='pstate_sp':p.state[key]=p.bank_arch.stack_context['pstate_sp']
            elif key=='sp_world_bank':p.state[key]=p.bank_arch.stack_context['world_bank']
            else:p.state[key]='SP_EL1' if p.state['pstate_sp'] else 'SP_EL0'
        m=self.source('cpu_constructor_input_check')
        projection=m.RegisterProjection({B+pc:word.to_bytes(4,'little')for pc,(word,text)in m.CPU_WORDS.items()},
            {},dict(p.bank_arch.stack_context['sp_banks']),spsel=p.bank_arch.stack_context['pstate_sp'])
        p.context['cpu_data_pointer']=m.CPU_ARRAY;p.context['cpu_data_bank']=p.context['bank']
        arch=self.wrap(m.CPUConstructorInputArch,
            cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=m.CPU_ARRAY),
            register_projection=projection)
        p.state['pc']=m.ENTRY
        _,initial,events=self.run('cpu-producer',expected=(m.CPU_REGISTER_READ,'NEED_EXPLICIT_CPU_ENTRY_REGISTER_mpidr_el1'),limit=20000)
        receipt=next(dict(pc=e['pc'],address=e['address'],value=int.from_bytes(bytes.fromhex(e['value']),'little'))
            for e in events if e['kind']=='write'and e['pc']==B+0x89d68 and e['address']==p.state['sp']+0x48)
        self.proofs['cpu_entry']=initial;self.proofs['cpu_saved_lr']=receipt
        m=self.source('cpu_constructor_tail_check')
        arch=self.wrap(m.CPUConstructorTailArch,register_projection=projection)
        p.bank_arch.stack_context['sp_banks'][p.state['active_sp_bank']]=p.state['sp']
        arch.restore_produced_pac_context(entry_sp=initial['sp'],saved_lr=receipt['value'],receipt=receipt)
        sample=dict(pc=m.ENTRY,word=m.TAIL_WORDS[0x89e4c][0],register='mpidr_el1',value=0x80000000)
        arch.architectural_reads=dict(complete=True,world_bank=p.context['bank'],
            provenance=dict(kind='LAB',description='declared synthetic CPU0 MPIDR observation; no device-register claim'),
            cpu_binding=dict(cpu_pointer=m.CPU_ARRAY,logical_index=0,mpidr_el1=sample['value']),samples=[sample])
        self.run('cpu-constructor-tail',m.RETURN,limit=30)
        m=self.source('cpu_caller_check');arch=self.wrap(m.CPUCallerArch,
            cpu_context=dict(complete=True,world_bank=p.context['bank'],mode=1,tpidr_el2=None))
        self.run('cpu-caller-pre-msr',expected=(m.WRITE,'NEED_EXPLICIT_CPU_CALLER_ARCH_WRITE_CONTEXT'))
        p.state['pc']=m.BASE_PRODUCER
        self.run('cpu-caller-base',B+0x89650)
        arch.architectural_writes=dict(
            complete=True,world_bank=p.context['bank'],current_el=p.context['current_el'],guarded=p.context['guarded'],
            semantics='register-storage-projection',provenance=dict(kind='LAB',description='explicit writable TPIDR_EL2 slot in the saved world; hardware trapping/delivery not inferred'),
            operations=[dict(pc=m.WRITE,word=m.CALLER_WORDS[0x896c4][0],register='tpidr_el2',operation='write')])
        p.state['pc']=m.WRITE
        self.run('cpu-caller-publish-and-allocation-call',m.BOUNDARY)
        self.wrap(self.source('cpu_stack_check').CPUStackArch)

    def mapped(self):
        p=self.p;B=self.B;m=self.source('mapped_view_check');old=p.route.a
        caller=copy.deepcopy(p.state)
        p.state.clear();p.state.update(copy.deepcopy(self.layout_frame));p.state['pc']=m.BASE_PRODUCER
        self.run('region-base-producer',m.BASE_PRODUCER+4,limit=2)
        p.state['pc']=m.PUBLISH_ENTRY
        self.run('actual-alias-pointer-publishers',m.PUBLISH_END,limit=500)
        published=bytes(p.backing.data)
        regions=[]
        for i in range(m.integer(published,0xa5a58,4)):
            off=0xa5a60+i*24
            regions.append(dict(physical=m.integer(published,off),virtual=m.integer(published,off+8),pages=m.integer(published,off+16,4)))
        abi=original_assignment(m,'abi',dict(physbase=m.integer(published,0x5bb40),physical_size=0x400000,regions=regions))
        backing=m.PABackedMappedView(published[:0x400000],abi,[dict(name='caller-stack',virtual=B+0x3d0000,
            data=bytearray(published[0x3d0000:0x3e0000]),provenance='LAB-caller-stack')])
        p.backing=backing;p.domain.backing=backing;p.memory.backing=backing;p.memory.memory.backing=backing
        p.state.clear();p.state.update(caller)
        arch=self.wrap(m.MappedViewArch)
        self.run('mapped-allocator-strict-inventory',expected=(B+0x86ee0,'NEED_NONEMPTY_STARTUP_TLBI_INVALIDATION'),limit=1000000)
        arch.cold_inventory=dict(complete=True,provenance='LAB',semantics='stateless-regional-projection-no-TLB-fills',initial_valid_entries=[],outstanding_accesses=[])
        _,_,events=self.run('mapped-cpu-stack-producers',expected=(B+0x89a8c,'NEED_STARTUP_FUNCTION_PAC_CONTEXT'),limit=1000000)
        misaligned=[dict(pc=hex(e['pc']),address=hex(e['address']),bytes=e['value']) for e in events if e['kind']=='read'and e['pc']==B+0x89a8c]
        entry=self.proofs['layout_entry']
        proof=dict(complete=True,entry_sp=entry['sp'],entry_lr=entry['x'][30],frame_sp=entry['sp']-0xb0,
            source_entry='this rebuild: target88770 entry and original stack writes',receipts=self.proofs['layout_saves'],first_misaligned_load=misaligned)
        m=self.source('mapped_return_check');arch=self.wrap(m.MappedReturnArch)
        arch.admit_produced_frame(proof);self.proofs['mapped_return']=proof
        self.run('authenticated-real-layout-return',expected=(m.HARDWARE,'NEED_EXPLICIT_GXF_CONTROL_WRITE_SERVICE'),limit=100)

    def control(self):
        p=self.p;B=self.B;m=self.source('gxf_control_check');arch=self.wrap(m.GXFControlArch)
        arch.control_context=original_assignment(m,'control',dict(p=p,arch=arch))
        self.run('sprr-gxf-control',expected=(m.GENTER,'NEED_EXPLICIT_GENTER_WORLD_MMU_PAC_CONTEXT'),limit=1000)
        m=self.source('genter_check');arch=self.wrap(m.GenterArch)
        arch.genter_context=m.lab_context(p,arch)
        arch.enter(m.ENTRY,0x00201420)
        self.run('genter-already-guarded',expected=(m.BOUNDARY,'NEED_GUARDED_LOCKED_SPRR_PERMISSION_WRITE_CONTEXT'),limit=100)
        m=self.source('guarded_permissions_check');arch=self.wrap(m.GuardedPermissionsArch)
        arch.permission_context=m.lab_context();modifier=p.state['sp']
        self.run('guarded-permissions',expected=(m.BOUNDARY,'NEED_EXPLICIT_APPLE_REGISTER_S3_1_C15_C1_5_SEMANTICS'),engine=m.resume_component)
        self.proofs['new_75300_pac']=dict(sign_pc=hex(B+0x75300),modifier=hex(modifier),signed_lr=hex(p.state['x'][30]))
        m=self.source('counter_setup_check');old=arch;arch=self.wrap(m.CounterSetupArch)
        arch.local_signers=old.local_signers
        arch.counter_context=original_assignment(m,'context',dict(p=p,arch=arch,physical=bytes(p.backing.data)))
        self.run('counter-setup',expected=(m.BOUNDARY,'NEED_LOCAL_DIAGNOSTIC_SERVICE_947D4'),engine=m.resume_component)

    def save(self, out, error=None):
        out.mkdir(parents=True,exist_ok=False)
        if self.p is not None:
            p=self.p;arch=p.route.a
            physical=bytes(p.backing.data)
            (out/'continued.physical.bin').write_bytes(physical)
            storages=getattr(p.backing,'storages',[])
            for storage in storages:
                (out/('continued.'+storage['name']+'.bin')).write_bytes(storage['data'])
            checkpoint=dict(frame=p.state,ram=dict(format='PA-backed component storage'if storages else'pre-MMU linear storage',
                base=hex(getattr(p.backing,'physical_base',self.B)),path='continued.physical.bin',size=len(physical),
                sha256=hashlib.sha256(physical).hexdigest()),execution_context=p.context,stack_banks=p.bank_arch.stack_context,
                fetch_token=p.token,finite_context=p.finite.context,finite_entries=p.finite.entries,
                finite_accesses=p.finite.accesses,finite_requests=p.finite.requests,pipeline=arch.pipeline_arch.pipeline,
                separate_storage=[dict(name=s['name'],virtual=hex(s['virtual']),size=len(s['data']),path='continued.'+s['name']+'.bin',provenance=s['provenance'])for s in storages],
                proofs=self.proofs,source='original target producer chain, regenerated from exact R26 normal-before and explicit original LAB ABIs',
                maintenance={n:getattr(arch,n)for n in('local_epoch','window','last_dsb','completed_requests','layout_dmb','unmap_window')if hasattr(arch,n)})
            fields={'mapped_view_abi':getattr(p.backing,'abi',None),'cpu_register_context':getattr(arch,'cpu_context',None),
                    'gxf_control_context':getattr(arch,'control_context',None),'gxf_control_bank':getattr(arch,'control_bank',None),
                    'guarded_permission_context':getattr(arch,'permission_context',None),'guarded_permission_state':getattr(arch,'permission_state',None)}
            for n in ('cold_inventory','genter_context','genter_state','genter_done','counter_context','counter_state'):
                if hasattr(arch,n):fields[n]=getattr(arch,n)
            for n in ('control_operation','control_window','control_request_ids'):
                if hasattr(arch,n):fields['gxf_'+n]=getattr(arch,n)
            checkpoint.update(fields)
            (out/'continued.json').write_text(json.dumps(jsonable(checkpoint),indent=2)+'\n')
        receipt=dict(result='STOPPED'if error else'REBUILT',phases=self.phases,producer_sources_sha256=self.sources,
            explicit_inputs=getattr(self,'inputs',[]),descriptors=getattr(self,'descriptors',[]),dt=getattr(self,'dt',{}),
            stop=self.last_stop,real_boot_boundary='890b0 missing SPTM-ro; TTBR publication not executed',
            old_loader_overlay_applied=False,old_business_or_raw_c_checks_run=False,error=error)
        (out/'production-receipt.json').write_text(json.dumps(jsonable(receipt),indent=2)+'\n')
        finish_receipt(self.args,out)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--device-tree',type=Path)
    parser.add_argument('--out',type=Path)
    parser.add_argument('--finish-receipt-only',action='store_true',help='summarize an existing output; no target execution')
    args=parser.parse_args()
    args.device_tree=args.device_tree or args.artifact_root/'firmware/DeviceTree.j717ap.im4p.payload'
    out=args.out or args.artifact_root/'runs/rebuilt-sptm-boot-base'
    if args.finish_receipt_only:
        finish_receipt(args,out)
        return
    if out.exists():raise FileExistsError(out)
    r=Rebuild(args)
    try:
        r.boot();r.shared_cpu();r.mapped();r.control()
    except BaseException:
        r.save(out,traceback.format_exc());raise
    r.save(out)
    print(json.dumps(dict(result='REBUILT',output=str(out),pc=hex(r.p.state['pc']))))


if __name__=='__main__':main()
