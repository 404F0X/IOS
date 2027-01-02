"""New action-only differentials from the already authenticated panic checkpoint."""
import argparse
import copy
import ctypes as C
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.sptm_panic_action import action
from research.sptm_cpu_entry.staged_panic import (
    Bus, PanicProjection, FrameView, StagedEventArch, load_abi, images, adapter, owner_pac,
    caller_after_owner, lab_config)
from panic_target import image_read
from check import Original, architectural
from unicorn import arm64_const as A
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

B = action.B
Cpu = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.POINTER(C.c_uint64))
Read = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_uint64, C.POINTER(C.c_uint64))
Wait = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64)
class Services(C.Structure):
    _fields_ = [('context', C.c_void_p), ('cpu', Cpu), ('read', Read), ('wfe', Wait)]
class State(C.Structure):
    _fields_ = [(k, C.c_uint64) for k in ('x0', 'x8', 'x9', 'pc')]


def restore(a, saved, initial, code, sources):
    abi = load_abi(a.artifact_root)
    f = abi.Frame.from_buffer_copy(bytes.fromhex(saved['frame']))
    bus = Bus(sources, dict(code), initial, cas_failure_writeback='observed-value')
    stack = copy.deepcopy(saved['stack_context'])
    projection = PanicProjection(dict(code), dict(saved['register_slots']),
        {0:stack['sp_banks']['SP_EL0'], 1:stack['sp_banks']['SP_EL1']},
        spsel=stack['pstate_sp'], pointer_profile=dict(va_bits=48, tbi=False, address_type='instruction'),
        dmb_inventory=dict(complete=True, ordinary_memory='same-domain-synchronous-serial', other_async_operations=[]))
    projection.daif = saved['frame_view_extra']['daif']
    view = FrameView(f, saved['frame_view_extra'])
    api = adapter.load_artifacts(a.artifact_root)
    memory = api.ordered_arch.CompletionMemory(bus.ordered, completion_contract='synchronous-return')
    key = lab_config()
    base = json.loads(Path(saved['overlay_base_checkpoint']).read_text())
    context = copy.deepcopy(base['execution_context'])
    context['banks'][context['bank']]['daif'] = projection.daif
    owner = owner_pac.OwnerPACArch(None, memory, view, config=key)
    caller = caller_after_owner.CallerArch(owner, memory, view, config=key, context=context, stack_context=stack)
    previous = StagedEventArch(None, caller, memory, view, key_b=key,
        cpu_context=dict(complete=True, world_bank=context['bank'], mode=1, tpidr_el2=int(saved['cpu'],16)),
        token=saved['fetch_token'], stage_inventory=dict(complete=True, code='same-immutable-target-words',
            fetch='explicit-staged-compiled-stream', hardware_context_sync='unknown'))
    route = api.Route(memory, previous, view)
    identities = (id(f),id(bus.memory),id(bus.domain),id(projection),id(route.s),id(route.m))
    arch = action.attach(route,projection)
    assert identities == (id(f),id(bus.memory),id(bus.domain),id(projection),id(route.s),id(route.m))
    return f, bus, projection, arch, route


def stopped(fn):
    try:
        fn()
    except (action.startup.OwnerPACError, KeyError) as e:
        return dict(pc=getattr(e, 'pc', None), reason=getattr(e, 'why', str(e)))
    raise AssertionError('action unexpectedly returned')


class Oracle(Original):
    """Normal instructions run as original words; MRS/WFE use explicit services."""
    def instruction(self, u, pc, size, context):
        if pc not in self.bus.code:
            return super().instruction(u, pc, size, context)
        self.bus.pc = pc
        self.before = self.capture()
        word = int.from_bytes(self.bus.code[pc], 'little')
        try:
            if pc == action.ENTRY:
                value = self.arch.target_mrs(pc, word, 's3_6_c15_c11_1')
                u.reg_write(A.UC_ARM64_REG_X8, value)
                u.reg_write(A.UC_ARM64_REG_PC, pc+4)
            elif pc == action.WAIT:
                # At WFE the provider observes the exact original CPU state.
                self.arch.state['x'][0] = u.reg_read(A.UC_ARM64_REG_X0)
                self.arch.wait_for_event(pc, word, self.arch.state)
        except action.startup.OwnerPACError as e:
            self.failure = ['architecture', pc, e.why]
            self.rollback = True
            u.emu_stop()


def readable(lib, f, bus, arch):
    errors=[]
    @Cpu
    def cpu(ctx, pc, value):
        try: value[0] = arch.target_mrs(pc, action.WORDS[0x612c8][0], 's3_6_c15_c11_1'); return 0
        except action.startup.OwnerPACError as e: errors.append([pc,e.why]); return 91
    @Read
    def read(ctx, pc, addr, value):
        try: bus.pc=pc; value[0]=int.from_bytes(bus.read(addr,8),'little'); return 0
        except KeyError as e: errors.append([pc,str(e)]); return 92
    @Wait
    def wait(ctx, pc):
        arch.state['x'][0] = state.x0
        try: arch.wait_for_event(pc, action.WORDS[0x612d8][0], arch.state); return 0
        except action.startup.OwnerPACError as e: errors.append([pc,e.why]); return 93
    state = State(f.x[0], f.x[8], f.x[9], f.pc)
    stop = lib.sptm_panic_action(C.byref(Services(None,cpu,read,wait)), C.byref(state))
    f.x[0], f.x[8], f.x[9], f.pc = state.x0,state.x8,state.x9,state.pc
    return dict(code=stop,errors=errors)


def run(a, out):
    saved = json.loads(a.checkpoint.read_text())
    base_path=Path(saved['overlay_base_checkpoint'])
    base=json.loads(base_path.read_text())
    ram=(base_path.parent/base['ram']['path']).read_bytes()
    initial=dict(enumerate(ram,int(base['ram']['base'],16)))
    for row in saved['blocks']:
        initial.update(enumerate(bytes.fromhex(row['bytes']),int(row['address'],16)))
    sources = images(a.artifact_root)
    code={B+pc:word.to_bytes(4,'little') for pc,(word,_) in action.WORDS.items()}
    # Bind only the newly admitted action; previous producer cases stay saved.
    cs=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    listing=[]
    for pc,word in sorted(code.items()):
        actual=image_read(sources,pc,4)
        assert actual==word,(hex(pc),actual.hex(),word.hex())
        i=next(cs.disasm(actual,pc))
        listing.append(dict(pc=hex(pc),word=actual.hex(),assembly=i.mnemonic+' '+i.op_str))
    (out/'source-receipt.json').write_text(json.dumps(dict(entry=hex(action.ENTRY),
        end_exclusive=hex(B+0x612e0),words=listing,callees=[],successor='612dc branches only to 612d8'),indent=2)+'\n')
    lib_path=out/'readable.so'
    subprocess.run(['cc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(lib_path),
        str(Path(__file__).with_name('action.c'))],check=True)
    lib=C.CDLL(str(lib_path));lib.sptm_panic_action.argtypes=[C.POINTER(Services),C.POINTER(State)]
    lib.sptm_panic_action.restype=C.c_int
    cpu=int(saved['cpu'],16)
    reports={}
    for name in ('actual-panic-checkpoint','distinct-saved-diagnostic','missing-CPU-register'):
        cases=[restore(a,saved,initial,code,sources) for _ in range(3)]
        explicit=[]
        if name=='distinct-saved-diagnostic':
            value=0xfedcba9876543210
            explicit=[dict(address=hex(cpu+0x950),width=8,value=hex(value),source='explicit-differential-variant')]
            for _,bus,_,_,_ in cases:bus.put(cpu+0x950,value.to_bytes(8,'little'))
        if name=='missing-CPU-register':
            explicit=[dict(register='s3_6_c15_c11_1',source='explicit-missing-input-variant')]
            for _,_,p,_,_ in cases:del p.registers['s3_6_c15_c11_1']
        f,bus,projection,arch,route=cases[0]
        identities=(id(f),id(bus.memory),id(bus.domain),id(projection))
        before=bytes(f);original_memory=dict(bus.memory)
        stop=stopped(lambda:action.resume(route,saved['fetch_token']))
        of,ob,op,oa,_=cases[1]
        oracle=Oracle(ob,oa,of,0);oracle.run()
        cf,cb,cp,ca,_=cases[2]
        cstop=readable(lib,cf,cb,ca)
        assert architectural(f)==architectural(of)==architectural(cf),name
        assert bus.memory==ob.memory==cb.memory==original_memory,name
        # Code admission is separately tested by execute; compare data accesses.
        data=lambda b:[v for v in b.accesses if not(B+0x612c8<=v[2]<B+0x612e0)]
        assert data(bus)==data(ob)==data(cb),name
        assert projection.events==op.events==cp.events,name
        # Native-word and readable engines do not emit compiled fetch events;
        # domain sequence indices differ by precisely those admitted fetches.
        events=lambda a:[{k:v for k,v in e.items() if k!='sequence'} for e in a.events]
        assert events(arch)==events(oa)==events(ca),name
        assert identities==(id(f),id(bus.memory),id(bus.domain),id(projection))
        assert bus.peek(cpu+0x438,1)==b'\x0f' and bus.peek(cpu+0x410,1)==b'\2'
        expected=action.ENTRY if name=='missing-CPU-register' else action.WAIT
        assert f.pc==expected,(name,hex(f.pc),stop)
        if expected==action.WAIT:
            assert f.x[0]==int.from_bytes(bus.peek(cpu+0x950,8),'little')
            assert (f.x[8],f.x[9])==(cpu+0x410,cpu+0x930)
            assert 'WFE' in stop['reason'] and cstop['code']==93
            assert of.pc==oracle.failure[1]
        reports[name]=dict(result='PASS',stop=stop,oracle_stop=oracle.failure,readable_stop=cstop,
            frame=bytes(f).hex(),entry_frame=before.hex(),explicit_inputs=explicit,
            x0=hex(f.x[0]),cpu=hex(cpu),data_accesses=data(bus),architecture_events=arch.events,
            ordered_events=bus.domain.events,register_events=projection.events,
            same_frame_ram_domain_projection=True,full_register_simd_memory_differential=True)
        if name=='actual-panic-checkpoint':
            checkpoint=dict(saved,frame=bytes(f).hex(),parent_checkpoint=str(a.checkpoint),
                result='PASS',next_action=None,next_boundary='612d8 WFE architecture context required',
                action_result=reports[name])
            (out/'checkpoint.json').write_text(json.dumps(checkpoint,indent=2)+'\n')
    (out/'checks.json').write_text(json.dumps(dict(result='PASS',new_cases=len(reports),uid=os.getuid(),
        entry_checkpoint=str(a.checkpoint),words=len(code),cases=reports),indent=2)+'\n')
    print(json.dumps(dict(result='PASS',new_cases=len(reports),words=len(code),
        next_pc=hex(action.WAIT),diagnostic=reports['actual-panic-checkpoint']['x0'],output=str(out))))


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--artifact-root',type=Path,required=True)
    p.add_argument('--checkpoint',type=Path,default=ROOT/'runs/sptm-cpu-panic/20261209T232359.741174Z/checkpoint.json')
    a=p.parse_args();out=ROOT/'runs/sptm-panic-action'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
    out.mkdir(parents=True)
    try:run(a,out)
    except BaseException:(out/'failure.txt').write_text(traceback.format_exc());raise
