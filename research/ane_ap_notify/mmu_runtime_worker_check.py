"""Compare only the newly saved same-reset worker prefix with independent C."""
from __future__ import annotations
import argparse,ctypes as C,subprocess
from pathlib import Path
from mmu_runtime_callbacks_check import Memory,load,save,fetch
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed,snapshot
from mmu_runtime_peripherals import Architecture
from mmu_runtime_device_chain_check import plain
from mmu_runtime_thread_svc_check import Frame,frame,number,beats,same_ram

class Result(C.Structure):
    _fields_=[('frame',Frame)]+[(name,U)for name in 'receiver thread stop missing width reads writes actions'.split()]+[
        ('status',C.c_uint),('completed',C.c_uint)]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--resume-counter',action='store_true',help='only the new94644 continuation target; no worker entry replay')
    p.add_argument('--target',type=Path)
    p.add_argument('--source',type=Path,default=Path('../../ane-mmu-runtime-worker/source.json'))
    p.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    p.add_argument('--output',type=Path)
    args=p.parse_args()
    if args.target is None:args.target=Path('../../ane-mmu-runtime-worker')/('actual-worker-counters-1.json.gz'if args.resume_counter else'actual-worker-entry.json.gz')
    if args.output is None:args.output=Path('../../ane-mmu-runtime-worker')/('C-counters-1'if args.resume_counter else'C-entry')
    args.output.mkdir(parents=True,exist_ok=True)
    target,source=load(args.target),load(args.source);initial=frame(target['initial_frame'])
    save(args.output/'experiment.json',dict(
        hypothesis='the current ERET Frame enters its own service worker; command7 resolves its actual registry under the real IRQ-mask lock and consumes only declared counter samples',
        target=str(args.target),source=str(args.source),input='target.initial_frame/RAM/architecture only',
        expected='exact memory/architecture/Frame at the original next strict boundary',
        comparison_only='target.accesses/finalRAM/finalFrame',new_RAM_inputs=0,new_register_inputs=0,
        guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0))
    library=args.output/'reference.so'
    build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_worker.c')),'-o',str(library)],text=True,capture_output=True)
    (args.output/'build.log').write_text(build.stdout+build.stderr);assert build.returncode==0,build.stderr
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_worker_reference.argtypes=[C.POINTER(Bus),C.POINTER(Frame),C.POINTER(Result)]
    memory=Memory(target,source,args.payload.read_bytes())
    memory.arch=Architecture(source['words']);memory.arch.restore(target['initial_architecture']);memory.arch.bus=memory
    words={number(row[0]):int.from_bytes(bytes.fromhex(row[1]),'little')for row in source['words']}
    accesses=[];actions=[];strict=[];errors=[]
    @Read
    def read(_,pc,address,width,out):
        try:
            data=memory.read(address,width);out[0]=int.from_bytes(data,'little')
            accesses.append(['r',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['read',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Write
    def write(_,pc,address,width,value):
        try:
            data=value.to_bytes(width,'little');memory.write(address,data)
            accesses.append(['w',pc,address,width,data.hex()]);return 1
        except KeyError as e:strict.append(['write',pc,address,width,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    @Action
    def action(_,kind,pc,operand,out):
        try:
            assert kind in (1,2,8)
            word=operand if kind==8 else words[pc]
            if kind in (1,2):assert operand==((word>>8)&15)
            out[0]=memory.arch.operation(pc,word,0,0)
            actions.append(dict(kind=kind,pc=hex(pc),operand=hex(operand),value=hex(out[0])));return 1
        except KeyError as e:strict.append(['action',kind,pc,operand,str(e)]);return 0
        except Exception as e:errors.append(repr(e));return 0
    bus=Bus(None,read,read,write,action);result=Result()
    status=lib.runtime_worker_reference(C.byref(bus),C.byref(initial),C.byref(result))
    compressed(args.output/'C-observed.json.gz',dict(status=status,result=plain(result),accesses=accesses,
        actions=actions,strict=strict,errors=errors,architecture=memory.arch.state(),final_ram=snapshot(memory)))
    assert not errors,errors
    assert status==result.status==(4 if args.resume_counter else 3)
    assert target['error']==(2 if args.resume_counter else 3)
    assert(result.stop,result.missing,result.width)==(number(target['frame']['pc']),number(target['detail']),0 if args.resume_counter else 8)
    if args.resume_counter:assert not strict
    else:assert len(strict)==1 and strict[0][:4]==['action',8,result.stop,result.missing]
    actual_frame=frame(target['frame'])
    assert bytes(result.frame)==bytes(actual_frame),('complete stopped Frame',plain(result.frame),target['frame'])
    wanted=[row for row in target['accesses']if not fetch(row)and row[0]in ('r','w')]
    assert beats(accesses)==beats(wanted),('all ordered accesses',beats(accesses),beats(wanted))
    compared=same_ram(memory.blocks,[(number(r['address']),bytearray.fromhex(r['data']))for r in target['ram_overlay']])
    assert memory.arch.state()==target['architecture'],'all architecture banks/events/inputs/domain'
    assert target['initial_device_io']==target['device_io'],'Device port'
    assert target['initial_architecture']['translation_domain']==target['architecture']['translation_domain']
    report=dict(status='PASS_SAME_RESET_WORKER_COUNTER_CONTINUATION'if args.resume_counter else'PASS_SAME_RESET_WORKER_ENTRY_PREFIX',entry=hex(initial.pc),receiver=hex(result.receiver),
        resolved_thread=hex(result.thread),stop=hex(result.stop),missing=hex(result.missing),
        actual_path='94644 -> IRQ accounting/restore ->9BF70 registry return ->9BCB8 command7 store ->A3D64 empty pending ->A3FC4'if args.resume_counter else'9C254 -> A3D18 -> A5118 command7 ->9BF28 registry ->968E0 unlock ->94644 missing second CNTPCT',
        command7_store_reached=args.resume_counter,full_RAM_bytes=compared,complete_Frame_match=True,
        ordered_reads=result.reads,ordered_writes=result.writes,architecture_actions=result.actions,
        original_fetches_including_strict_stop=sum(fetch(row)for row in target['accesses']),
        original_executed_instructions=sum(fetch(row)for row in target['accesses'])-1,
        new_RAM_inputs=0,new_register_inputs=0,guest_instructions=0,Unicorn_runs=0,old_ABIs_rerun=0)
    save(args.output/'checks.json',report);print(report)

if __name__=='__main__':main()
