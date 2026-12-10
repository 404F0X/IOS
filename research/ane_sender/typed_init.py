"""Enter the real STARTUP(ZALLOC, THIRD) callback on the retained ANE Bus.

The retained late entry is EXCLUDED_SCHEDULE_DIAGNOSTIC: its own suspended
allocator is already the permanent zone's expander. Fresh entry is rejected
before Frame/RAM changes; historical diagnostic checkpoints are read-only.
"""
import argparse
import ctypes as C
import gzip
import json
import os
from pathlib import Path

from initializer_registry_vm import prepare, run_maps, worker, load_frame
from initializer_registry_thread import frame_json
from initializer_registry_thread_discover import B

ENTRY = B + 0x872D778
CALLBACK_SLOT = B + 0xAC6FE60
STACK, STACK_SIZE, RETURN = 0x6D000000, 0x10000, 0x7FFF2000
VIEW, FLAGS = B + 0x7C2EFC0, B + 0x7C2F008
# Only the declaration's immutable heap-ID member is a cold input. The
# adjacent kh_zstart and all actual zone/heap pointers remain runtime state.
COLD_DECLARATIONS = ((B + 0x7AD5E70, 1, 'KHEAP_DATA_BUFFERS.kh_heap_id'),
                     (B + 0x79D19E8, 1, 'KHEAP_SHARED.kh_heap_id'))
EXCLUDED = 'EXCLUDED_SCHEDULE_DIAGNOSTIC'
NEEDS_PRE_EXPANSION = 'NEEDS_PRE_EXPANSION_STARTUP_STATE'
PERMANENT_ZONE = B+0xAB61000


def startup_admission(saved, ram):
    """Read retained bytes only; never repair a lock, owner or allocator."""
    def integer(address,width):
        if not all(address+n in ram for n in range(width)):return None
        return int.from_bytes(bytes(ram[address+n]for n in range(width)),'little')
    thread=int(saved['architecture']['ap_thread']['registers']['tpidr_el1'],16)
    expander=integer(PERMANENT_ZONE+0x20,8)
    owner=integer(expander+8,8) if expander else None
    ticket=integer(PERMANENT_ZONE+0x80,4)
    historical='typed_init' in saved['initializer']
    if historical or expander is None or (expander and (owner is None or owner==thread)):
        return dict(status=EXCLUDED if historical else NEEDS_PRE_EXPANSION,
            admission=NEEDS_PRE_EXPANSION,target_instructions=0,
            reason='historical startup injected over its own suspended permanent expansion' if historical else
                   'same-thread permanent expander is suspended' if owner==thread else
                   'pre-expansion permanent-zone ownership is not established',
            thread=hex(thread),zone=hex(PERMANENT_ZONE),
            expander=None if expander is None else hex(expander),
            expander_thread=None if owner is None else hex(owner),
            ticket=None if ticket is None else hex(ticket),
            ticket_owner=None if ticket is None else ticket>>16&255,
            ticket_next=None if ticket is None else ticket>>24&255)
    return dict(status='ADMITTED',target_instructions=0)


class StartupAdmissionError(RuntimeError):
    def __init__(self,report,saved,bus):
        super().__init__(report['admission'])
        self.report,self.saved,self.bus=report,saved,bus


def prepare_typed(kernel, payload, artifact_root, source_checkpoint, target_maps, *, restore_diagnostic=False):
    saved, bus, abi, arch, maps, image = prepare(
        kernel, payload, artifact_root, source_checkpoint, target_maps)
    admission=startup_admission(saved,bus.bytes)
    if admission['status']!= 'ADMITTED':
        if restore_diagnostic and admission['status']==EXCLUDED:
            # Exact saved Frame/RAM; no error clearing or formatter admission.
            frame=load_frame(abi,saved)
            contract=dict(saved['initializer']['typed_init']['contract'],
                          lifecycle_status=EXCLUDED,read_only_restore=True,admission=admission)
            return saved,bus,abi,arch,maps,image,frame,contract
        raise StartupAdmissionError(admission,saved,bus)
    if 'typed_init' in saved['initializer']:
        frame = load_frame(abi,saved)
        frame.error = frame.detail = 0
        contract = saved['initializer']['typed_init']['contract']
        if frame.pc == B+0x8036A78 and not any(B+0xAB51E58+n in bus.bytes for n in range(4)):
            # printf.c's declaration is FALSE and the public source has no
            # writers. This explicit formatter declaration is not a typed
            # view's KT_PROCESSED flag or a live heap/zone pointer.
            data = image.read(B+0xAB51E58,4)
            if data != bytes(4): raise ValueError('printf declaration differs')
            bus.put(B+0xAB51E58,data)
            contract['cold_declarations'].append(dict(address=hex(B+0xAB51E58),size=4,
                value=data.hex(),purpose='printf.c _doprnt_truncates declaration',
                admitted_at=hex(frame.pc)))
        return saved,bus,abi,arch,maps,image,frame,contract
    if saved['frame']['pc'] != hex(B + 0x80CC078):
        raise ValueError('retained own-ANE early VM boundary required')
    # Bind the actual startup record, without pretending the startup driver
    # and its preceding callbacks have run on this Bus.
    record = image.fixups.get(CALLBACK_SLOT)
    if record is None or record['target'] != ENTRY:
        raise ValueError('target STARTUP callback pointer differs')
    inputs = []
    for address, width, purpose in COLD_DECLARATIONS:
        if any(address+n in bus.bytes for n in range(width)):
            raise ValueError('cold declaration already live')
        data = image.read(address, width)
        bus.put(address, data)
        inputs.append(dict(address=hex(address), size=width, value=data.hex(), purpose=purpose))
    if any(STACK+n in bus.bytes for n in range(STACK_SIZE)):
        raise ValueError('startup stack overlaps retained RAM')
    bus.put(STACK, b'\xCC' * STACK_SIZE)
    frame = abi.Frame()
    frame.x[:] = [0x100+n for n in range(31)]
    C.memset(C.addressof(frame.q), 0xA5, C.sizeof(frame.q))
    frame.pc, frame.sp, frame.x[30] = ENTRY, STACK+STACK_SIZE, RETURN
    contract = dict(label='LAB real STARTUP callback function-entry ABI on own ANE Bus',
        startup_slot=hex(CALLBACK_SLOT), entry=hex(ENTRY), startup_pointer=record,
        startup_subsystem='ZALLOC', rank='THIRD', arguments='void; X0-X29 deterministic caller poison',
        stack=dict(base=hex(STACK), size=STACK_SIZE), cold_declarations=inputs,
        prior_startup_callbacks_executed=False, paused_vm_frame=saved['frame'])
    return saved, bus, abi, arch, maps, image, frame, contract


def run(kernel, payload, artifact_root, source_checkpoint, target_maps, output):
    try:
        saved,bus,abi,arch,maps,image,frame,contract = prepare_typed(
            kernel,payload,artifact_root,source_checkpoint,target_maps)
    except StartupAdmissionError as error:
        output.mkdir(parents=True,exist_ok=False)
        report=dict(error.report,frame_unchanged=True,RAM_unchanged=True,
                    source_checkpoint=os.path.relpath(source_checkpoint,output))
        (output/'admission.json').write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report));return report
    initial = frame_json(frame)
    result = run_maps(bus,arch,frame,abi,maps,boundary=RETURN)
    output.mkdir(parents=True,exist_ok=False)
    cp = worker.checkpoint(frame,arch.provider,bus)
    cp['architecture'] = dict(arch.report(),ap_thread=dict(
        registers={k:hex(v) for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests,publications=arch.provider.publications))
    cp['initializer'] = dict(saved['initializer'],typed_init=dict(contract=contract,
        initial_frame=initial,source_checkpoint=os.path.relpath(source_checkpoint,output),result=result))
    with gzip.open(output/'checkpoint.json.gz','wt') as f:
        json.dump(cp,f,separators=(',',':'))
    with gzip.open(output/'effects.json.gz','wt') as f:
        json.dump(dict(accesses=bus.accesses,events=bus.events,
            admissions=bus.storage_admissions),f,separators=(',',':'))
    report = dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),
        typed_flags_present=all(FLAGS+n in bus.bytes for n in range(4)),
        typed_flags_written=any(r[0]=='w' and r[2]<=FLAGS<r[2]+r[3] for r in bus.accesses),
        startup_returned=frame.pc==RETURN,paused_vm_frame=contract['paused_vm_frame']['pc'],
        contract=contract,result=result)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('contract','result')}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','output'):
        p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--target-maps',type=Path,action='append',required=True)
    run(**vars(p.parse_args()))
