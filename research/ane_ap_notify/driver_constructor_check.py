"""Only new H11ANEIn fresh constructor paths: target lift, readable C, Unicorn."""
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A
import driver_constructor as m

s = m.s


def ordered(state, persistent=False):
    return [r for r in state.trace if r['op'] in ('load','store') and
        (not persistent or not m.STACK <= r['address'] < m.STACK+m.STACK_SIZE)]


def original(initial, sites, code, expected, expected_state):
    state, frame = initial
    bus, arch = m.Bus(state), m.Architecture(state, sites, m.inherited.LAB_KEYS)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM); uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    stop = int(expected.pc)
    pages = {stop & ~0xfff} | {a & ~0xfff for a in code} | {a & ~0xfff for a in state.memory}
    for page in pages: uc.mem_map(page,0x1000)
    for pc, data in code.items(): uc.mem_write(pc,data)
    regs = list(range(A.UC_ARM64_REG_X0,A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29,A.UC_ARM64_REG_X30]
    count = 0
    def instruction(u,pc,width,user):
        nonlocal count
        if pc == stop: u.emu_stop(); return
        count += 1
        if pc not in sites: return
        word, op = sites[pc]
        if op == 'pacda': pointer, modifier = u.reg_read(regs[word&31]),u.reg_read(regs[word>>5&31])
        else: pointer, modifier = u.reg_read(regs[30]),u.reg_read(A.UC_ARM64_REG_SP)
        value = arch.operation(pc,word,pointer,modifier)
        if op == 'pacda': u.reg_write(regs[word&31],value)
        elif op in ('pacibsp','autibsp'): u.reg_write(regs[30],value)
        else: u.reg_write(A.UC_ARM64_REG_PC,value); return
        u.reg_write(A.UC_ARM64_REG_PC,pc+4)
    def read(u,kind,address,width,value,user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC); u.mem_write(address,bus.read(address,width))
    def write(u,kind,address,width,value,user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC)
        bus.write(address,(value&((1<<(width*8))-1)).to_bytes(width,'little'))
    uc.hook_add(UC_HOOK_CODE,instruction); uc.hook_add(UC_HOOK_MEM_READ,read); uc.hook_add(UC_HOOK_MEM_WRITE,write)
    for reg,value in zip(regs,frame.x): uc.reg_write(reg,value)
    uc.reg_write(A.UC_ARM64_REG_SP,frame.sp); uc.reg_write(A.UC_ARM64_REG_PSTATE,frame.nzcv<<28|4)
    for j in range(32): uc.reg_write(A.UC_ARM64_REG_Q0+j,int.from_bytes(bytes(frame.q[j]),'little'))
    uc.emu_start(frame.pc,stop+4,count=10000)
    assert [uc.reg_read(r) for r in regs] == list(expected.x), 'all GPR'
    assert uc.reg_read(A.UC_ARM64_REG_PC) == expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP) == expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15 == expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16,'little') for j in range(32)) == bytes(expected.q)
    assert state.memory == expected_state.memory, 'full RAM'
    assert ordered(state) == ordered(expected_state), 'ordered reads/writes'
    return count


def check(kernel, artifacts, output):
    assert not (output/'checks.json').exists(), 'new constructor checks already recorded'
    source = m.build(kernel,artifacts,output); abi = s.load_abi(artifacts)
    words = [w for fn in source['functions'] for w in fn['words']]
    code = {int(w[0],16):bytes.fromhex(w[1]) for w in words}
    sites = {int(w[0],16):(int.from_bytes(bytes.fromhex(w[1]),'little'),w[2]) for w in words
        if w[2] in ('pacibsp','pacda','retab','autibsp')}
    rows = []
    def run(name,state,frame,c_entry=None):
        initial = (copy.deepcopy(state),abi.Frame.from_buffer_copy(bytes(frame)))
        reference = copy.deepcopy(state)
        bus, arch = m.Bus(state),m.Architecture(state,sites,m.inherited.LAB_KEYS)
        engine = abi.Native(bus,arch,frame,output/'map/map.so'); engine.run(m.RETURN)
        if not frame.error and frame.pc == m.RETURN: required = None
        elif frame.error == 1: required = bus.required
        elif frame.error == 2 and frame.pc == m.B+0x8581240:
            required = dict(kind='native_allocator',pc=int(frame.x[30])-4,target=int(frame.pc),
                typed_view=int(frame.x[0]),size=int(frame.x[1]))
        else: raise AssertionError(s.snapshot(frame))
        s.save(output/(name+'.json.gz'),frame,state,dict(LAB=m.LAB,
            initial_frame=s.snapshot(initial[1]),required=required,
            architecture_events=arch.events,source='source.json',
            software_LAB_keys={k:list(map(hex,v)) for k,v in m.inherited.LAB_KEYS.items()},
            allocator_executed=False,metadata_lifecycle_completed=False,
            native_hardware_state=False,old_RAM_imported=False))
        count = original(initial,sites,code,frame,state)
        if c_entry is not None:
            readable = m.readable(reference,sites,c_entry,output/'driver_constructor.so')
            assert readable['required'] == required, (readable,required)
            assert readable['status'] == (1 if required is None else 0)
            persistent = lambda st:{a:v for a,v in st.memory.items() if not m.STACK<=a<m.STACK+m.STACK_SIZE}
            assert persistent(reference) == persistent(state), 'independent C persistent RAM'
            assert ordered(reference,True) == ordered(state,True), 'independent C ordered effects'
            assert readable['architecture_events'] == [r for r in arch.events if r['operation']=='pacda']
        row = dict(name=name,initial_frame=s.snapshot(initial[1]),final_frame=s.snapshot(frame),
            required=required,original_instructions=count,Unicorn_full_Frame_RAM_order_equal=True,
            independent_C_persistent_RAM_order_PACDA_equal=c_entry is not None,
            writes=[r for r in state.trace[len(initial[0].trace):] if r['op']=='store'],
            architecture_events=arch.events)
        rows.append(row)
        return row
    state,frame = m.fixture(abi,source,m.ALLOC)
    allocation = run('allocator-original-call-pending',state,frame)
    assert frame.pc == m.B+0x8581240 and frame.x[0] == m.B+0x7c2c970 and frame.x[1] == m.SIZE

    state,frame = m.fixture(abi,source)
    pending = run('postallocation-native-metadata-counter-pending',state,frame,m.CTOR)
    assert frame.pc == m.B+0x857ee38 and pending['required']['address'] == m.META+0x24
    # Resume the same stopped original atomic with an explicit first-instance
    # counter field. Its unknown parent remains a real pending guest read.
    m.put(state,m.META+0x24,4,0); frame.error=frame.detail=0
    parent = run('first-instance-counter-to-parent-pending',state,frame)
    assert frame.pc == m.B+0x857ee40 and parent['required']['address'] == m.META+0x10
    assert int.from_bytes(bytes(state.memory[m.META+0x24+j] for j in range(4)),'little') == 1

    # Independent fresh postallocation call, with existing-instance metadata
    # count supplied by the caller's explicit counter service ABI. The actual
    # LDADD executes and therefore does not consult unknown parent metadata.
    state,frame = m.fixture(abi,source); m.put(state,m.META+0x24,4,1)
    complete = run('fresh-full-constructor-counter-ABI',state,frame,m.CTOR)
    assert complete['required'] is None and frame.x[0] == m.OBJECT
    assert int.from_bytes(bytes(state.memory[m.META+0x24+j] for j in range(4)),'little') == 2
    token = int.from_bytes(bytes(state.memory[m.OBJECT+j] for j in range(8)),'little')
    pointer,matched = s.authenticate48(token,s.blend(m.OBJECT,0xcda1),*m.inherited.LAB_KEYS['DA'],algorithm='qarma5',version='base')
    assert matched and pointer == m.VTABLE
    zero_ranges = [(0x3b2a,9),(0x3b38,24),(0x3b50,31*8),(0x3c80,16)]
    for offset,width in zero_ranges:
        assert bytes(state.memory[m.OBJECT+offset+j] for j in range(width)) == bytes(width)
    assert bytes(state.memory[m.OBJECT+8+j] for j in range(4)) == b'\1\0\0\0'
    assert state.memory[m.OBJECT+0x3b33] == 0xcc and state.memory[m.OBJECT+0x3c48] == 0xcc
    # Ordered composition: ctor returned on this State, now a new method call
    # begins on the very same object/Bus. No earlier configured object is used.
    frame.pc,frame.x[0],frame.x[30],frame.error,frame.detail=m.CONFIG,m.OBJECT,m.RETURN,0,0
    handoff = run('same-Bus-fresh-ctor-then-config-provider-pending',state,frame,m.CONFIG)
    assert frame.pc == m.B+0x8eb194c and handoff['required']['address'] == m.OBJECT+0x1f0
    assert int.from_bytes(bytes(state.memory[m.OBJECT+j] for j in range(8)),'little') == token
    report = dict(status='PASS',bound_words=source['bound_words'],new_paths=len(rows),
        new_original_instructions=sum(r['original_instructions'] for r in rows),
        complete_fresh_postallocation_constructor_returned=True,
        object=hex(m.OBJECT),size=m.SIZE,vtable_pointer=hex(pointer),signed_vptr=hex(token),
        real_instanceConstructed_executed=True,functional_counter_ABI_initial=1,target_counter_result=2,
        first_instance_atomic_result=1,first_instance_parent_still_missing=hex(m.META+0x10),
        same_Bus_constructor_before_config=True,config_stop=hex(frame.pc),
        next_input=handoff['required'],native_allocator_complete=False,
        native_metadata_lifecycle_complete=False,old_checks_reexecuted=0,paths=rows)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k!='paths'},indent=2))


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','artifacts','output'): parser.add_argument('--'+key,type=Path,required=True)
    check(**vars(parser.parse_args()))
