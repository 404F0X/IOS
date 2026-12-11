"""Publish a target boot thread on the policy Bus, then resume its allocator.

Only code is reused from the earlier cold-ANE experiment. RAM, architecture
banks and the suspended allocation frame all belong to this policy lifecycle.
"""
import argparse, ast, bisect, copy, ctypes as C, gzip, json, struct, subprocess, textwrap
from pathlib import Path
import policy_startup as policy
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A

v, s, B = policy.v, policy.s, policy.B
CPU, THREAD, TEMPLATE = B+0xab4c630, B+0xac15d88, B+0x79d3488
STACK, SP, RETURN = 0x7e0000, 0x7e7f00, 0x7fff8e00
PARENT = 'typed-policy-startup/real-zone-helper-needs-thread.json.gz'
WRITES = {B+0x7fc5a44: (0xd518d080, 'tpidr_el1'),
          B+0x7fc5a54: (0xd51bd042, 'tpidr_el0'),
          B+0x7fc5a5c: (0xd51bd061, 'tpidrro_el0')}


class Architecture(policy.Architecture):
    def __init__(self, state, sites, keys, registers=None):
        super().__init__(state, sites, keys)
        self.registers = dict(registers or {})
        self.publications = []

    def operation(self, pc, word, pointer, modifier):
        assert self.sites[pc][0] == word
        if pc in WRITES:
            expected, name = WRITES[pc]
            assert expected == word and self.sites[pc][1] == 'msr'
            self.registers[name] = pointer
            self.publications.append(dict(pc=hex(pc), word=hex(word), register=name, value=hex(pointer)))
            return 0
        if self.sites[pc][1] == 'mrs':
            assert pc == policy.MRS and word == 0xd538d099
            if 'tpidr_el1' not in self.registers:
                self.required = dict(kind='architecture_input', pc=pc, name='tpidr_el1')
                raise KeyError(self.required)
            return self.registers['tpidr_el1']
        return super().operation(pc, word, pointer, modifier)


def function_bounds(raw, outer, address):
    from locate import macho
    offset = next(r['file_offset'] for r in outer['entries'] if r['id'] == 'com.apple.kernel')
    inner = macho(raw, offset)
    cursor = offset+32
    for _ in range(struct.unpack_from('<I', raw, offset+16)[0]):
        command, length = struct.unpack_from('<II', raw, cursor)
        if command == 0x26:
            start, size = struct.unpack_from('<II', raw, cursor+8)
            blob = raw[start:start+size]
            break
        cursor += length
    else:
        raise ValueError('kernel LC_FUNCTION_STARTS missing')
    current = next(r['va'] for r in inner['segments'] if r['file_offset'] == offset)
    starts, value, shift = [], 0, 0
    for byte in blob:
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
            continue
        if not value:
            break
        current += value
        starts.append(current)
        value = shift = 0
    index = bisect.bisect_right(starts, address)-1
    assert starts[index] == address, hex(address)
    return address, starts[index+1]


def build(q, kernel, artifacts):
    out = q/'typed-thread-inventory'
    out.mkdir(exist_ok=True)
    raw, outer, image, fixups = v.image_binding(kernel)
    ranges = [('cpu_data_init_inline', B+0x814f730, B+0x814f818),
              ('publish_cpu_number', B+0x814f998, B+0x814f9a4),
              ('copy_publish_boot_thread', B+0x814f9fc, B+0x814fa50),
              ('machine_set_current_thread', B+0x7fc5a44, B+0x7fc5a64),
              ('memcpy', *function_bounds(raw, outer, B+0x7fc0a50)),
              ('zalloc_permanent', *function_bounds(raw, outer, B+0x8085140))]
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    ns = dict(globals())
    pure = lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',
        "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n, ast.FunctionDef)],
                           type_ignores=[]), str(lift), 'exec'), ns)
    script = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(script)) if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == 'i'
                and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translator = textwrap.dedent(ast.get_source_segment(script, loop))
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
    cases, functions = [], []
    for name, address, end in ranges:
        data = bytes(image.raw_byte(address+j) for j in range(end-address))
        context = dict(globals(), ns=ns, raw=data, off=0, va=address,
                       decoded=list(cs.disasm(data, address)), cases=[], words=[], unsupported=[],
                       calls=set(), emitted=set())
        exec(compile(translator, __file__+':R77', 'exec'), context)
        assert not context['unsupported'], context['unsupported']
        cases += context['cases']
        functions.append(dict(name=name, entry=hex(address), end=hex(end), words=context['words']))
    publication = fixups[B+0xab2c7f0]
    assert not publication['auth']
    declarations = []
    for address, size, role in [(CPU, 0x430, 'BootCpuData cold object storage'),
                               (THREAD, 0x578, 'boot thread cold destination storage'),
                               (TEMPLATE, 0x578, 'target thread template'),
                               (B+0xab2c7f0, 8, 'boot-thread GOT relocation'),
                               (publication['target'], 8, 'boot-thread publication storage'),
                               (B+0x7a78db8, 4, 'explicit cold CPU number declaration'),
                               (B+0x700e7f0, 16, 'cpu_data_init literal')]:
        data = bytearray(image.raw_byte(address+j) for j in range(size))
        relocations = []
        for field in sorted(f for f in fixups if address <= f < address+size):
            record = fixups[field]
            assert field+8 <= address+size and not record['auth'], hex(field)
            data[field-address:field-address+8] = record['target'].to_bytes(8, 'little')
            relocations.append(dict(field=hex(field), fixup=record))
        declarations.append(dict(address=hex(address), size=size, role=role, data=data.hex(), relocations=relocations))
    source = dict(kernel=str(kernel), parent=PARENT, functions=functions, declarations=declarations,
                  thread_publication=hex(publication['target']),
                  component_ABI='three established cold CPU/thread windows on own policy Bus; not complete arm_init',
                  imported_RAM_from_other_Bus=False, native_keys=False)
    directory = out/'map'; directory.mkdir(exist_ok=True)
    for name in ('map.c', 'map.h'):
        (directory/name).write_bytes((r77/name).read_bytes())
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions), indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w) for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory/'map.so'), str(directory/'map.c')], check=True)
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(out/'readable.so'), str(Path(__file__).parents[1]/'ane_sender/typed_cold.c')], check=True)
    return out, source


def original(initial, code, sites, expected, state, keys, registers, required):
    other, frame = initial
    bus = s.Bus(other); arch = Architecture(other, sites, keys, registers)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM); uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    pages = {a&~0xfff for a in code}|{a&~0xfff for a in other.memory}|{expected.pc&~0xfff}
    if required and 'address' in required:
        # Unicorn backing permits the memory hook to reject the guest read;
        # it does not admit a byte into the strict State memory.
        address, width = required['address'], required['width']
        pages.update(range(address&~0xfff, ((address+width-1)&~0xfff)+4096, 4096))
    for page in pages:
        uc.mem_map(page, 4096)
    for pc, data in code.items(): uc.mem_write(pc, data)
    regs = list(range(A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
    count = 0
    def instruction(u, pc, n, user):
        nonlocal count
        if pc == expected.pc and not expected.error:
            u.emu_stop(); return
        count += 1
        if pc not in sites: return
        word, op = sites[pc]
        if op == 'msr': pointer, modifier = u.reg_read(regs[word&31]), 0
        elif op == 'mrs': pointer, modifier = 0, 0
        else: pointer, modifier = u.reg_read(regs[30]), u.reg_read(A.UC_ARM64_REG_SP)
        value = arch.operation(pc, word, pointer, modifier)
        if op == 'retab': u.reg_write(A.UC_ARM64_REG_PC, value)
        else:
            if op == 'mrs': u.reg_write(regs[word&31], value)
            elif op != 'msr': u.reg_write(regs[30], value)
            u.reg_write(A.UC_ARM64_REG_PC, pc+4)
    def read(u, kind, a, n, value, user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC); u.mem_write(a, bus.read(a, n))
    def write(u, kind, a, n, value, user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC)
        bus.write(a, (value&((1<<(n*8))-1)).to_bytes(n, 'little'))
    uc.hook_add(UC_HOOK_CODE, instruction); uc.hook_add(UC_HOOK_MEM_READ, read); uc.hook_add(UC_HOOK_MEM_WRITE, write)
    for reg, value in zip(regs, frame.x): uc.reg_write(reg, value)
    uc.reg_write(A.UC_ARM64_REG_SP, frame.sp); uc.reg_write(A.UC_ARM64_REG_PSTATE, frame.nzcv<<28|4)
    for j in range(32): uc.reg_write(A.UC_ARM64_REG_Q0+j, int.from_bytes(bytes(frame.q[j]), 'little'))
    try: uc.emu_start(frame.pc, 0, count=1000000)
    except KeyError:
        assert expected.error and (bus.required or arch.required)
    assert [uc.reg_read(r) for r in regs] == list(expected.x), [(j, hex(uc.reg_read(r)), hex(expected.x[j]))
        for j, r in enumerate(regs) if uc.reg_read(r) != expected.x[j]]
    assert uc.reg_read(A.UC_ARM64_REG_PC) == expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP) == expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15 == expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16, 'little') for j in range(32)) == bytes(expected.q)
    assert other.memory == state.memory
    assert policy.check.ordered_bytes(other.trace) == policy.check.ordered_bytes(state.trace)
    return count, arch, bus.required or arch.required


def get(state, address, size):
    return bytes(state.memory[address+j] for j in range(size))


def run(q, kernel=v.DEFAULT_KERNEL):
    artifacts = Path(__file__).resolve().parents[3]/'recovered-artifacts'
    out = q/'typed-thread-inventory'
    if (out/'source.json').exists(): source = json.loads((out/'source.json').read_text())
    else: out, source = build(q, kernel, artifacts)
    abi = s.load_abi(artifacts)
    saved, state, pending = policy.restore(q/PARENT, source, abi)
    assert pending.pc == policy.MRS and pending.error == 3
    keys = {k:tuple(int(x, 16) for x in pair) for k, pair in saved['software_LAB_keys'].items()}
    for item in source['declarations']:
        address, data = int(item['address'], 16), bytes.fromhex(item['data'])
        assert not any(address+j in state.memory for j in range(len(data))), item['role']
        state.memory.update((address+j, byte) for j, byte in enumerate(data))
    assert not any(STACK+j in state.memory for j in range(0x8000))
    state.memory.update((STACK+j, 0xcc) for j in range(0x8000))
    initial_cpu, initial_template = get(state, CPU, 0x430), get(state, TEMPLATE, 0x578)
    words = [w for function in source['functions'] for w in function['words']]
    code = {int(w[0], 16):bytes.fromhex(w[1]) for w in words}
    sites = {int(w[0], 16):(int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2]) for w in words
             if w[2] in ('pacibsp', 'autibsp', 'retab', 'msr', 'mrs')}
    rows, registers = [], {}
    publications = []
    def phase(name, frame, boundary):
        nonlocal state, registers
        path = out/(name+'.json.gz')
        if path.exists():
            previous, state, restored = policy.restore(path, source, abi)
            assert previous['check']['status'] == 'PASS'
            registers = {k:int(x, 16) for k, x in previous['registers'].items()}
            publications[:] = previous['publications']
            rows.append(previous['check'])
            return restored
        frame.error = frame.detail = 0
        initial = copy.deepcopy(state), abi.Frame.from_buffer_copy(bytes(frame))
        before_registers = dict(registers)
        bus = policy.sort.irq.Bus(state); arch = Architecture(state, sites, keys, registers)
        abi.Native(bus, arch, frame, out/'map/map.so').run(boundary)
        required = bus.required or arch.required
        s.save(out/(name+'-target.json.gz'), frame, state,
               dict(check=dict(status='TARGET_EXECUTED'), required=required, initial_frame=s.snapshot(initial[1]),
                    registers={k:hex(x) for k, x in arch.registers.items()}))
        count, oracle_arch, oracle_required = original(initial, code, sites, frame, state, keys, before_registers, required)
        assert oracle_arch.registers == arch.registers and oracle_arch.publications == arch.publications
        assert oracle_required == required
        registers = arch.registers
        publications.extend(arch.publications)
        row = dict(name=name, status='PASS', new_original_instructions=count, stop=hex(frame.pc),
                   error=int(frame.error), required=required, full_Frame_RAM_accesses_register_bank_equal=True)
        rows.append(row)
        s.save(path, frame, state, dict(check=row, software_LAB_keys=saved['software_LAB_keys'],
               registers={k:hex(x) for k, x in registers.items()}, publications=publications,
               paused_policy_frame=s.snapshot(pending), initial_frame=s.snapshot(initial[1])))
        return frame
    helper = abi.Frame(); helper.x[:] = [0x100+j for j in range(31)]
    helper.pc, helper.sp, helper.x[30] = B+0x814f730, SP, RETURN
    C.memset(C.addressof(helper.q), 0xa5, C.sizeof(helper.q))
    helper = phase('cpu-inline', helper, B+0x814f818)
    assert not helper.error
    helper.x[8] = int.from_bytes(get(state, B+0x7a78db8, 4), 'little')
    helper.pc = B+0x814f998
    helper = phase('cpu-number', helper, B+0x814f9a4)
    helper.pc = B+0x814f9fc
    helper = phase('thread-publication', helper, B+0x814fa50)
    assert not helper.error and registers['tpidr_el1'] == THREAD
    reference = C.CDLL(str(out/'readable.so'))
    reference.cold_cpu_data.argtypes = [C.c_void_p, C.c_void_p, C.c_uint16, s.U]
    cpu = (C.c_ubyte*0x430).from_buffer_copy(initial_cpu)
    cpu_number = int.from_bytes(get(state, B+0x7a78db8, 4), 'little')
    reference.cold_cpu_data(cpu, get(state, B+0x700e7f0, 16), cpu_number, THREAD)
    assert bytes(cpu) == get(state, CPU, 0x430)
    reference.ap_boot_thread.argtypes = [C.c_void_p, s.U, C.c_void_p]
    thread = (C.c_ubyte*0x578)()
    reference.ap_boot_thread(initial_template, CPU, thread)
    assert bytes(thread) == get(state, THREAD, 0x578)
    assert get(state, TEMPLATE+0x2f8, 16) == bytes(16)
    assert int.from_bytes(get(state, int(source['thread_publication'], 16), 8), 'little') == THREAD
    assert not any(B+0xab61080+j in state.memory for j in range(4))
    pending = phase('allocator-after-thread', pending, RETURN)
    assert pending.error and pending.pc == B+0x8085184
    assert rows[-1]['required']['address'] == B+0xab61080
    assert int.from_bytes(get(state, THREAD+0x1a8, 4), 'little') == 1
    report = dict(status='PASS', phases=rows, new_original_instructions=sum(r['new_original_instructions'] for r in rows),
                  original_readable_CPU_and_thread_C_equal=True, thread_published_by_target_MSR=True,
                  permanent_ticket_or_page_inventory_produced=False, original_other_Bus_RAM_imported=False,
                  stop=hex(pending.pc), required=rows[-1]['required'])
    (out/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q', required=True, type=Path)
    parser.add_argument('--kernel', type=Path, default=v.DEFAULT_KERNEL)
    run(**vars(parser.parse_args()))
