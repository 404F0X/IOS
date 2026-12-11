"""Compose PE publication, real tunables, budget policy and zone allocation."""
import argparse, ast, copy, ctypes as C, gzip, json, re, subprocess, textwrap
from pathlib import Path
import sep_views as v
import sep_views_check as check
import sep_zones_sort as sort
import sep_zones_budget as budget
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as A

s, B = v.s, v.B
PE, PUBLISH, PUBLISHED = B+0x7ad54c8, B+0x8702e2c, B+0x8702eb4
BOOT, PUB_SP, CALL_SP, RETURN = 0x4d0000, 0x7c7f00, 0x7d7f00, 0x7fff8d00
TUNABLE, OPTIONS, POLICY = B+0x8730e98, B+0x79d1a18, B+0x79d1a22
AFTER_POLICY, CARRY, MRS = B+0x872e0f4, B+0xab51da0, B+0x8085170
RANGES = [
    ('PE_init_platform_to_publication', PUBLISH, PUBLISHED),
    ('kernel_startup_tunable_init', TUNABLE, B+0x8730f10),
    ('PE_parse_boot_argn_internal', B+0x870136c, B+0x8701790),
    ('create_zones_through_first_helper', budget.ENTRY, B+0x872e188),
    ('distribute_budget', B+0x872e31c, B+0x872e3f4),
    ('redistribute_budget', B+0x872e9b4, B+0x872eb68),
    ('type_zone_comparator', B+0x872dbb4, B+0x872dbcc),
    ('qsort_complete', B+0x84e57b0, B+0x84e6e7c),
    ('create_zone_for_size', B+0x872deb4, B+0x872e034),
    ('zalloc_permanent_to_thread', B+0x8085140, B+0x8085174),
]


class Architecture(sort.Architecture):
    def operation(self, pc, word, pointer, modifier):
        op = self.sites[pc][1]
        if op == 'mrs':
            assert pc == MRS and word == 0xd538d099
            self.required = dict(kind='architecture_input', pc=pc, name='tpidr_el1')
            raise KeyError(self.required)
        if op == 'autibsp':
            value, ok = s.authenticate48(pointer, modifier, *self.keys['IB'],
                                        algorithm='qarma5', version='base')
            if not ok:
                raise KeyError('software IB authentication failed')
            return value
        return super().operation(pc, word, pointer, modifier)


def function_text(text, name):
    """Extract an original C function body; retain its signature and contents."""
    match = re.search(r'(?:static\s+)?(?:uint16_t|void|int)\s*\n' + name + r'\s*\(', text)
    assert match, name
    opening = text.index('{', match.end())
    depth = 1
    end = opening+1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[match.start():end]


def build_reference(out, artifacts):
    root = artifacts/'sources/xnu-xnu-10063.141.1'
    pexpert = out/'include/pexpert'
    pexpert.mkdir(parents=True, exist_ok=True)
    (pexpert/'pexpert.h').write_text(
        '#include <stdint.h>\n#include <stdbool.h>\n#include <stddef.h>\n'
        'typedef int boolean_t;\n#define TRUE 1\n#define FALSE 0\n'
        'char *PE_boot_args(void);\n')
    (pexpert/'device_tree.h').write_text(
        'typedef void *DTEntry;\nenum { kSuccess=0 };\n'
        'static inline int SecureDTLookupEntry(DTEntry a,const char*b,DTEntry*c)'
        '{(void)a;(void)b;(void)c;abort();}\n'
        'static inline int SecureDTGetProperty(DTEntry a,const char*b,void**c,unsigned*d)'
        '{(void)a;(void)b;(void)c;(void)d;abort();}\n')
    startup = (root/'osfmk/kern/startup.c').read_text()
    kalloc = (root/'osfmk/kern/kalloc.c').read_text()
    names = ['kalloc_type_distribute_budget', 'kalloc_type_cmp_type_zones',
             'kalloc_type_redistribute_budget']
    functions = '\n\n'.join(function_text(kalloc, name) for name in names)
    # AArch64 UDIV by zero returns zero. Preserve that target operation when
    # compiling the public algorithm for a host whose C division would trap.
    edits = {
        '(uint16_t) numer / total_sig': 'arm_div((uint16_t) numer, total_sig)',
        'numer % total_sig': 'arm_rem(numer, total_sig)',
        '(sorted_zones[i].nzones * count) / top_zone_total':
            'arm_div(sorted_zones[i].nzones * count, top_zone_total)',
    }
    for old, new in edits.items():
        assert functions.count(old) == 1, old
        functions = functions.replace(old, new)
    # Standard headers are loaded before selecting the ARM source branches.
    # The original bootargs.c file itself is included without editing it.
    reference = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#undef __x86_64__
#define __arm64__ 1
static char *command_line;
char *PE_boot_args(void) { return command_line; }
int IODTGetDefault(const char *k, void *p, unsigned n) {
    (void)k; (void)p; (void)n; abort();
}
#include "BOOTARGS_SOURCE"
struct startup_tunable_spec {
    const char *name; void *var_addr; uint32_t var_len;
    bool var_is_bool, var_is_str;
};
STARTUP_CALLBACK
uint64_t policy_callback(unsigned index, char *line, uint64_t initial) {
    union { uint64_t u64; uint16_t u16; } value = {.u64=initial};
    struct startup_tunable_spec spec = {
        index ? "kt" : "kt_fixed_zones", &value,
        index ? sizeof(value.u64) : sizeof(value.u16), false, false
    };
    command_line=line;
    kernel_startup_tunable_init(&spec);
    return value.u64;
}
#define MAX_K_ZONE(x) 29
#define __startup_func
#define KT_OPTIONS_DEBUG 2
static uint64_t kt_options;
struct nzones_with_idx { uint16_t nzones, idx; };
static uint32_t arm_div(uint32_t n, uint32_t d) { return d ? n/d : 0; }
static uint32_t arm_rem(uint32_t n, uint32_t d) { return d ? n%d : n; }
POLICY_FUNCTIONS
void policy_arrays(uint16_t *freq, uint16_t *total, uint16_t budget,
                   uint16_t *signature, uint16_t *types) {
    uint16_t sig_budget=(7*budget)/10;
    kalloc_type_distribute_budget(freq,signature,sig_budget,2);
    kalloc_type_distribute_budget(total,types,budget-sig_budget,0);
    kalloc_type_redistribute_budget(total,types);
}
'''
    reference = reference.replace('BOOTARGS_SOURCE', str(root/'pexpert/gen/bootargs.c'))
    reference = reference.replace('STARTUP_CALLBACK', function_text(startup, 'kernel_startup_tunable_init'))
    reference = reference.replace('POLICY_FUNCTIONS', functions)
    license_header = kalloc[:kalloc.index('*/')+2]
    (out/'public-reference.c').write_text(license_header+'\n'+reference)
    subprocess.run(['cc', '-shared', '-fPIC', '-O1', '-Wall', '-Wextra',
                    '-I'+str(out/'include'), '-o', str(out/'public-reference.so'),
                    str(out/'public-reference.c')], check=True)
    return dict(original_bootargs_file=str(root/'pexpert/gen/bootargs.c'),
                original_startup_callback='osfmk/kern/startup.c:288-300',
                original_policy_functions=names, host_port_edits=edits,
                architecture_reason='AArch64 UDIV/MSUB zero-divisor semantics',
                unsupported_external='IODTGetDefault aborts if actually invoked')


def build(q, kernel, artifacts):
    out = q/'typed-policy-startup'
    out.mkdir(exist_ok=True)
    _, _, image, fixups = v.image_binding(kernel)
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure = lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',
        "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(pure).body
         if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'), ns)
    script = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(script)) if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == 'i'
                and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translator = textwrap.dedent(ast.get_source_segment(script, loop))
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
    functions, cases = [], []
    for name, address, end in RANGES:
        data = bytes(image.raw_byte(address+j) for j in range(end-address))
        ctx = dict(globals(), ns=ns, raw=data, off=0, va=address,
                   decoded=list(cs.disasm(data, address)), cases=[], words=[],
                   unsupported=[], calls=set(), emitted=set())
        exec(compile(translator, __file__+':R77', 'exec'), ctx)
        assert not ctx['unsupported'], ctx['unsupported']
        cases += ctx['cases']
        functions.append(dict(name=name, entry=hex(address), end=hex(end), words=ctx['words']))
    policy_source = json.loads((q/'sep-typed-zones-budget/source.json').read_text())
    declarations = []
    for rec in policy_source['policy_records']:
        spec = int(rec['spec'], 16)
        nameptr = int(rec['name_pointer'], 16)
        name = rec['name'].encode()+b'\0'
        # Actual format8 fixups, not the encoded chained-pointer words.
        declarations.append(dict(address=hex(spec), data=(
            fixups[spec]['target'].to_bytes(8, 'little')+
            fixups[spec+8]['target'].to_bytes(8, 'little')+
            bytes(image.raw_byte(spec+16+j) for j in range(8))).hex()))
        declarations.append(dict(address=hex(nameptr), data=name.hex()))
    for address, width in [(POLICY, 2), (OPTIONS, 8), (PE, 4)]:
        declarations.append(dict(address=hex(address),
            data=bytes(image.raw_byte(address+j) for j in range(width)).hex()))
    directory = out/'map'; directory.mkdir(exist_ok=True)
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    (directory/'map.h').write_bytes((r77/'map.h').read_bytes())
    (directory/'map.c').write_text((r77/'map.c').read_text().replace('step==100000', 'step==1000000'))
    source = dict(functions=functions, declarations=declarations,
                  policy_records=policy_source['policy_records'], kernel=str(kernel),
                  parent='sep-typed-zones-sort/actual-iterator-frequency.json.gz',
                  command_line='', input_scope='new pre-policy method composition with image declarations',
                  native_committed_policy_known=False, reference=build_reference(out, artifacts))
    (directory/'source-receipt.json').write_text(json.dumps(source, indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w) for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory/'map.so'),
                    str(directory/'map.c')], check=True)
    return out, source


def restore(path, source, abi):
    with gzip.open(path, 'rt') as stream:
        saved = json.load(stream)
    state = s.State(source=source, proofs=saved.get('proofs', []), trace=saved['trace'])
    for block in saved['memory']:
        address = int(block['address'], 16)
        state.memory.update((address+j, x) for j, x in enumerate(bytes.fromhex(block['data_hex'])))
    frame = abi.Frame()
    frame.x[:] = [int(x, 16) for x in saved['frame']['x']]
    for name in ('pc', 'sp', 'nzcv', 'detail'):
        setattr(frame, name, int(saved['frame'][name], 16))
    frame.error = saved['frame']['error']
    C.memmove(C.addressof(frame.q), bytes.fromhex(saved['frame']['q']), C.sizeof(frame.q))
    return saved, state, frame


def original(initial, code, sites, expected, state, keys):
    other, frame = initial; bus = s.Bus(other); arch = Architecture(other, sites, keys)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM); uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
    for page in {a&~0xfff for a in code}|{a&~0xfff for a in other.memory}|{expected.pc&~0xfff}:
        uc.mem_map(page, 4096)
    for pc, data in code.items():
        uc.mem_write(pc, data)
    regs = list(range(A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X0+29))+[A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30]
    count = 0
    def instruction(u, pc, n, user):
        nonlocal count
        if pc == expected.pc:
            u.emu_stop(); return
        count += 1
        if pc not in sites:
            return
        word, op = sites[pc]
        if op == 'blraa':
            pointer, modifier = u.reg_read(regs[word>>5&31]), u.reg_read(regs[word&31])
        elif op == 'pacia':
            pointer, modifier = u.reg_read(regs[word&31]), u.reg_read(regs[word>>5&31])
        else:
            pointer, modifier = u.reg_read(regs[30]), u.reg_read(A.UC_ARM64_REG_SP)
        value = arch.operation(pc, word, pointer, modifier)
        if op == 'blraa':
            u.reg_write(regs[30], pc+4); u.reg_write(A.UC_ARM64_REG_PC, value)
        elif op == 'retab':
            u.reg_write(A.UC_ARM64_REG_PC, value)
        else:
            u.reg_write(regs[word&31] if op == 'pacia' else regs[30], value)
            u.reg_write(A.UC_ARM64_REG_PC, pc+4)
    def read(u, kind, a, n, value, user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC); u.mem_write(a, bus.read(a, n))
    def write(u, kind, a, n, value, user):
        bus.pc = u.reg_read(A.UC_ARM64_REG_PC)
        bus.write(a, (value&((1<<(8*n))-1)).to_bytes(n, 'little'))
    uc.hook_add(UC_HOOK_CODE, instruction); uc.hook_add(UC_HOOK_MEM_READ, read)
    uc.hook_add(UC_HOOK_MEM_WRITE, write)
    for reg, x in zip(regs, frame.x):
        uc.reg_write(reg, x)
    uc.reg_write(A.UC_ARM64_REG_SP, frame.sp); uc.reg_write(A.UC_ARM64_REG_PSTATE, frame.nzcv<<28|4)
    for j in range(32):
        uc.reg_write(A.UC_ARM64_REG_Q0+j, int.from_bytes(bytes(frame.q[j]), 'little'))
    uc.emu_start(frame.pc, 0, count=1000000)
    assert [uc.reg_read(r) for r in regs] == list(expected.x), [
        (j, hex(uc.reg_read(r)), hex(expected.x[j])) for j, r in enumerate(regs) if uc.reg_read(r) != expected.x[j]]
    assert uc.reg_read(A.UC_ARM64_REG_PC) == expected.pc
    assert uc.reg_read(A.UC_ARM64_REG_SP) == expected.sp
    assert uc.reg_read(A.UC_ARM64_REG_PSTATE)>>28&15 == expected.nzcv
    assert b''.join(uc.reg_read(A.UC_ARM64_REG_Q0+j).to_bytes(16, 'little') for j in range(32)) == bytes(expected.q)
    assert other.memory == state.memory
    assert check.ordered_bytes(other.trace) == check.ordered_bytes(state.trace)
    return count


def run(q, kernel=v.DEFAULT_KERNEL):
    artifacts = Path(__file__).resolve().parents[3]/'recovered-artifacts'
    out = q/'typed-policy-startup'
    if (out/'source.json').exists():
        source = json.loads((out/'source.json').read_text())
    else:
        out, source = build(q, kernel, artifacts)
    abi = s.load_abi(artifacts)
    saved, state, _ = restore(q/source['parent'], source, abi)
    keys = {k:tuple(int(x, 16) for x in p) for k, p in saved['software_LAB_keys'].items()}
    pending = {k:x for k, x in saved.items() if k.startswith('paused_')}
    for declaration in source['declarations']:
        address = int(declaration['address'], 16); data = bytes.fromhex(declaration['data'])
        assert not any(address+j in state.memory for j in range(len(data)))
        state.memory.update((address+j, x) for j, x in enumerate(data))
    for low in (0x7a0000, 0x7c0000, 0x7d0000):
        assert not any(low+j in state.memory for j in range(0x8000))
        state.memory.update((low+j, 0xcc) for j in range(0x8000))
    for address, n in [(PE+0xa0, 8), (B+0x7ad54b8, 4), (CARRY, 2)]:
        assert not any(address+j in state.memory for j in range(n))
        state.memory.update((address+j, 0xcc) for j in range(n))
    assert BOOT+0x6c not in state.memory and budget.GUARD not in state.memory
    state.memory[BOOT+0x6c] = 0
    v.put(state, budget.GUARD, 8, budget.CANARY)
    words = [w for f in source['functions'] for w in f['words']]
    code = {int(w[0], 16):bytes.fromhex(w[1]) for w in words}
    sites = {int(w[0], 16):(int.from_bytes(bytes.fromhex(w[1]), 'little'), w[2]) for w in words
             if w[2] in ('pacibsp', 'autibsp', 'pacia', 'blraa', 'retab', 'mrs')}
    ref = C.CDLL(str(out/'public-reference.so'))
    ref.policy_callback.argtypes = [C.c_uint, C.c_char_p, s.U]; ref.policy_callback.restype = s.U
    arr = C.c_uint16*29
    ref.policy_arrays.argtypes = [C.POINTER(C.c_uint16), C.POINTER(C.c_uint16), C.c_uint16,
                                 C.POINTER(C.c_uint16), C.POINTER(C.c_uint16)]
    rows = []
    def value(st, a, n):
        return int.from_bytes(bytes(st.memory[a+j] for j in range(n)), 'little')
    def frame(entry, sp, args):
        f = abi.Frame(); f.x[:] = [0xabcd000000000000+j for j in range(31)]
        f.x[:len(args)] = args; f.x[30] = RETURN; f.pc = entry; f.sp = sp; f.nzcv = 9
        C.memset(C.addressof(f.q), 0xbc, C.sizeof(f.q)); return f
    def phase(name, f, stop, validate):
        nonlocal state
        path = out/(name+'.json.gz')
        if path.exists():
            previous, state, f = restore(path, source, abi)
            assert previous['check']['status'] == 'PASS'
            rows.append(previous['check']); return f
        before = (copy.deepcopy(state), abi.Frame.from_buffer_copy(bytes(f)))
        bus = s.Bus(state); arch = Architecture(state, sites, keys)
        abi.Native(bus, arch, f, out/'map/map.so').run(stop)
        required = bus.required or arch.required
        s.save(out/(name+'-target.json.gz'), f, state, dict(check=dict(status='TARGET_EXECUTED'),
               required=required, initial_frame=s.snapshot(before[1]), **pending))
        count = original(before, code, sites, f, state, keys)
        details = validate(f, state, required)
        row = dict(status='PASS', name=name, new_original_instructions=count, stop=hex(f.pc),
                   required=required, full_Frame_RAM_ordered_accesses_equal=True, **details)
        rows.append(row)
        s.save(path, f, state, dict(check=row, initial_frame=s.snapshot(before[1]),
            software_LAB_keys=saved['software_LAB_keys'],
            LAB='new image-declaration policy composition with explicit empty command line', **pending))
        return f
    def published(f, st, need):
        assert not f.error and f.pc == PUBLISHED and need is None
        assert value(st, PE+0xa0, 8) == BOOT and value(st, PE, 4) == 1
        stores = [r for r in st.trace if r['op'] == 'store' and r['address'] == PE+0xa0]
        assert len(stores) == 1 and stores[0]['pc'] == B+0x8702eb0
        return dict(BootArgs_pointer_published_by_target=True, publisher_complete=False)
    phase('publish-command-line', frame(PUBLISH, PUB_SP, [0, BOOT]), PUBLISHED, published)
    for index, record in enumerate(source['policy_records']):
        address, n = int(record['var'], 16), record['length']
        incoming = value(state, address, n)
        def callback_result(f, st, need, index=index, address=address, n=n, incoming=incoming):
            assert not f.error and f.pc == RETURN and need is None
            expected = ref.policy_callback(index, b'', incoming)
            assert value(st, address, n) == expected
            assert any(r['pc'] == B+0x87013a4 and r['address'] == BOOT+0x6c and r['value'] == 0
                       for r in st.trace if r['op'] == 'load')
            return dict(policy_value=expected, original_public_C_equal=True)
        phase('tunable-'+record['name'], frame(TUNABLE, CALL_SP, [int(record['spec'], 16)]),
              RETURN, callback_result)
    def policy_result(f, st, need):
        assert not f.error and f.pc == AFTER_POLICY and need is None
        freq = arr(*(value(st, sort.FREQ+2*j, 2) for j in range(29)))
        total = arr(*(value(st, sort.TOTAL+2*j, 2) for j in range(29)))
        sig, types = arr(), arr()
        ref.policy_arrays(freq, total, value(st, POLICY, 2), sig, types)
        actual_sig = [value(st, f.x[29]-0xb0+2*j, 2) for j in range(29)]
        actual_types = [value(st, f.x[29]-0xf0+2*j, 2) for j in range(29)]
        assert actual_sig == list(sig) and actual_types == list(types)
        return dict(original_public_C_policy_arrays_equal=True, signature_zones=actual_sig,
                    type_zones=actual_types, kt_fixed_zones=value(st, POLICY, 2))
    f = phase('real-budget-arrays', frame(budget.ENTRY, budget.SP, [sort.SKIP, sort.SKIP+12]),
              AFTER_POLICY, policy_result)
    def allocation_result(f, st, need):
        assert f.pc == MRS and f.error and need == dict(kind='architecture_input', pc=MRS, name='tpidr_el1')
        assert f.x[0] == B+0xab61000 and f.x[1] == 32 and f.x[2] == 0
        assert value(st, CARRY, 2) == 0
        return dict(zone_count_from_actual_policy=True,
                    size_from_target_config=value(st, B+0x7014838, 2),
                    permanent_zone=hex(f.x[0]), requested_name_bytes=f.x[1],
                    allocation_completed=False)
    phase('real-zone-helper-needs-thread', f, RETURN, allocation_result)
    report = dict(status='PASS', paths=rows, new_original_instructions=sum(r['new_original_instructions'] for r in rows),
                  native_committed_policy_known=False, full_BootKC_population=False,
                  default_values_confirmed_by_real_callbacks=True, zone_or_stats_produced=False,
                  old_cases_reexecuted=False)
    (out/'checks.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, default=v.DEFAULT_KERNEL)
    run(**vars(parser.parse_args()))
