"""Target startup logging and early kdebug, with explicit counter inputs.

The caller owns the cold-start lifecycle and its checkpoint. This module
provides code and immutable declarations, never a donor runtime RAM image.
"""
import ast, ctypes as C, json, subprocess, textwrap
from pathlib import Path
import permanent_zone_init as zone
import thread_inventory as thread
import policy_startup as policy
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *

v, s, B = zone.v, zone.s, zone.B
LOG, LOGGED = B+0x805340c, B+0xabc8120
EARLY, DONE, INDEX, OVERFLOW = B+0x841b92c, B+0x7a78dac, B+0x7a78db0, B+0x7a78db4
MASTER, BUFFER = B+0x7a78db8, B+0xac10000


class State(zone.State):
    def load(self, address, width, pc):
        if not all(address+j in self.memory for j in range(width)):
            for row in self.source.get('constant_ranges', []):
                low, data = int(row['address'], 16), bytes.fromhex(row['data'])
                if low <= address and address+width <= low+len(data):
                    value = int.from_bytes(data[address-low:address-low+width], 'little')
                    self.trace.append(dict(op='load', pc=pc, address=address, width=width,
                                           value=value, source='actual immutable target image bytes'))
                    return value
        return super().load(address, width, pc)


class Architecture(zone.Architecture):
    def __init__(self, state, sites, keys, registers, counters=None):
        super().__init__(state, sites, keys, registers)
        self.counters, self.counter_reads = list(counters or []), []

    def operation(self, pc, word, pointer, modifier):
        if self.sites[pc][1] == 'mrs' and pc == B+0x841b9ac:
            assert word == self.sites[pc][0] == 0xd53be0cc
            if not self.counters:
                self.required = dict(kind='architecture_input', pc=pc,
                                     name='cntvctss_el0', role='early trace timestamp')
                raise KeyError(self.required)
            value = self.counters.pop(0)
            self.counter_reads.append(dict(pc=hex(pc), value=hex(value),
                                           source='explicit software counter ABI; not native device time'))
            return value
        return super().operation(pc, word, pointer, modifier)


def build(q, kernel, artifacts):
    out = q/'typed-startup-log-runtime'; out.mkdir(exist_ok=True)
    raw, outer, image, fixups = v.image_binding(kernel)
    r77 = artifacts/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    lift = artifacts/'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
    pure = lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:',
        "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
    ns = dict(globals())
    exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n, ast.FunctionDef)],
                           type_ignores=[]), str(lift), 'exec'), ns)
    script = (r77/'build.py').read_text()
    loop = next(n for n in ast.walk(ast.parse(script)) if isinstance(n, ast.For)
                and isinstance(n.target, ast.Name) and n.target.id == 'i'
                and isinstance(n.iter, ast.Name) and n.iter.id == 'decoded')
    translator = textwrap.dedent(ast.get_source_segment(script, loop))
    functions, cases = [], []
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
    entries = [('kernel_startup_log', LOG), ('checked_strncpy', B+0x8126370),
               ('strnlen', B+0x7fc6820), ('memset', B+0x7fc0c80),
               ('strlcpy', B+0x8125fcc), ('strlen', B+0x7fc68c0),
               ('memcpy', B+0x7fc0a50), ('kernel_debug_early', EARLY)]
    for name, entry in entries:
        address, end = thread.function_bounds(raw, outer, entry)
        data = bytes(image.raw_byte(address+j) for j in range(end-address))
        function_end = end
        # LC_FUNCTION_STARTS includes the final alignment padding. Preserve its
        # extent in the receipt and translate only the actual memset body.
        if name == 'memset':
            while data.endswith(bytes(4)):
                data = data[:-4]
            end = address+len(data)
        ctx = dict(globals(), ns=ns, raw=data, off=0, va=address,
                   decoded=list(cs.disasm(data, address)), cases=[], words=[], unsupported=[], calls=set(), emitted=set())
        exec(compile(translator, __file__+':R77', 'exec'), ctx)
        assert not ctx['unsupported'], ctx['unsupported']
        cases += ctx['cases']
        functions.append(dict(name=name, entry=hex(address), end=hex(end),
                              next_function=hex(function_end), words=ctx['words']))
    constants = []
    def constant(address, data, role):
        constants.append(dict(address=hex(address), data=data.hex(), role=role))
    names, strings, table = [], [], bytearray()
    for index in range(17):
        field = B+0x79d2f98+index*8
        record = fixups.get(field)
        if record:
            assert not record['auth']
            target = record['target']; table += target.to_bytes(8, 'little')
            name = bytearray()
            for j in range(64):
                byte = image.raw_byte(target+j)
                if not byte: break
                name.append(byte)
            else: raise ValueError('unbounded startup subsystem name')
            # SIMD strlen issues aligned reads around the string; preserve the
            # actual neighboring read-only bytes rather than zero padding.
            low, high = target&~15, (target+len(name)+16)&~15
            constant(low, bytes(image.raw_byte(low+j) for j in range(high-low)), 'actual name and adjacent cstring bytes')
            names.append(dict(index=index, address=hex(target), text=name.decode('ascii')))
            strings.append((low, high))
        else:
            data = bytes(image.raw_byte(field+j) for j in range(8))
            assert data == bytes(8)
            table += data
    constant(B+0x79d2f98, bytes(table), 'actual unauthenticated names[] fixups')
    constant(B+0x7fc6800, bytes(image.raw_byte(B+0x7fc6800+j) for j in range(32)), 'actual SIMD strlen index/mask literal')
    cold = []
    for address, width, role in [(LOGGED, 4, 'kernel_startup_log.logged'),
                                 (DONE, 1, 'kd_early_done'), (INDEX, 4, 'kd_early_index')]:
        data = bytes(image.raw_byte(address+j) for j in range(width))
        assert data == bytes(width)
        cold.append(dict(address=hex(address), data=data.hex(), role=role))
    source = dict(kernel=str(kernel), functions=functions, constant_ranges=constants,
                  cold_first_log_declarations=cold, subsystem_names=names,
                  output_extents=[dict(address=hex(OVERFLOW), end=hex(OVERFLOW+1)),
                                  dict(address=hex(BUFFER), end=hex(BUFFER+256*64))],
                  first_log_lifecycle_required=True, native_counter_supplied=False,
                  public_sources=['osfmk/kern/startup.c:348-384', 'bsd/kern/kdebug.c:kernel_debug_early'])
    directory = out/'map'; directory.mkdir(exist_ok=True)
    for name in ('map.c', 'map.h'): (directory/name).write_bytes((r77/name).read_bytes())
    (directory/'lifted.inc').write_text('\n'.join(cases)+'\n')
    (directory/'source-receipt.json').write_text(json.dumps(dict(functions=functions), indent=2)+'\n')
    (out/'source.json').write_text(json.dumps(source, indent=2)+'\n')
    (out/'target.asm').write_text('\n'.join(' '.join(w) for f in functions for w in f['words'])+'\n')
    subprocess.run(['cc', '-shared', '-fPIC', '-O0', '-o', str(directory/'map.so'), str(directory/'map.c')], check=True)
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-o', str(out/'readable.so'), str(Path(__file__).with_suffix('.c'))], check=True)
    return out, source


def admit_cold_first_log(state, source, *, lifecycle):
    if lifecycle != 'COLD_STARTUP_BEFORE_FIRST_KERNEL_STARTUP_LOG':
        raise ValueError('first-log initializers require a cold-start lifecycle')
    for row in source['cold_first_log_declarations']:
        address, data = int(row['address'], 16), bytes.fromhex(row['data'])
        if any(address+j in state.memory for j in range(len(data))):
            raise ValueError('existing runtime field cannot be replaced: '+row['role'])
        state.memory.update((address+j, byte) for j, byte in enumerate(data))
    state.output_extents = tuple(state.output_extents)+tuple(
        (int(r['address'], 16), int(r['end'], 16)) for r in source['output_extents'])


ARCH = C.CFUNCTYPE(C.c_int, C.c_void_p, s.U, C.c_uint32, C.POINTER(s.U))
class Environment(C.Structure):
    _fields_ = [('ctx', C.c_void_p), ('read', s.READ), ('write', s.WRITE), ('arch', ARCH)]


def readable_early(state, arch, arguments, library, *, continuation=None):
    failures, exceptions = [], []
    def protect(fn, out=None):
        try:
            value = fn()
            if out is not None: out[0] = value
            return 1
        except s.NeedInput as exc: failures.append(exc.detail); return 0
        except KeyError:
            if arch.required: failures.append(arch.required); return 0
            raise
        except BaseException as exc: exceptions.append(exc); return 0
    @s.READ
    def read(ctx, pc, address, width, out): return protect(lambda:state.load(address, width, pc), out)
    @s.WRITE
    def write(ctx, pc, address, width, value): return protect(lambda:state.store(address, width, value, pc))
    @ARCH
    def architecture(ctx, pc, word, out): return protect(lambda:arch.operation(pc, word, 0, 0), out)
    env = Environment(None, read, write, architecture)
    lib = C.CDLL(str(library))
    args = (s.U*5)(*arguments)
    if continuation is None:
        method = lib.startup_early_trace
        method.argtypes = [C.POINTER(Environment), C.POINTER(s.U)]
        status = method(C.byref(env), args)
    else:
        method = lib.startup_log_after_counter
        method.argtypes = [C.POINTER(Environment), C.POINTER(s.U), s.U, s.U, C.c_uint32, s.U]
        status = method(C.byref(env), args, *continuation)
    if exceptions: raise exceptions[0]
    return dict(status=status, required=failures[0] if failures else None)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--q', required=True, type=Path)
    parser.add_argument('--kernel', default=v.DEFAULT_KERNEL, type=Path)
    args = parser.parse_args()
    artifacts = Path(__file__).resolve().parents[3]/'recovered-artifacts'
    out, source = build(args.q, args.kernel, artifacts)
    print(json.dumps(dict(status='BOUND', functions=len(source['functions']), output=str(out))))
