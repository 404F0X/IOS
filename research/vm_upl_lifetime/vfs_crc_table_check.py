"""Run only the real nchinit CRC-table producer and independent scalar rule."""
from pathlib import Path
import argparse
import ctypes as C
import struct
import subprocess

import apfs_name_select_check as select
from apfs_name_select_check import B, KC, U, Bus, prior, source, compressed, save, memory
from vnode_pageout_bus_check import Read, Write, Action
from early_map_zone_check import section

HERE = Path(__file__).resolve().parent
ENTRY, STOP, TABLE = B + 0x818D464, B + 0x818D53C, B + 0xABEC3D8
QUEUE, SEED = B + 0xAB82970, B + 0x700ED80
OUTPUT = HERE.parents[3] / 'sptm-boot-region-transition-live/vfs-crc-table'
KERNEL = HERE.parents[2] / 'recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'


class State(C.Structure):
    _fields_ = [('x', U * 31), ('sp', U), ('pc', U), ('nzcv', U), ('q', U * 64)]


class Result(C.Structure):
    _fields_ = [(n, U) for n in 'stop missing width reads writes iterations items'.split()] + [
        ('status', C.c_uint), ('reached_boundary', C.c_uint)]


def fixture(k):
    blocks, declarations = [], []
    for address, width, role in [(TABLE, 1024, 'crc32tab BSS'), (QUEUE, 32, 'two TAILQ_HEAD BSS'),
                                  (SEED, 16, 'actual SIMD index seed')]:
        data, proof = section(k, address, width)
        if address != SEED:
            assert proof['zero_fill'] and data == bytes(width)
        else:
            assert struct.unpack('<4I', data) == (0, 1, 2, 3)
        blocks.append(dict(address=address, data=data.hex()))
        declarations.append(dict(address=address, bytes=width, role=role, source=proof, data=data.hex()))
    return dict(name='nchinit-actual-simd-crc-producer', entry=ENTRY, stop_pc=STOP, return_sentinel=STOP,
        registers=[0x66110000 + n for n in range(31)], sp=0x78000000,
        profile=1, architecture={}, initial_nzcv=0x90000000,
        initial_q=(b'\xCC' * 512).hex(), blocks=blocks, declarations=declarations,
        function_ABI=True, actual_main=False, architecture_inputs_required=[],
        provenance='New normal nchinit interior; MOV X8,0 and both queue heads execute before SIMD CRC loop. Initial table is original BSS, not a completed table.')


def original(case, words, decoded):
    # Existing raw oracle, with an explicit interior stop instead of a RET.
    target = prior.raw(case, words, decoded)
    target.update(function_ABI=True, actual_main=False, stop_before_hashinit=True)
    return target


def reference(case, library):
    cells, accesses, strict = memory(case['blocks']), [], []

    @Read
    def read(_, pc, address, width, out):
        if any(address + j not in cells for j in range(width)):
            strict.append([1, pc, address, width]); return 0
        data = bytes(cells[address + j] for j in range(width))
        out[0] = int.from_bytes(data, 'little')
        accesses.append(['r', pc, address, width, data.hex()]); return 1

    @Write
    def write(_, pc, address, width, value):
        if any(address + j not in cells for j in range(width)):
            strict.append([2, pc, address, width]); return 0
        data = value.to_bytes(width, 'little'); cells.update(enumerate(data, address))
        accesses.append(['w', pc, address, width, data.hex()]); return 1

    @Action
    def action(_, kind, pc, word, out):
        strict.append([3, pc, word, 0]); return 0

    lib = C.CDLL(str(library.resolve()))
    lib.vfs_crc_table_reference.argtypes = [C.POINTER(Bus), C.POINTER(State), C.POINTER(Result), C.POINTER(State)]
    initial, final, result = State(), State(), Result()
    initial.x[:] = case['registers']; initial.sp = case['sp']; initial.pc = case['entry']
    initial.nzcv = case['initial_nzcv'] >> 28
    initial.q[:] = struct.unpack('<64Q', bytes.fromhex(case['initial_q']))
    bus = Bus(None, read, read, write, action)
    lib.vfs_crc_table_reference(C.byref(bus), C.byref(initial), C.byref(result), C.byref(final))
    return dict(status=result.status, stop=result.stop, strict=strict, Device=[], architecture_events=[],
        result={n: getattr(result, n) for n, _ in Result._fields_}, accesses=accesses,
        frame=dict(x=list(final.x), sp=final.sp, pc=final.pc, nzcv=final.nzcv,
            q=b''.join(n.to_bytes(8, 'little') for n in final.q).hex()),
        blocks=[dict(address=row['address'], data=bytes(cells[row['address'] + j]
            for j in range(len(bytes.fromhex(row['data'])))).hex()) for row in case['blocks']],
        function_ABI=True, actual_main=False, stop_before_hashinit=True)


def scalar_table():
    values = []
    for index in range(256):
        remainder = index << 24
        for _ in range(8):
            remainder = ((remainder << 1) ^ (0x04C11DB7 if remainder & 0x80000000 else 0)) & 0xFFFFFFFF
        values.append(remainder)
    return values


def compare(target, own):
    def beats(rows):
        return [[op, pc, a + j, min(8, n - j), data[2*j:2*(j+min(8,n-j))]]
            for op, pc, a, n, data in rows for j in range(0, n, 8)]
    assert beats(target['accesses']) == beats(own['accesses'])
    assert target['frame'] == own['frame']
    assert target['blocks'] == own['blocks']
    assert not target['status'] and not own['status'] and not target['strict'] and not own['strict']
    assert target['stop'] == own['stop'] == STOP
    assert not target['Device'] and not own['Device'] and not target['architecture_events'] and not own['architecture_events']
    values = scalar_table()
    for data in (target, own):
        cells = memory(data['blocks'])
        actual = struct.unpack('<256I', bytes(cells[TABLE + j] for j in range(1024)))
        assert list(actual) == values
        writes = [row for row in data['accesses'] if row[0] == 'w' and TABLE <= row[2] < TABLE + 1024]
        assert b''.join(bytes.fromhex(row[4]) for row in writes) == struct.pack('<256I', *values)
    assert own['result']['iterations'] == 64 and own['result']['items'] == 256
    assert own['result']['reached_boundary']
    return dict(status='PASS_REAL_NCHINIT_CRC_TABLE', new_original_words=target['instructions'],
        ordered_normalized_accesses=len(beats(target['accesses'])), entries=256, table_bytes=1024,
        SIMD_iterations=64, original_and_C_whole_CPU_RAM_equal=True,
        all_entries_equal_public_scalar_formula=True, original_and_C_ordered_accesses_equal=True,
        table=hex(TABLE), entry=hex(ENTRY), stop=hex(STOP),
        source='xnu-10063.141.1/bsd/vfs/vfs_cache.c:2990..3015,3034',
        old_scopes_reexecuted=0, function_ABI=True, actual_main=False)


def run(kernel=KERNEL, output=OUTPUT):
    output = Path(output); output.mkdir(parents=True, exist_ok=True)
    k = KC(Path(kernel))
    words, decoded = source(k, output, [(0x818D464, 0x818D53C)])
    case = fixture(k); compressed(output / 'input.json.gz', case)
    target_path = output / 'target.json.gz'
    target = original(case, words, decoded)
    compressed(target_path, target)
    library = output / 'reference.so'
    build = subprocess.run(['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
        str(HERE / 'vfs_crc_table.c'), '-o', str(library)], capture_output=True, text=True)
    (output / 'build.log').write_text(build.stdout + build.stderr)
    assert not build.returncode, build.stderr
    own = reference(case, library); compressed(output / 'C.json.gz', own)
    report = compare(target, own); save(output / 'checks.json', report)
    print(report, flush=True)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, default=KERNEL)
    parser.add_argument('--output', type=Path, default=OUTPUT)
    args = parser.parse_args(); run(args.kernel, args.output)
