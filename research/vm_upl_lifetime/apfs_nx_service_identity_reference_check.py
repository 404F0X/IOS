"""Read the saved IOMedia criteria and empty class lookup without replay."""
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
LIVE = HERE.parents[3] / 'sptm-boot-region-transition-live'
BASE = 0xfffffe0000000000
DIRECTORY = BASE + 0xabf75b8
NOTIFICATION = BASE + 0xabf7c78
NEED_NOTIFICATION, NEED_RESOURCES, NEED_CLASS_LOCK, NEED_DIRECTORY, NEED_COMPAT, EMPTY_MISS = range(1, 7)
READ = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint64, C.c_void_p, C.c_size_t)


class ServiceIdentity(C.Structure):
    _fields_ = [
        ('device_major', C.c_uint32),
        ('device_minor', C.c_uint32),
        ('criteria_major', C.c_uint32),
        ('criteria_minor', C.c_uint32),
        ('same_device', C.c_uint32),
        ('stage', C.c_uint32),
        ('class_count', C.c_uint32),
        ('class_capacity', C.c_uint32),
        ('provider', C.c_uint64),
        ('property_table', C.c_uint64),
        ('class_table', C.c_uint64),
        ('service', C.c_uint64),
        ('eligibility_errno', C.c_int32),
    ]


def bind(lib):
    lib.apfs_nx_service_pack_device.argtypes = [C.c_uint32, C.c_uint32, C.POINTER(C.c_uint32)]
    lib.apfs_nx_service_pack_device.restype = C.c_int
    lib.apfs_nx_service_same_device.argtypes = [C.c_uint32, C.c_uint32, C.c_uint32]
    lib.apfs_nx_service_same_device.restype = C.c_int
    lib.apfs_nx_service_identity_reference.argtypes = [
        C.c_uint32, C.c_uint64, C.c_uint32, C.c_uint32, READ, C.c_void_p, C.POINTER(ServiceIdentity),
    ]
    lib.apfs_nx_service_identity_reference.restype = C.c_int
    lib.apfs_nx_service_registry_reference.argtypes = [READ, C.c_void_p, C.POINTER(ServiceIdentity)]
    lib.apfs_nx_service_registry_reference.restype = C.c_int


def device_number(lib, identity):
    """Normalize the 32 dev_t bits or a (major, minor) pair."""
    if isinstance(identity, int):
        if not -(1 << 31) <= identity <= 0xffffffff:
            raise ValueError('dev_t must be a 32-bit encoded device number')
        return identity & 0xffffffff
    major, minor = identity
    output = C.c_uint32()
    if not (0 <= major <= 0xff and 0 <= minor <= 0xffffff):
        raise ValueError('device major/minor must fit in 8 and 24 bits')
    if not lib.apfs_nx_service_pack_device(major, minor, C.byref(output)):
        raise ValueError('invalid device major/minor')
    return output.value


def same_device(lib, left, right):
    """Compare two device identities, each an encoded dev_t or a pair."""
    left_number = device_number(lib, left)
    right_number = device_number(lib, right)
    return bool(lib.apfs_nx_service_same_device(left_number, right_number >> 24,
                                                right_number & 0xffffff))


def load(path):
    with gzip.open(path, 'rt') as handle:
        return json.load(handle)


def memory(frame):
    return {
        block['address'] + offset: byte
        for block in frame['blocks']
        for offset, byte in enumerate(bytes.fromhex(block['data']))
    }


def value(state, address, length=8):
    return int.from_bytes(bytes(state[address + i] for i in range(length)), 'little')


def reader(state):
    missing = []

    @READ
    def read(_context, address, dest, length):
        try:
            data = bytes(state[address + i] for i in range(length))
        except KeyError:
            missing.append((address, length))
            return 0
        C.memmove(dest, data, length)
        return 1

    return read, missing


def identify(lib, state, device, criteria, match_state, options):
    out = ServiceIdentity()
    read, missing = reader(state)
    okay = lib.apfs_nx_service_identity_reference(device, criteria, match_state,
                                                   options, read, None, C.byref(out))
    assert okay, (hex(criteria), hex(device), missing)
    return out, missing


def check_matching_chain(lib, live, writable, actor, device):
    profile = f'w{writable}'
    actor_file = f'{actor}.json.gz'
    def frame(scope, name=actor_file):
        return load(live / f'apfs-{scope}' / profile / name)

    first = frame('service-dictionary')
    criteria = first['registers'][0]
    assert first['entry'] == BASE + 0xa71d8c0 and first['registers'][24] == device
    acquired = frame('service-lookup', f'acquire/slice-00/{actor_file}')
    assert acquired['stop'] == BASE + 0x8610550 and acquired['frame']['x'][0] == criteria
    match_state, options = acquired['frame']['x'][1:3]
    assert (match_state, options) == (4, 1)

    stages = (
        ('service-device', actor_file, 0x861ed24, NEED_NOTIFICATION, 0xabf7c78),
        ('service-lookup', actor_file, 0x86105bc, NEED_RESOURCES, 0xaba3d20),
        ('service-instances', actor_file, 0x857f614, NEED_CLASS_LOCK, 0xaba1668),
        ('class-locks', actor_file, 0x857f634, NEED_DIRECTORY, 0xabf75b8),
        ('class-directory', f'created-{actor_file}', 0x857f634, NEED_COMPAT, 0xaba2448),
        ('service-miss', f'lookup/slice-00/{actor}-input.json.gz', 0x8610740, EMPTY_MISS, None),
    )
    for scope, name, pc, stage, undeclared in stages:
        reference = frame(scope, name)
        assert reference['entry'] == BASE + pc
        state = memory(reference)
        out, missing = identify(lib, state, device, criteria, match_state, options)
        assert out.stage == stage, (scope, out.stage, stage)
        assert missing == ([] if undeclared is None else [(BASE + undeclared, 8)])
        assert out.same_device and (out.device_major, out.device_minor) == (
            out.criteria_major, out.criteria_minor)
        assert same_device(lib, device, (out.criteria_major, out.criteria_minor))
        if stage in (NEED_COMPAT, EMPTY_MISS):
            assert out.class_count == 0 and out.class_capacity == 48
            assert out.class_table == value(state, DIRECTORY)

    done = frame('class-directory')
    assert done['entry'] == BASE + 0x8610700
    assert value(memory(done), done['sp'] + 0x10) == 0
    result = frame('service-miss', f'no-service-{actor_file}')
    assert result['entry'] == BASE + 0xa71da3c and result['registers'][0] == out.service == 0
    settled = memory(result)
    notification = value(settled, NOTIFICATION)
    assert not any(value(settled, notification + off, size)
                   for off, size in ((8, 8), (0x18, 8), (0x20, 4)))
    print(f'{profile}/{actor} criteria=IOMedia {out.criteria_major}/{out.criteria_minor} '
          f'class_directory={out.class_count}/{out.class_capacity} service={out.service}', flush=True)
    return out


def vfs_device(live, profile, actor):
    root = live / 'apfs-nx-volume-unwind' / profile
    start = load(root / f'device-{actor}.json.gz')
    assert start['entry'] == BASE + 0xa71d880
    state = memory(start)
    vnode = start['registers'][22]
    assert value(state, vnode + 0x70, 2) == 3
    specinfo = value(state, vnode + 0x78)
    device = value(state, specinfo + 0x18, 4)
    assert start['registers'][:4] == [device, 0, 0, 0]
    return root, state, device


def check_vfs_result(lib, root, state, device, actor, criteria):
    assert same_device(lib, device, (criteria.criteria_major, criteria.criteria_minor))
    read, missing = reader(state)
    assert lib.apfs_nx_service_registry_reference(read, None, C.byref(criteria)) and not missing
    assert criteria.stage == EMPTY_MISS and criteria.class_count == 0 and criteria.class_capacity == 48
    assert criteria.class_table == value(state, DIRECTORY)
    matched = load(root / f'lookup-{actor}.json.gz')
    rejected = load(root / f'rejected-{actor}.json.gz')
    assert matched['entry'] == BASE + 0xa72e210 and matched['registers'][0] == criteria.service == 0
    assert rejected['entry'] == BASE + 0xa7815a0 and rejected['registers'][0] == criteria.eligibility_errno == 1
    print(f'{root.name}/{actor} dev_t=0x{device:08x} service={criteria.service} '
          f'eligibility_errno={criteria.eligibility_errno}', flush=True)


def run(live, input_identity=None):
    with TemporaryDirectory(prefix='apfs-service-identity-') as tmp:
        binary = Path(tmp) / 'reference.so'
        subprocess.run([
            'gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
            str(HERE / 'apfs_nx_service_identity_reference.c'), '-o', str(binary),
        ], check=True)
        lib = C.CDLL(str(binary))
        bind(lib)
        for actor in ('target', 'C'):
            vfs_cases = [vfs_device(live, name, actor) for name in ('vm', '8g')]
            device = vfs_cases[0][-1]
            assert all(same_device(lib, device, case[-1]) for case in vfs_cases)
            w0 = check_matching_chain(lib, live, 0, actor, device)
            w1 = check_matching_chain(lib, live, 1, actor, device)
            assert (w0.criteria_major, w0.criteria_minor) == (w1.criteria_major, w1.criteria_minor)
            for root, state, vfs_number in vfs_cases:
                check_vfs_result(lib, root, state, vfs_number, actor, w0)
        if input_identity is not None:
            supplied = device_number(lib, input_identity)
            print(f'input=0x{supplied:08x} recorded=0x{device:08x} '
                  f'same_device={same_device(lib, input_identity, device)}', flush=True)
    print('PASS_APFS_NX_SERVICE_IDENTITY_REFERENCE', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', type=Path, default=LIVE)
    identity = parser.add_mutually_exclusive_group()
    identity.add_argument('--dev-t', type=lambda raw: int(raw, 0))
    identity.add_argument('--major-minor', type=lambda raw: int(raw, 0), nargs=2,
                          metavar=('MAJOR', 'MINOR'))
    args = parser.parse_args()
    run(args.live, args.dev_t if args.dev_t is not None else args.major_minor)
