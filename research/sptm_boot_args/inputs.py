"""Explicit SPTM image and output roots; no runtime object defaults."""
import argparse
from pathlib import Path
import resource
import struct

R = Path(__file__).resolve().parent
B = 0xfffffff027000000
parser = argparse.ArgumentParser()
parser.add_argument('--artifact-root', required=True, type=Path)
parser.add_argument('--run-root', required=True, type=Path)
args = parser.parse_args()
P = args.artifact_root.resolve()
OUT = args.run_root.resolve()
OUT.mkdir(parents=True, exist_ok=True)
resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024**2,) * 2)
payload = P / 'firmware/sptm.t8132.release.im4p.payload'
raw = payload.read_bytes()
segments = []
o = 32
for _ in range(struct.unpack_from('<I', raw, 16)[0]):
    cmd, size = struct.unpack_from('<II', raw, o)
    if cmd == 0x19:
        name, va, vs, off, fs = struct.unpack_from('<16sQQQQ', raw, o + 8)
        segments.append((name.rstrip(b'\0').decode(), va, vs, off, fs))
    o += size


def read(va, size):
    for name, base, vs, off, fs in segments:
        if base <= va and va + size <= base + fs:
            return raw[off + va - base:off + va - base + size]
    raise KeyError(('not_file_backed', hex(va), size))


def cstring(off):
    return read(B + off, 128).split(b'\0', 1)[0].decode()
