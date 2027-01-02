"""Explicit target image/source and output roots, bounded to this increment."""
import argparse
import bisect
from pathlib import Path
import resource
import struct

R = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument('--artifact-root', required=True, type=Path)
parser.add_argument('--run-root', required=True, type=Path)
args = parser.parse_args()
P = args.artifact_root.resolve(); OUT = args.run_root.resolve(); OUT.mkdir(parents=True, exist_ok=True)
resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024**2,) * 2)
B = 0xfffffe0000000000
T = P / 'vm-vfs-upl/evidence/target'
raw = (T / 'kernelcache.macho').read_bytes()
segments = []; pos = 0x8020
for _ in range(struct.unpack_from('<I', raw, 0x8010)[0]):
    cmd, size = struct.unpack_from('<II', raw, pos)
    if cmd == 0x19:
        segments.append(struct.unpack_from('<16sQQQQ', raw, pos + 8))
    if cmd == 0x26:
        fs = struct.unpack_from('<II', raw, pos + 8)
    pos += size
cur = next(s[1] for s in segments if s[3] == 0x8000)
starts = []; value = shift = 0
for byte in raw[fs[0]:sum(fs)]:
    value |= (byte & 127) << shift
    if byte & 128:
        shift += 7; continue
    if not value:
        break
    cur += value; starts.append(cur); value = shift = 0


def bounds(pc):
    index = bisect.bisect_right(starts, pc)
    return starts[index - 1], starts[index]


def read(va, size):
    segment = next(s for s in segments if s[1] <= va and va + size <= s[1] + s[4])
    return raw[segment[3] + va - segment[1]:segment[3] + va - segment[1] + size]
