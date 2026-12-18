"""Target cold declarations for the independent XNU first topology row."""
import ctypes as C
import gzip
import json
from pathlib import Path

SOURCE=Path(__file__).resolve().parents[4]/'pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection/template'
ROWS=0xfffffe0007a64cf8
CORRECT=ROWS-4
Y=C.c_uint8
U=C.c_uint64
I=C.c_uint32


class Seed(C.Structure):
    _fields_=[('cpus',Y*(10*0x78)),('clusters',Y*(2*0x48)),('info',Y*0x70),('config_correct',Y)]


class First(C.Structure):
    _fields_=[('output',Seed)]+[(name,U) for name in ('subtree_bytes','missing','width')]+[
        (name,I) for name in ('visited','logical','physical','cluster','cluster_type',
                               'boot_cpu_selected','boot_cluster_selected','registration_pending')
    ]+[('status',C.c_int)]


def saved(name):
    with gzip.open(SOURCE/name,'rt') as source:
        return json.load(source)


def declarations(snapshot):
    # The two spans include all three consecutive topology arrays and
    # the separate configuration byte. No guest stack or command data.
    blocks={b['address']:bytes.fromhex(b['data']) for b in snapshot['blocks']
            if b['address'] in (ROWS,CORRECT)}
    if len(blocks[ROWS])!=1456 or len(blocks[CORRECT])!=1:
        raise ValueError('unexpected CPU declarations')
    return Seed.from_buffer_copy(blocks[ROWS]+blocks[CORRECT])


def cold_seed():
    raw=saved('raw-input.json.gz')
    if raw['template_edit'] is not None or raw['cmdline']:
        raise ValueError('expected unchanged template with default mask')
    return declarations(raw)
