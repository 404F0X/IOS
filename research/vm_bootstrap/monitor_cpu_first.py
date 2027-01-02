"""Target cold declarations and results for independent XNU topology rows."""
import ctypes as C
import gzip
import json
import struct
from pathlib import Path

SOURCE=Path(__file__).resolve().parents[4]/'pmap-bootstrap-defaults/phystokv/zero/thread/cpu-entries/linear/cpu-selection/template'
ROWS=0xfffffe0007a64cf8
CORRECT=ROWS-4
Y=C.c_uint8
U=C.c_uint64
I=C.c_uint32


class Seed(C.Structure):
    _fields_=[('cpus',Y*(10*0x78)),('clusters',Y*(2*0x48)),('info',Y*0x70),('config_correct',Y)]


class Arguments(C.Structure):
    _fields_=[('mask',U),('limit',I),('command_bytes',I),('limit_present',I),('mask_present',I)]


class First(C.Structure):
    _fields_=[('output',Seed)]+[(name,U) for name in ('subtree_bytes','missing','width')]+[
        (name,I) for name in ('visited','logical','physical','cluster','cluster_type',
                               'boot_cpu_selected','boot_cluster_selected','registration_pending')
    ]+[('status',C.c_int),('arguments',Arguments)]


class Cursor(C.Structure):
    _fields_=[('cursor',U),('mask',U),('physical_to_logical',C.c_int64*2),
              ('maximum_aff0',C.c_int64*2),('children',I),('visited',I),('initialized',I),('done',I),
              ('cpu_limit',I)]


class Rows(C.Structure):
    _fields_=[('output',Seed),('offsets',Y*16),('cursor',Cursor),
              ('affine_slots',I),('status',C.c_int)]

    def summary(self):
        state=dict(status=self.status,visited=self.cursor.visited,
                   registration_calls=0,registration_returns=0,ordinary_row_abis=True)
        if self.status:
            return state
        s=self.output
        count,_,clusters=struct.unpack_from('<3I',s.info,4)
        boot,boot_cluster=struct.unpack_from('<QQ',s.info,0x28)
        state.update(produced=count,cluster_count=clusters,affine_slots=self.affine_slots,
                     cluster_offsets=list(struct.unpack('<2q',self.offsets)),
                     physical_ids=[struct.unpack_from('<I',s.cpus,i*0x78+4)[0] for i in range(count)],
                     cluster_cpu_counts=[struct.unpack_from('<I',s.clusters,i*0x48+8)[0]
                                         for i in range(clusters)],
                     boot_cpu_selected=bool(boot),boot_cluster_selected=bool(boot_cluster))
        return state


RowObserve=C.CFUNCTYPE(None,C.c_void_p,C.POINTER(Seed),C.POINTER(Cursor))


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
