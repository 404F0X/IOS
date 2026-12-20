"""Cold PE declarations and the ordinary AP platform/CPU publication results."""
import ctypes as C
import json
from monitor_cpu_first import SOURCE,saved,U,I,Y


class Globals(C.Structure):
    _fields_=[('mode',Y*4),('platform',Y*0xb0),('dt',Y*0x1c)]


class Seed(C.Structure):
    _fields_=[('cold',Globals),('pixels',Y*32),('lengths',Y*32),
              ('guard',Y*8),('path',Y*6),('name',Y*5),('cpu',Y*0x430),('literal',Y*16)]


class Platform(C.Structure):
    _fields_=[('globals',Globals)]+[(name,U) for name in (
        'boot','tree','capacity','serialized','cpus','cpus_end','tree_reads','tree_bytes',
        'highest_tree_end','stop','missing','width')]+[
        (name,I) for name in ('stage','pe_events','lookup_events','extent_events')]+[
            ('status',C.c_int),('frame',Y*0x80),('boot_cpu',Y*0x430)]

    def summary(self):
        result=dict(status=self.status,stage=self.stage,serialized=self.serialized,
                    pe_events=self.pe_events,lookup_events=self.lookup_events,
                    extent_events=self.extent_events,tree_reads=self.tree_reads,
                    highest_tree_end=self.highest_tree_end)
        if self.status:
            result.update(stop=hex(self.stop),missing_width=self.width)
        else:
            result.update(capacity=self.capacity,cpus_offset=self.cpus-self.tree,
                          subtree_bytes=self.cpus_end-self.cpus)
        return result


class Revision(C.Structure):
    _fields_=[(name,U) for name in ('search_cursor','arm_io','tpidr_el0','tpidrro_el0')]+[
        ('info',Y*0x70),('missing',U),('width',U),('revision',I),('status',C.c_int)]

    def summary(self,root):
        if self.status:
            return dict(status=self.status,missing_width=self.width)
        return dict(status=0,revision=self.revision,search_cursor_offset=self.search_cursor-root,
                    arm_io_offset=self.arm_io-root if self.arm_io else None,
                    boot_cpu_load_pending=True,thread_registers_written=False)


class IdentitySeed(C.Structure):
    _fields_=[('soc',Y*64),('clock',Y*200),('keys',Y*0x63)]


class ClockSource(C.Structure):
    _fields_=[(key,U) for key in ('arm_io','last_running_cpu','running_cpus','last_running_reg')]


class Timing(C.Structure):
    _fields_=[('clock',ClockSource),('stop',U),('missing',U),('width',U),
              ('status',I),('returned',I),('required_property',I)]


class Chosen(C.Structure):
    _fields_=[('debug',Y*4),('firmware',Y*128),('chip_id',Y*8),('memory_id',Y*4),
              ('node',U),('events',U),('written',I)]


class Configuration(C.Structure):
    _fields_=[('restored',U*8),('sp',U),('events',U),('mask',Y*4),('factor',Y*4)]+[
        (key,I) for key in ('parsed','found','root_lookup','fpga','returned')]


class Library(C.Structure):
    _fields_=[('data',Y*0x90),('written',Y*0x90),('events',U),('source',U),('published',I)]


class Identity(C.Structure):
    _fields_=[('timing',Timing),('soc',Y*64),('clock',Y*200),('names',Y*48),('cursor',Y*8),
              ('tree_size',U),('stop',U),('missing',U),('width',U),('name_events',U),
              ('stage',I),('written',I),('status',C.c_int),('chosen',Chosen),('config',Configuration),
              ('library',Library)]

    def summary(self):
        result=dict(status=self.status,tree_bytes=self.tree_size,clock_returned=bool(self.timing.returned),
                    name_events=self.name_events,stage=self.stage)
        if self.timing.required_property:
            result['required_property']={1:'arm-io/device_type',2:'arm-io/ranges'}[self.timing.required_property]
        if self.stop: result['stop']=hex(self.stop)
        if self.width: result['missing_width']=self.width
        if self.timing.returned:
            def value(offset):
                return int.from_bytes(self.clock[offset:offset+8],'little')
            result.update(running_cpu_nodes=self.timing.clock.running_cpus,
                          clock_fields_hz=dict(bus=value(0),cpu=value(8),dec=value(16),timebase=value(0x48)))
        if self.written&1: result['target']=bytes(self.names[:16]).split(b'\0')[0].decode('ascii','replace')
        if self.written&2: result['model']=bytes(self.names[16:]).split(b'\0')[0].decode('ascii','replace')
        if self.stage>=7:
            fields=('debug-enabled','firmware-version','unique-chip-id','dram-vendor-id')
            result['chosen']=dict(found=bool(self.chosen.node),events=self.chosen.events,
                written=[key for i,key in enumerate(fields) if self.chosen.written&(1<<i)])
        if self.stage>=8:
            c=self.config
            result['configuration']=dict(arguments_parsed=c.parsed,arguments_found=c.found.bit_count(),
                root_lookup=bool(c.root_lookup),target_is_fpga=bool(c.fpga),
                mask=int.from_bytes(c.mask,'little'),cpu_factor=int.from_bytes(c.factor,'little'),
                outer_events=c.events,returned_to_arm_init=bool(c.returned))
        if self.stage==9:
            result['libsptm']=dict(published=bool(self.library.published),
                bytes_written=sum(self.library.written),events=self.library.events,
                source_from_restored_x20=self.library.source==self.config.restored[4]+0xd0)
        return result


Observe=C.CFUNCTYPE(None,C.c_void_p,I,I,U,U,I,U)
BASE=0xfffffe0000000000
GLOBALS=((0x7ad54b8,4),(0x7ad54c8,0xb0),(0x7ad53d8,0x1c))


def _declarations(inputs):
    blocks=[(row['address']-BASE,bytes.fromhex(row['data']))
            for row in saved('raw-input.json.gz')['blocks']]
    def span(a,n):
        data,=[v[a-start:a-start+n] for start,v in blocks if start<=a and a+n<=start+len(v)]
        return data
    return b''.join(span(a,n) for a,n in inputs)


def cold_platform():
    # These are immutable KC inputs and *pre*-initialization storage only.
    # The live COPY, DT, helper scratch and all PE outputs stay separate.
    inputs=GLOBALS+((0x70afb00,32),(0x7fc6800,32),(0xab4d000,8),(0x70af9b1,6),(0x70afc9f,5))
    rows=json.loads((SOURCE.parents[3]/'cold-windows.json').read_text())['declarations']
    cold={int(row['address'],16)-BASE:bytes.fromhex(row['data']) for row in rows
          if int(row['address'],16)-BASE in (0xab4c630,0x700e7f0)}
    cpu,literal=cold[0xab4c630],cold[0x700e7f0]
    if (len(cpu),len(literal))!=(0x430,16): raise ValueError('unexpected BootCpuData declarations')
    return Seed.from_buffer_copy(_declarations(inputs)+cpu+literal)


def cold_identity():
    # Only two cold storage spans from this earlier clock study. Its edited
    # CPU state, boot arguments, tree and execution outputs are never used.
    raw=saved('../pe-clock/input.json.gz')['clock_declarations']
    blocks={b['address']-BASE:bytes.fromhex(b['data']) for b in raw
            if b['address']-BASE in (0xabf8468,0xaba45a0)}
    soc,clock=blocks[0xabf8468],blocks[0xaba45a0]
    if (len(soc),len(clock))!=(64,200): raise ValueError('unexpected PE clock declarations')
    keys=_declarations(((0x70afb1d,0x63),))
    return IdentitySeed.from_buffer_copy(b'\xcc'*8+soc[8:]+clock+keys)
