"""Pinned original m1n1 DART translation with explicit physical inputs.

DT supplies identities and MMIO physical ranges, never register values or page
tables. Checkpoints retain the original translator cache and a read-only method
request; resumption re-enters that method, not a saved Python call stack.
"""
from __future__ import annotations
import ast
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import struct
import sys
import types

PIN = '1c6e5d8914628250709350418546f6bdc426f8cd'
HASHES = {
    'utils.py': 'ad0a09d8c0e86dd930f7550d3ad5e930129296c98ffc2f58df2506a421154ad6',
    'malloc.py': 'eff6a78c366e69e194f062bf3337cf85aafd84278f6ed62d75fa4de142aff938',
    'hw/dart.py': 'd51768968733400fa6cb03b5be387372ed1ee88a3f3003acdadf0e025f6c034d',
    'hw/dart8110.py': 'a60d144fa9fcefeaa3815f6043efbe51211d1e2095e2bd2de29bc01ea85c329e',
    'hw/dart8020.py': '128a7d4898244db775009e075c5e8e619f6d60bd09c41eeb02631d38b59e913b',
}
PAGE_SIZE = 0x4000
RESEARCH = Path(__file__).resolve().parents[1]
_MODULES = {}


class NeedInput(Exception):
    def __init__(self, kind, **fields):
        self.state = dict(kind=kind, **fields)
        super().__init__(json.dumps(self.state))


def uint(value, bits, name):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(name+' must be an unsigned '+str(bits)+'-bit integer')
    return value


class OriginalSource:
    """Load whole unchanged modules under an isolated relative-import package."""
    def __init__(self, root):
        self.root = Path(root)
        directory = self.root/'proxyclient/m1n1'
        for relative, expected in HASHES.items():
            if hashlib.sha256((directory/relative).read_bytes()).hexdigest() != expected:
                raise ValueError('different pinned original source: '+relative)
        key = str(directory.resolve())
        if key not in _MODULES:
            package_name = '_community_dart_'+PIN+'_'+str(len(_MODULES))
            for name, path in ((package_name, directory), (package_name+'.hw', directory/'hw')):
                package = types.ModuleType(name)
                package.__path__, package.__package__ = [str(path)], name
                sys.modules[name] = package
            loaded = {}
            for relative in HASHES:
                name = package_name+'.'+relative[:-3].replace('/', '.')
                spec = importlib.util.spec_from_file_location(name, directory/relative)
                module = importlib.util.module_from_spec(spec)
                sys.modules[name] = module
                # dart.py imports the other two original hardware modules.
                if relative == 'hw/dart.py':
                    continue
                spec.loader.exec_module(module)
                loaded[relative] = module
            module = sys.modules[package_name+'.hw.dart']
            module.__spec__.loader.exec_module(module)
            loaded['hw/dart.py'] = module
            _MODULES[key] = loaded
        self.modules = _MODULES[key]
        self.api = self.modules['hw/dart.py']
        self.hw = self.modules['hw/dart8110.py']
        self.receipt = dict(project='AsahiLinux/m1n1', commit=PIN,
            root=str(self.root), files={'proxyclient/m1n1/'+k:v for k,v in HASHES.items()},
            SPDX='GPL-2.0-or-later', execution='whole unchanged original modules',
            functions={name:dict(file=inspect.getsourcefile(function),
                first_line=inspect.getsourcelines(function)[1]) for name,function in (
                ('DART.__init__', self.api.DART.__init__),
                ('DART.iotranslate', self.api.DART.iotranslate),
                ('DART.ioread', self.api.DART.ioread),
                ('DART8110.__init__', self.hw.DART8110.__init__),
                ('DART8110.iotranslate', self.hw.DART8110.iotranslate),
                ('DART8110.get_pt', self.hw.DART8110.get_pt))})


def target_binding(device_tree, *, mapper_index=0, instance=0):
    """Reuse the established raw-DT parser; do not import a target runtime."""
    path = RESEARCH/'sptm_startup_memory/device_tree.py'
    definition = next(n for n in ast.parse(path.read_text()).body
        if isinstance(n, ast.FunctionDef) and n.name == 'project_template')
    namespace = {'struct': struct}
    exec(compile(ast.Module(body=[definition], type_ignores=[]), str(path), 'exec'), namespace)
    raw = Path(device_tree).read_bytes()
    _, changes, nodes = namespace['project_template'](raw)
    ane_path = '/device-tree/arm-io/ane'
    ane = nodes[ane_path]
    if ane['compatible'] != b'ane,t8132exclave\0':
        raise ValueError('T8132 ANE DT identity required')
    parents = struct.unpack('<'+'I'*(len(ane['iommu-parent'])//4), ane['iommu-parent'])
    if type(mapper_index) is not int or not 0 <= mapper_index < len(parents):
        raise ValueError('ANE iommu-parent index')
    matches = [name for name, props in nodes.items()
               if props.get('AAPL,phandle') == struct.pack('<I', parents[mapper_index])]
    if len(matches) != 1:
        raise ValueError('unique mapper phandle required')
    mapper_path = matches[0]
    dart_path = mapper_path.rsplit('/', 1)[0]
    mapper, dart = nodes[mapper_path], nodes[dart_path]
    if dart['compatible'] != b'dart,t8110\0' or dart['page-size'] != struct.pack('<I', PAGE_SIZE):
        raise ValueError('original DART8110 16KiB translation is incompatible with target DT')
    instances = []
    if len(dart['instance']) % 16:
        raise ValueError('unknown DART instance tuple')
    for n in range(0, len(dart['instance']), 16):
        entry = dart['instance'][n:n+16]
        instances.append(dict(register_index=n//16,
            kind=int.from_bytes(entry[:4], 'little').to_bytes(4, 'big').decode(),
            instance=struct.unpack_from('<I', entry, 4)[0],
            name=entry[8:].rstrip(b'\0').decode()))
    choices = [row for row in instances if row['kind'] == 'DART' and row['instance'] == instance]
    if len(choices) != 1:
        raise ValueError('select an actual DART instance, not DAPF')
    selected = choices[0]
    buses = nodes['/device-tree/arm-io']['ranges']
    ranges = [struct.unpack_from('<QQQ', buses, n) for n in range(0, len(buses), 24)]
    resources = []
    for n in range(0, len(dart['reg']), 16):
        child, size = struct.unpack_from('<QQ', dart['reg'], n)
        route = [row for row in ranges if row[0] <= child and child+size <= row[0]+row[2]]
        if len(route) != 1:
            raise ValueError('unique physical arm-io translation required')
        address, parent, span = route[0]
        resources.append(dict(index=n//16, child_address=hex(child), size=hex(size),
            physical_address=hex(parent+child-address),
            arm_io_range=[hex(address), hex(parent), hex(span)]))
    resource = resources[selected['register_index']]
    return dict(schema=1, source=str(device_tree), source_kind='archived 21G101 j717ap DT; not live registers',
        DT_sha256=hashlib.sha256(raw).hexdigest(), length_flag_projection_count=len(changes),
        ane_node=ane_path, ane_compatible='ane,t8132exclave', ane_type=int.from_bytes(ane['ane-type'], 'little'),
        mapper_index=mapper_index, iommu_parent_phandle=hex(parents[mapper_index]),
        mapper_node=mapper_path, stream=int.from_bytes(mapper['reg'], 'little'),
        dart_node=dart_path, compatible='dart,t8110', page_size=PAGE_SIZE,
        sid_count=int.from_bytes(dart['sid-count'], 'little'),
        declared_sids=list(struct.unpack('<'+'I'*(len(dart['sid'])//4), dart['sid'])),
        exclave_sids=list(struct.unpack('<'+'I'*(len(dart['exclave-sid'])//4), dart['exclave-sid'])),
        dart_options=hex(int.from_bytes(dart['dart-options'], 'little')),
        vm_base=hex(int.from_bytes(dart['vm-base'], 'little')),
        vm_size=hex(int.from_bytes(dart['vm-size'], 'little')),
        instances=instances, resources=resources, selected_instance=selected,
        register_physical_base=resource['physical_address'], register_size=resource['size'],
        raw_properties={k:dart[k].hex() for k in ('compatible','reg','instance','page-size','sid-count','sid',
            'exclave-sid','vm-base','vm-size','dart-options')},
        differences=['DT aperture exceeds original 36-bit mode; runtime TCR/address-domain semantics require binding, not inference',
            'PARAMS, ENABLE_STREAMS, TCR, TTBR and all physical table/data bytes remain caller inputs'])


class PhysicalInputs:
    def __init__(self, binding):
        self.binding, self.registers, self.memory, self.origins, self.events = binding, {}, {}, {}, []

    def supply_register(self, address, value, *, origin):
        uint(address, 64, 'register physical address')
        uint(value, 32, 'register value')
        base = int(self.binding['register_physical_base'], 16)
        if not origin or address % 4 or not base <= address <= base+int(self.binding['register_size'],16)-4:
            raise ValueError('aligned register physical address and provenance required')
        self.registers[address] = dict(value=value, origin=origin)

    def supply_physical(self, address, data, *, origin, replace=False):
        uint(address, 64, 'physical address')
        data = bytes(data)
        if not origin or address+len(data) > 1 << 64:
            raise ValueError('physical data provenance/range')
        for n, value in enumerate(data):
            if address+n in self.memory and self.memory[address+n] != value and not replace:
                raise ValueError('explicit replace required for changed physical input')
        for n, value in enumerate(data):
            self.memory[address+n], self.origins[address+n] = value, origin

    def read(self, address, *, width):
        if width != 32:
            raise ValueError('original DART8110 requires 32-bit register reads')
        if address not in self.registers:
            need = dict(kind='register', physical_address=hex(address), bytes=4, width_bits=32)
            self.events.append(dict(operation='need', **need))
            raise NeedInput(**need)
        entry = self.registers[address]
        self.events.append(dict(operation='register_read', physical_address=hex(address), bytes=4, **entry))
        return entry['value']

    def write(self, *args, **kwargs):
        raise RuntimeError('translation adapter has no register-write capability')

    def readmem(self, address, size):
        absent = next((address+n for n in range(size) if address+n not in self.memory), None)
        if absent is not None:
            need = dict(kind='physical_bytes', physical_address=hex(address), bytes=size,
                first_missing_physical_address=hex(absent))
            self.events.append(dict(operation='need', **need))
            raise NeedInput(**need)
        self.events.append(dict(operation='physical_read', physical_address=hex(address), bytes=size,
            origins=sorted({self.origins[address+n] for n in range(size)})))
        return bytes(self.memory[address+n] for n in range(size))

    def writemem(self, *args, **kwargs):
        raise RuntimeError('translation adapter has no physical-write capability')

    def snapshot(self):
        blocks = []
        for address in sorted(self.memory):
            origin = self.origins[address]
            if blocks and address == blocks[-1]['address']+len(blocks[-1]['buffer']) and blocks[-1]['origin'] == origin:
                blocks[-1]['buffer'].append(self.memory[address])
            else:
                blocks.append(dict(address=address, buffer=bytearray([self.memory[address]]), origin=origin))
        packed = [dict(physical_address=hex(row['address']), data=row['buffer'].hex(), origin=row['origin']) for row in blocks]
        return dict(registers={hex(a):row for a,row in self.registers.items()}, physical_blocks=packed,
                    events=self.events)

    @classmethod
    def restore(cls, binding, saved):
        obj = cls(binding)
        for address, row in saved['registers'].items():
            obj.supply_register(int(address,16), row['value'], origin=row['origin'])
        for row in saved['physical_blocks']:
            obj.supply_physical(int(row['physical_address'],16), bytes.fromhex(row['data']), origin=row['origin'])
        obj.events = list(saved['events'])
        return obj


class TranslationSession:
    def __init__(self, source, binding, *, input_kind):
        if input_kind not in ('native_missing', 'software_abi'):
            raise ValueError('explicit native_missing/software_abi input kind required')
        self.source, self.binding, self.input_kind = source, binding, input_kind
        self.inputs = PhysicalInputs(binding)
        self.engine = None
        self.request = self.result = self.pending = None

    def _construct(self):
        if self.engine is None:
            regs = self.source.hw.DART8110Regs(self.inputs, int(self.binding['register_physical_base'],16))
            self.engine = self.source.api.DART(self.inputs, regs, compat=self.binding['compatible'],
                iova_range=(int(self.binding['vm_base'],16), int(self.binding['vm_base'],16)+int(self.binding['vm_size'],16)))

    def _begin(self, operation, iova, length, origin, descriptor=None):
        uint(iova,64,'IOVA');uint(length,64,'length')
        if not origin or iova+length > 1 << 64:
            raise ValueError('request provenance/range')
        self.request = dict(operation=operation, iova=hex(iova), length=length, origin=origin)
        if descriptor is not None:
            self.request['segment64'] = descriptor.hex()
        self.result = self.pending = None
        return self.resume()

    def translate(self, iova, length, *, origin):
        return self._begin('translate', iova, length, origin)

    def read(self, iova, length, *, origin):
        return self._begin('read', iova, length, origin)

    def translate_segment64(self, descriptor, *, origin):
        descriptor = bytes(descriptor)
        if len(descriptor) != 16:
            raise ValueError('complete OutputHost64/IOVM segment required')
        iova, length = struct.unpack('<QQ', descriptor)
        return self._begin('translate', iova, length, origin, descriptor)

    def resume(self):
        if self.request is None:
            raise ValueError('no saved translation request')
        if self.result is not None:
            return self.result
        try:
            self._construct()
            # Upstream captures this mask once in __init__. A resumed read-only
            # request must observe explicit input updates without reconstructing
            # the engine (which would discard its original page-table cache).
            enabled_streams = 0
            for i in range(8):
                enabled_streams |= self.engine.dart.regs.ENABLE_STREAMS[i].val << (32*i)
            self.engine.dart.enabled_streams = enabled_streams
            stream = self.binding['stream']
            if not self.engine.dart.enabled_streams & (1 << stream):
                raise NeedInput('stream_disabled', stream=stream,
                    source='explicit ENABLE_STREAMS inputs currently disable this stream; updated producer input is required')
            start, size = int(self.request['iova'],16), self.request['length']
            tcr = self.engine.dart.regs.TCR[stream].reg
            if tcr.BYPASS_DART or not tcr.TRANSLATE_ENABLE or tcr.REMAP_EN:
                raise NeedInput('unsupported_mode', TCR=hex(int(tcr)),
                    source='original bypass branch is FIXME and iotranslate does not apply REMAP; only plain translation is admitted')
            bits = 44 if tcr.FOUR_LEVELS else 36
            if start+size > 1 << bits:
                raise NeedInput('original_address_mask_would_truncate', input_iova=hex(start),
                    length=size, original_mode_bits=bits, native_TCR=hex(int(tcr)))
            lo = int(self.binding['vm_base'],16)
            if start < lo or start+size > lo+int(self.binding['vm_size'],16):
                raise NeedInput('outside_archived_DT_aperture', iova=hex(start), length=size)
            ranges = self.engine.iotranslate(stream, start, size)
            current, output = start, []
            for physical, length in ranges:
                if physical is None:
                    raise NeedInput('unmapped_iova', iova=hex(current), bytes=length,
                        original_ranges=[[None if a is None else hex(a),n] for a,n in ranges])
                output.append(dict(iova=hex(current), physical_address=hex(physical), length=length))
                current += length
            result = dict(status='complete', input_kind=self.input_kind, native_mapping_produced=False,
                address_translation_only=True, subpage_and_access_permissions_checked=False,
                stream=stream, dart_instance=self.binding['selected_instance'],
                source_iova=hex(start), length=size, origin=self.request['origin'], physical_ranges=output,
                consumer=dict(path='research/ane_ap_notify/community_ane.py:TargetSegment.decode',
                    native_boundary='IODMACommand segment from8ea7b0c/OutputHost64@8656dc0; real prepared DMA remains external',
                    address_space='IOVA', address=hex(start), length=size, origin=self.request['origin'],
                    physical_addresses_are_not_segment_IOVAs=True))
            if self.request['operation'] == 'read':
                result['data'] = self.engine.ioread(stream, start, size).hex()
            self.pending = None
            self.result = result
            return result
        except NeedInput as need:
            self.pending = dict(status='pending', input_kind=self.input_kind,
                native_mapping_produced=False, **need.state)
            return self.pending

    def to_ane_segment(self, *, handle, tile):
        """Hand an unchanged input IOVM descriptor to the existing consumer."""
        if self.result is None or 'segment64' not in self.request:
            raise ValueError('completed segment verification required')
        directory = str(RESEARCH/'ane_ap_notify')
        if directory not in sys.path:
            sys.path.insert(0, directory)
        from community_ane import TargetSegment
        segment = TargetSegment(handle=handle, tile=tile,
            descriptor=bytes.fromhex(self.request['segment64']), bits=64,
            origin=self.input_kind+': '+self.request['origin']+'; original m1n1 DART verification')
        if segment.decode() != (int(self.request['iova'],16), self.request['length']):
            raise AssertionError('existing segment consumer changed IOVA/length')
        return segment

    def snapshot(self):
        state = None
        if self.engine is not None:
            state = dict(enabled_streams=hex(self.engine.dart.enabled_streams),
                pt_cache={hex(a):struct.pack('<2048Q',*p).hex() for a,p in self.engine.dart.pt_cache.items()})
        return dict(schema=1, source_pin=PIN, source=self.source.receipt,
            binding=self.binding, input_kind=self.input_kind, inputs=self.inputs.snapshot(),
            request=self.request, result=self.result, pending=self.pending, original_state=state,
            resumption='re-enter read-only original method with retained original page cache; no Python stack')

    @classmethod
    def restore(cls, source, saved):
        if saved['schema'] != 1 or saved['source_pin'] != PIN or saved['source']['files'] != source.receipt['files']:
            raise ValueError('different source checkpoint')
        obj = cls(source, saved['binding'], input_kind=saved['input_kind'])
        obj.inputs = PhysicalInputs.restore(obj.binding, saved['inputs'])
        obj.request, obj.result, obj.pending = saved['request'], saved['result'], saved['pending']
        if saved['original_state'] is not None:
            # Restore only the state needed by the exposed read-only methods.
            # The upstream IOVA Heap allocator is unused and is not restored.
            regs = source.hw.DART8110Regs(obj.inputs,int(obj.binding['register_physical_base'],16))
            inner = source.hw.DART8110.__new__(source.hw.DART8110)
            inner.iface, inner.regs, inner.u = obj.inputs, regs, None
            inner.enabled_streams = int(saved['original_state']['enabled_streams'],16)
            inner.pt_cache = {int(a,16):list(struct.unpack('<2048Q',bytes.fromhex(p)))
                              for a,p in saved['original_state']['pt_cache'].items()}
            obj.engine = source.api.DART.__new__(source.api.DART)
            obj.engine.iface, obj.engine.dart = obj.inputs, inner
        return obj
