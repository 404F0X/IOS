"""Pinned original eiln/ane request construction on explicit software DMA inputs.

The connection accepts target-formatted IOVM segments, checks representability,
and executes unchanged ane_submit. It stops at the task-manager call boundary.
It does not install a Linux driver or translate an AP205/ANEH program format.
"""
from __future__ import annotations

import ctypes as C
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess

PIN = '0dcea9976fae0b500a236a62fca69cd4d39f0809'
HASHES = {
    'LICENSE': '3856004792878580c69abfdb9057213a6685b587892fdca1e4a6606430e782b7',
    'ane/src/ane_drv.c': 'b1ca373cfdad1b6ccdec6af20b5b92e17821274648cfec11aef4b131157f0085',
    'ane/src/ane.h': '4e62d4aa953cf828e627e00ee6a2641d3debfb8400602952d7c0e1013c2db98d',
    'ane/src/uapi/drm/ane_accel.h': '602144202c0b3680abfd524e210375499e21d2f65135e8d186cd385dff521bcd',
}


class NeedInput(Exception):
    def __init__(self, kind, **detail):
        self.detail = dict(kind=kind, **detail)
        super().__init__(str(self.detail))


class Submit(C.Structure):
    _fields_ = [('tsk_size', C.c_uint64), ('td_count', C.c_uint32),
                ('td_size', C.c_uint32), ('handles', C.c_uint32 * 32),
                ('btsp_handle', C.c_uint32), ('pad', C.c_uint32)]


class Request(C.Structure):
    _fields_ = [('qid', C.c_int)] + [(n, C.c_uint32) for n in
                ('nid', 'td_size', 'td_count', 'btsp_iova')] + [('bar', C.c_uint32 * 32)]


class Buffer(C.Structure):
    _fields_ = [('handle', C.c_uint32), ('npages', C.c_uint32), ('iova', C.c_uint64)]


class Result(C.Structure):
    _fields_ = [(n, C.c_int) for n in ('captured', 'lock_depth', 'enqueue_calls', 'execute_calls')]
    _fields_ += [('request', Request)]


def exact_definition(text, pattern, *, semicolon=False):
    """Select one complete definition; do not rewrite its body or signature."""
    matches = list(re.finditer(pattern, text, re.M))
    if len(matches) != 1:
        raise ValueError('expected one upstream definition: ' + pattern)
    start = matches[0].start()
    opening = text.index('{', matches[0].end())
    depth = 1
    end = opening + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    if semicolon:
        if text[end] != ';':
            raise ValueError('missing struct terminator')
        end += 1
    return text[start:end], text.count('\n', 0, start) + 1


def build(source_root: Path, output: Path):
    """Compile the original submit function, struct, and whole UAPI header."""
    sources = {}
    for path, expected in HASHES.items():
        raw = (source_root / path).read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError('pinned source differs: ' + path)
        sources[path] = raw.decode('utf-8')
    selections = {
        'UAPI': ('ane/src/uapi/drm/ane_accel.h', sources['ane/src/uapi/drm/ane_accel.h'], 1),
    }
    roles = re.search(r'^#define CMD_BUF_BDX[^\n]*\n#define KRN_BUF_BDX[^\n]*',
                      sources['ane/src/ane_drv.c'], re.M)
    if roles is None:
        raise ValueError('missing original buffer roles')
    selections['BUFFER_ROLES'] = ('ane/src/ane_drv.c', roles.group(),
        sources['ane/src/ane_drv.c'].count('\n', 0, roles.start()) + 1)
    for key, path, pattern, semi in (
        ('REQUEST', 'ane/src/ane.h', r'^struct ane_request\s*', True),
        ('SUBMIT', 'ane/src/ane_drv.c', r'^static int ane_submit\(', False),
    ):
        code, line = exact_definition(sources[path], pattern, semicolon=semi)
        selections[key] = (path, code, line)
    code = Path(__file__).with_suffix('.c').read_text(encoding='utf-8')
    receipt = []
    for key, (path, selected, line) in selections.items():
        filename = (source_root / path).resolve().as_posix()
        code = code.replace('/*@' + key + '@*/',
                            f'#line {line} {json.dumps(filename)}\n' + selected + '\n#line 1 "community_ane.c"')
        receipt.append(dict(path=path, first_line=line, last_line=line + selected.count('\n'),
                            sha256=hashlib.sha256(selected.encode()).hexdigest(), selection=key))
    output.mkdir(parents=True, exist_ok=True)
    generated = output / 'community-original.c'
    generated.write_text(code, encoding='utf-8')
    library = output / 'community-original.so'
    command = ['cc', '-shared', '-fPIC', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
               str(generated), '-o', str(library)]
    process = subprocess.run(command, capture_output=True, text=True)
    (output / 'build.log').write_text(process.stdout + process.stderr, encoding='utf-8')
    process.check_returncode()
    (output / 'source-receipt.json').write_text(json.dumps(dict(
        project='eiln/ane', commit=PIN, hashes=HASHES, selections=receipt,
        command=command, upstream_function_body_unchanged=True,
        software_environment='finite handle lookup, page shift, mutex depth; enqueue handoff -EINPROGRESS',
    ), indent=2) + '\n', encoding='utf-8')
    return library


@dataclass(frozen=True)
class TargetSegment:
    """A segment already chosen by an external DMA service, never an allocator."""
    handle: int
    tile: int | None  # None identifies the caller's BTSP buffer.
    descriptor: bytes
    bits: int
    origin: str

    def decode(self):
        if self.bits not in (32, 64) or len(self.descriptor) != self.bits // 4:
            raise ValueError('expected complete OutputHost32/64 descriptor')
        if not self.origin:
            raise ValueError('segment provenance required')
        width = self.bits // 8
        return (int.from_bytes(self.descriptor[:width], 'little'),
                int.from_bytes(self.descriptor[width:], 'little'))


@dataclass
class PendingRequest:
    """Returned request at a software call boundary; no C stack is suspended."""
    state: dict

    def snapshot(self):
        return json.loads(json.dumps(self.state))

    @classmethod
    def restore(cls, saved):
        if saved.get('schema') != 1 or saved.get('source_pin') != PIN:
            raise ValueError('different request checkpoint')
        if saved.get('stage') != 'before-native-task-manager-binding':
            raise ValueError('different request stage')
        raw = bytes.fromhex(saved['request_bytes'])
        if len(raw) != C.sizeof(Request):
            raise ValueError('wrong request ABI size')
        request = Request.from_buffer_copy(raw)
        if list(request.bar) != saved['request']['bar']:
            raise ValueError('request bytes/fields differ')
        for name in ('qid', 'nid', 'td_size', 'td_count', 'btsp_iova'):
            if getattr(request, name) != saved['request'][name]:
                raise ValueError('request bytes/fields differ')
        return cls(json.loads(json.dumps(saved)))


class CommunityANE:
    def __init__(self, library):
        self.library = C.CDLL(str(Path(library).resolve()))
        self.construct = self.library.community_construct
        self.construct.argtypes = [C.POINTER(Submit), C.POINTER(Buffer), C.c_size_t,
                                   C.c_ulong, C.POINTER(Result)]
        self.construct.restype = C.c_int

    def prepare(self, segments, *, tsk_size, td_size, td_count, page_shift,
                task_origin, target_context):
        """Run original ane_submit only where its 32-bit IOVA ABI fits exactly."""
        if not task_origin:
            raise ValueError('task field provenance required')
        for name, value, bits in (('tsk_size', tsk_size, 64), ('td_size', td_size, 32),
                                  ('td_count', td_count, 32)):
            if type(value) is not int or not 0 <= value < (1 << bits):
                raise ValueError(name + ' is outside its C ABI')
        if type(page_shift) is not int or not 0 <= page_shift <= 30:
            raise ValueError('software page shift is outside C ABI')
        args = Submit(tsk_size=tsk_size, td_size=td_size, td_count=td_count)
        buffers, saved_segments, handles, tiles = [], [], set(), set()
        for segment in segments:
            address, size = segment.decode()
            if address >= 1 << 32 or size == 0 or address + size > 1 << 32:
                raise NeedInput('community_32bit_IOVA_window', address=hex(address), size=hex(size),
                                source='ane_drv.c:255,264-265,270; ane_request uses u32', origin=segment.origin)
            page = 1 << page_shift
            if size % page or size // page >= 1 << 32:
                raise ValueError('explicit segment length must fit whole software pages')
            if type(segment.handle) is not int or not 0 < segment.handle < 1 << 32 or segment.handle in handles:
                raise ValueError('unique unsigned nonzero handle required')
            handles.add(segment.handle)
            if segment.tile in tiles:
                raise ValueError('duplicate tile or BTSP role')
            tiles.add(segment.tile)
            if segment.tile is None:
                args.btsp_handle = segment.handle
            elif type(segment.tile) is int and 0 <= segment.tile < 32:
                args.handles[segment.tile] = segment.handle
            else:
                raise ValueError('tile outside original UAPI')
            buffers.append(Buffer(segment.handle, size // page, address))
            saved_segments.append(dict(handle=segment.handle, tile=segment.tile,
                descriptor=segment.descriptor.hex(), bits=segment.bits, origin=segment.origin))
        result = Result()
        rc = self.construct(C.byref(args), (Buffer * len(buffers))(*buffers),
                            len(buffers), page_shift, C.byref(result))
        if result.lock_depth or result.execute_calls:
            raise AssertionError('unbalanced lock or task execution crossed software handoff')
        if not result.captured:
            raise NeedInput('original_ane_submit_rejected', returncode=rc,
                            enqueue_calls=result.enqueue_calls)
        if rc != -115 or result.enqueue_calls != 1:
            raise AssertionError('expected original -EINPROGRESS handoff')
        request = {name: getattr(result.request, name) for name in
                   ('qid', 'nid', 'td_size', 'td_count', 'btsp_iova')}
        request['bar'] = list(result.request.bar)
        return PendingRequest(dict(schema=1, source_pin=PIN,
            stage='before-native-task-manager-binding', original_returncode=rc,
            request=request, request_bytes=bytes(result.request).hex(), segments=saved_segments,
            task_fields=dict(tsk_size=tsk_size, td_size=td_size, td_count=td_count,
                             page_shift=page_shift, origin=task_origin),
            target_context=target_context, lock_depth=result.lock_depth,
            required=dict(kind='native_T8132_task_manager_binding',
                          legacy_layout_bound=False, native_program_backing_supplied=False),
            hardware_operations=0))
