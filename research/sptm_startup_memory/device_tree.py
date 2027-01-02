"""Target DT functions on the allocation checkpoint's existing ordered memory."""
import struct
from .runtime import AllocationArch
from .sort import SortMixin
from .dt_words import WORDS

B = 0xfffffff027000000


class DeviceTreeArch(SortMixin, AllocationArch):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.code_words = dict(self.code_words)
        self.code_words.update(WORDS)
        self.function_entries = tuple(sorted(set(self.function_entries) | {
            0x6bb30, 0x72440, 0x72610, 0x726a0, 0x727c4, 0x72924}))

    def rmw_release(self, pc, address, value):
        if pc != B+0x729a4:
            return super().rmw_release(pc, address, value)
        self._bound(pc)
        if (address != B+0xa53f8 or value not in (2, 4) or
            self.memory.completion_contract != 'synchronous-return'):
            self._stop(pc, 'NEED_TARGET_DT_PUBLICATION_RELEASE')
        with self.memory.domain.serial_section():
            if self.memory.pending or self.memory.unresolved or self.pending_rmw:
                self._stop(pc, 'NEED_COMPLETED_DT_PUBLICATION_MEMORY')
            self.pending_rmw.append(dict(pc=pc, address=address, operand=value))
            try:
                old = int.from_bytes(self.memory.read(pc, address, 8), 'little')
                self.memory.write(pc, address, (old | value).to_bytes(8, 'little'))
            finally:
                self.pending_rmw.pop()
            self.memory.domain._record(self.memory.actor, 'dt-ldsetl-release', pc,
                address, 8, observed=old, operand=value, result=old | value,
                model='same-domain locked synchronous read-modify-write')
            return old


def project_template(template, *, node_spans=None):
    """Explicit loader input projection: clear property-length bit31 only.

    The target runtime readers do not mask that bit. This function is an input
    adapter, not an execution of iBoot/mBoot. All other template bytes, including
    every numeric property, remain identical. The caller retains the change list.
    When requested, record the half-open span of each serialized subtree.
    """
    blob = bytearray(template)
    changes, nodes = [], {}
    def node(offset, parent):
        start = offset
        if offset+8 > len(blob):
            raise ValueError('DT node header exceeds input')
        count, children = struct.unpack_from('<II', blob, offset)
        offset += 8
        props = {}
        for _ in range(count):
            if offset+36 > len(blob):
                raise ValueError('DT property header exceeds input')
            name = bytes(blob[offset:offset+32]).split(b'\0', 1)[0].decode()
            length = struct.unpack_from('<I', blob, offset+32)[0]
            size = length & 0x7fffffff
            if offset+36+size > len(blob):
                raise ValueError('DT property exceeds input')
            if length != size:
                struct.pack_into('<I', blob, offset+32, size)
                changes.append(dict(offset=offset+32, property=name,
                                    before=length, after=size))
            props[name] = bytes(blob[offset+36:offset+36+size])
            offset = (offset+36+size+3) & ~3
        path = parent+'/'+props['name'].split(b'\0', 1)[0].decode()
        nodes[path] = props
        for _ in range(children):
            offset = node(offset, path)
        if node_spans is not None:
            node_spans[path] = (start, offset)
        return offset
    end = node(0, '')
    if end != len(blob):
        raise ValueError('DT contains unparsed trailing bytes')
    return bytes(blob), changes, nodes
