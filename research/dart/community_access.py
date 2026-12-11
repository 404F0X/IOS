"""Read-only T8110 DMA access checks over the unchanged m1n1 walker.

No DMA is issued. Partial SP_START/SP_END windows stay unknown: the pinned
sources establish their encoding and the full-page pair, not partial-window
units or endpoint semantics. A bit named UNCACHABLE is never a subpage bypass.
"""
from __future__ import annotations
from copy import deepcopy
import struct
import sys

if __package__:
    from .community import NeedInput, PAGE_SIZE, RESEARCH, TranslationSession, uint
else:
    from community import NeedInput, PAGE_SIZE, RESEARCH, TranslationSession, uint

LINUX_PIN = 'adc218676eef25575469234709c2d87185ca223a'
LINUX_ROOT = 'https://github.com/torvalds/linux/blob/'+LINUX_PIN+'/'
EVIDENCE = {
    't8110_format': LINUX_ROOT+'drivers/iommu/apple-dart.c#L1274-L1297',
    'protection_bits': LINUX_ROOT+'drivers/iommu/io-pgtable-dart.c#L45-L60',
    'read_write_semantics': LINUX_ROOT+'drivers/iommu/io-pgtable-dart.c#L208-L227',
    'full_page_subpage_pair': LINUX_ROOT+'drivers/iommu/io-pgtable-dart.c#L134-L136',
}


class AccessSession:
    """Serialized function ABI; retain the original session/cache on resumption.

    access(..., kind='r'|'w') checks an ordered range without reading payload or
    writing memory. Each page is passed through the original walker before its
    actual returned leaf is inspected. Later pages are untouched after denial.
    """
    def __init__(self, translation):
        if not isinstance(translation, TranslationSession):
            raise TypeError('an existing TranslationSession is required')
        if translation.binding['compatible'] != 'dart,t8110' or translation.binding['page_size'] != PAGE_SIZE:
            raise ValueError('only the existing T8110/16KiB binding is supported')
        self.translation = translation
        self.request = self.result = self.pending = None
        self.cursor = 0
        self.ranges, self.leaves = [], []

    @property
    def inputs(self):
        return self.translation.inputs

    def access(self, iova, length, kind, *, origin):
        return self._begin(iova, length, kind, origin=origin)

    def access_segment64(self, descriptor, kind, *, origin):
        """Check the exact OutputHost64 <IOVA, length> bytes before handoff."""
        descriptor = bytes(descriptor)
        if len(descriptor) != 16:
            raise ValueError('complete 16-byte OutputHost64 descriptor required')
        iova, length = struct.unpack('<QQ', descriptor)
        return self._begin(iova, length, kind, origin=origin, segment64=descriptor.hex())

    def _begin(self, iova, length, kind, *, origin, segment64=None):
        uint(iova, 64, 'IOVA'); uint(length, 64, 'length')
        if kind not in ('r', 'w') or not origin or iova+length > 1 << 64:
            raise ValueError('explicit r/w, provenance and a nonwrapping range are required')
        lo = int(self.translation.binding['vm_base'], 16)
        if not lo <= iova <= iova+length <= lo+int(self.translation.binding['vm_size'], 16):
            raise ValueError('request outside archived DT aperture')
        self.request = dict(iova=hex(iova), length=length, access=kind, origin=origin)
        if segment64 is not None:
            self.request.update(segment64=segment64, descriptor_format='OutputHost64', address_space='IOVA')
        self.cursor, self.ranges, self.leaves = iova, [], []
        self.result = self.pending = None
        return self.resume()

    def _report(self, status, **fields):
        start = int(self.request['iova'], 16)
        return deepcopy(dict(status=status, input_kind=self.translation.input_kind,
            native_mapping_produced=False, hardware_transaction_issued=False,
            request=dict(self.request), checked_length=self.cursor-start,
            next_iova=hex(self.cursor), checked_ranges=list(self.ranges),
            pte_sources=list(self.leaves), evidence=EVIDENCE, **fields))

    def _leaf(self, address, length):
        """Observe get_pt's actual result, including retained original cache.

        This instrumentation does not replace the walker or its get_pt. The
        last table read in a successful one-page walk is the leaf table. A
        copy is captured before the original call returns to avoid a later
        physical input change being mistaken for the leaf it actually used.
        """
        session = self.translation
        session._construct()
        inner = session.engine.dart
        original = inner.get_pt
        observed = []
        def observe(table_address, uncached=False):
            cached, words = original(table_address, uncached=uncached)
            index = (address >> inner.L2_OFF) & inner.IDX_MASK
            observed.append((table_address, cached, words[index]))
            return cached, words
        # Preserve any pre-existing instance instrumentation exactly.
        prior = inner.__dict__.get('get_pt')
        inner.get_pt = observe
        try:
            translated = session.translate(address, length,
                origin=self.request['origin']+'; ordered '+self.request['access']+' access validation')
        finally:
            if prior is None:
                del inner.get_pt
            else:
                inner.get_pt = prior
        if translated['status'] != 'complete':
            raise NeedInput('translation', dependency=translated)
        if not observed or len(translated['physical_ranges']) != 1:
            raise RuntimeError('original one-page translation did not expose exactly one leaf')
        table, cache_hit, raw = observed[-1]
        index = (address >> inner.L2_OFF) & inner.IDX_MASK
        slot = table+index*8
        pte = session.source.hw.PTE(raw)
        physical = int(translated['physical_ranges'][0]['physical_address'], 16)
        if not pte.VALID or physical != (pte.OFFSET << inner.PAGE_BITS)+(address & (PAGE_SIZE-1)):
            raise RuntimeError('observed leaf and original translation disagree')
        present = all(slot+n in self.inputs.memory for n in range(8))
        backing = bytes(self.inputs.memory[slot+n] for n in range(8)) if present else None
        receipt = dict(iova_page=hex(address & -PAGE_SIZE),
            descriptor_physical_address=hex(slot), raw_pte=hex(raw),
            raw_bytes_le=raw.to_bytes(8, 'little').hex(), original_get_pt_cache_hit=cache_hit,
            original_source='hw/dart8110.py:PTE, DART8110.iotranslate/get_pt',
            physical_input_bytes_le=None if backing is None else backing.hex(),
            physical_input_matches_used_leaf=backing == raw.to_bytes(8, 'little'),
            physical_input_origins=sorted({self.inputs.origins[slot+n] for n in range(8)}) if present else [],
            read_protected=bool(pte.RDPROT), write_protected=bool(pte.WRPROT),
            sp_start=int(pte.SP_START), sp_end=int(pte.SP_END), uncacheable=bool(pte.UNCACHABLE))
        return physical, pte, receipt

    def resume(self):
        if self.request is None:
            raise ValueError('no pending access request')
        if self.result is not None:
            return self.result
        end = int(self.request['iova'], 16)+self.request['length']
        try:
            while self.cursor < end:
                length = min(end-self.cursor, PAGE_SIZE-(self.cursor & (PAGE_SIZE-1)))
                physical, pte, receipt = self._leaf(self.cursor, length)
                # A paused page is recorded once, then replaced by its resumed
                # observation. Previously completed pages are not replayed.
                if self.leaves and self.leaves[-1]['iova_page'] == receipt['iova_page']:
                    self.leaves[-1] = receipt
                else:
                    self.leaves.append(receipt)
                protected = pte.RDPROT if self.request['access'] == 'r' else pte.WRPROT
                if protected:
                    self.result = self._report('denied', first_denied_iova=hex(self.cursor),
                        reason='read_protected' if self.request['access'] == 'r' else 'write_protected')
                    self.pending = None
                    return self.result
                if (pte.SP_START, pte.SP_END) != (0, 0xfff):
                    raise NeedInput('unknown_t8110_partial_subpage_semantics',
                        iova=hex(self.cursor), bytes=length, sp_start=int(pte.SP_START), sp_end=int(pte.SP_END),
                        source='pinned m1n1/Linux prove full-page pair 0/fff; partial bounds units and endpoint rules are not established')
                if self.ranges and int(self.ranges[-1]['physical_address'],16)+self.ranges[-1]['length'] == physical:
                    self.ranges[-1]['length'] += length
                else:
                    self.ranges.append(dict(iova=hex(self.cursor), physical_address=hex(physical), length=length))
                self.cursor += length
            self.pending = None
            self.result = self._report('complete', subpage_check='all accessed leaves use source-established full-page 0/fff pair',
                access_permissions_checked=True)
            return self.result
        except NeedInput as need:
            self.pending = self._report('pending', **need.state)
            return self.pending

    def to_ane_segment(self, *, handle, tile):
        """Deliver only a fully allowed original descriptor to TargetSegment.

        TranslationSession.to_ane_segment cannot be used here: its request is
        the last per-page walk, whereas this request owns the full descriptor.
        The same existing TargetSegment class performs the actual decoding.
        """
        if self.request is None or 'segment64' not in self.request:
            raise ValueError('access_segment64 request required before ANE handoff')
        if (self.result is None or self.result.get('status') != 'complete' or
                self.result.get('access_permissions_checked') is not True or
                self.cursor != int(self.request['iova'],16)+self.request['length'] or
                self.result['checked_length'] != self.request['length']):
            raise NeedInput('ane_segment_access_not_allowed',
                access_state=deepcopy(self.pending if self.pending is not None else self.result),
                source='complete allowed OutputHost64 request required before TargetSegment.decode')
        descriptor = bytes.fromhex(self.request['segment64'])
        expected = (int(self.request['iova'],16), self.request['length'])
        if len(descriptor) != 16 or struct.unpack('<QQ', descriptor) != expected:
            raise ValueError('saved descriptor differs from the checked IOVA/length')
        directory = str(RESEARCH/'ane_ap_notify')
        if directory not in sys.path:
            sys.path.insert(0, directory)
        from community_ane import TargetSegment
        segment = TargetSegment(handle=handle, tile=tile, descriptor=descriptor,
            bits=64, origin=self.request['origin'])
        if segment.decode() != expected:
            raise AssertionError('existing ANE segment decoder changed the checked IOVA/length')
        return segment

    def snapshot(self):
        return deepcopy(dict(schema=1, linux_pin=LINUX_PIN, translation=self.translation.snapshot(),
            request=self.request, cursor=hex(self.cursor), ranges=self.ranges,
            leaves=self.leaves, result=self.result, pending=self.pending))

    @classmethod
    def restore(cls, source, saved):
        saved = deepcopy(saved)
        if saved['schema'] != 1 or saved['linux_pin'] != LINUX_PIN:
            raise ValueError('different access implementation checkpoint')
        obj = cls(TranslationSession.restore(source, saved['translation']))
        obj.request, obj.result, obj.pending = saved['request'], saved['result'], saved['pending']
        obj.cursor = int(saved['cursor'], 16)
        obj.ranges = [dict(row) for row in saved['ranges']]
        obj.leaves = [dict(row) for row in saved['leaves']]
        return obj
