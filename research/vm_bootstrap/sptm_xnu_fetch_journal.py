"""Lossless KC fetch journal; cache only previously bound instruction reads.

restore() removes exactly restore_C.<locals>.fetch from the newly restored CPU.
install() consumes KCWords.rows, already checked against this actor's backing.
Native execution, data reads, roots and instruction retirement remain external.
Before snapshotting, temporarily replace d.pac_fetches with []; put export()'s
JSON manifest in the saved fetches field instead of serializing this object.
"""
from __future__ import annotations

from array import array
from bisect import bisect_right
import copy
import gzip
import json
from pathlib import Path
import sys


def _row(row):
    result = {key: row[key] for key in ("pc", "physical", "word", "path")}
    assert isinstance(result["pc"], int) and isinstance(result["physical"], int)
    assert len(bytes.fromhex(result["word"])) == 4
    return result


def _key(row):
    return (row["pc"], row["physical"], row["word"],
            tuple((p["level"], p["slot"], p["descriptor"]) for p in row["path"]))


class FetchStream:
    """16-bit indices plus bank-change runs, including >65536 static rows.

    Registry IDs are assigned once, in first-fetch order. The bank runs supply
    the upper ID bits without widening every token or dropping any occurrence.
    """
    def __init__(self, out):
        self.out = Path(out)
        self._registry, self._lookup = [], {}
        self._indices = array("H")
        assert self._indices.itemsize == 2
        self._runs, self._starts = [], []

    def __len__(self):
        return len(self._indices)

    def _register(self, row):
        row = _row(row)
        key = _key(row)
        index = self._lookup.get(key)
        if index is None:
            index = len(self._registry)
            self._lookup[key] = index
            self._registry.append(copy.deepcopy(row))
        return index

    def _append_index(self, index):
        bank = index >> 16
        if not self._runs or self._runs[-1][1] != bank:
            self._runs.append([len(self), bank])
            self._starts.append(len(self))
        self._indices.append(index & 0xFFFF)

    def append(self, row):
        self._append_index(self._register(row))

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(len(self))) ]
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        bank = self._runs[bisect_right(self._starts, index)-1][1]
        return self._registry[(bank << 16) | self._indices[index]]

    def __iter__(self):
        run = 0
        for offset, token in enumerate(self._indices):
            if run+1 < len(self._runs) and offset == self._runs[run+1][0]:
                run += 1
            yield self._registry[(self._runs[run][1] << 16) | token]

    def export(self):
        self.out.mkdir(parents=True, exist_ok=True)
        path = self.out / "fetch-index.u16le.gz"
        values = self._indices
        if sys.byteorder != "little":
            values = array("H", values)
            values.byteswap()
        with gzip.open(path, "wb", compresslevel=6) as output:
            output.write(memoryview(values).cast("B"))
        return dict(format="KC-fetch-word-registry/u16le-v1", count=len(self),
            registry=self._registry, index_path=str(path.resolve()),
            index_file=path.name, index_type="uint16-little-endian",
            index_banks=self._runs, bank_rule="registry_id=(bank<<16)|token; bank run starts at fetch index",
            complete_order=True, omitted_fetches=0)


def restore(case, saved, *, reader_factory=None):
    """Restore the normal cold CPU and remove only its legacy fetch hook."""
    import sptm_xnu_slide_check as slide
    regions = slide.stacks.live.regions
    uc = regions.fixups.uc
    original_factory = uc.Uc
    original_reader_factory = regions.live.LoaderBacking
    reader_origin = None
    if reader_factory is not None:
        assert callable(reader_factory)
        reader_code = getattr(reader_factory, "__code__", None)
        reader_origin = dict(module=getattr(reader_factory, "__module__", None),
            qualname=getattr(reader_factory, "__qualname__", type(reader_factory).__qualname__),
            file=reader_code.co_filename if reader_code else None,
            line=reader_code.co_firstlineno if reader_code else None)
    captures, instances = [], []

    def factory(*args, **kwargs):
        cpu = original_factory(*args, **kwargs)
        original_add = cpu.hook_add
        previous = vars(cpu).get("hook_add")
        had_attribute = "hook_add" in vars(cpu)
        instances.append((cpu, had_attribute, previous))

        def hook_add(kind, callback, *positional, **named):
            handle = original_add(kind, callback, *positional, **named)
            if (kind == uc.UC_HOOK_CODE and
                    getattr(callback, "__qualname__", None) == "restore_C.<locals>.fetch" and
                    getattr(callback, "__module__", None) == regions.__name__ and
                    Path(callback.__code__.co_filename).resolve() == Path(regions.__file__).resolve()):
                captures.append((cpu, handle, dict(module=callback.__module__,
                    qualname=callback.__qualname__, file=callback.__code__.co_filename,
                    line=callback.__code__.co_firstlineno, hook_type="UC_HOOK_CODE")))
            return handle

        cpu.hook_add = hook_add
        return cpu

    uc.Uc = factory
    try:
        if reader_factory is not None:
            regions.live.LoaderBacking = reader_factory
        d, refresh = slide.restore(case, saved)
    finally:
        uc.Uc = original_factory
        if reader_factory is not None:
            regions.live.LoaderBacking = original_reader_factory
        for cpu, had_attribute, previous in instances:
            if had_attribute:
                cpu.hook_add = previous
            else:
                del cpu.hook_add
    own = [(cpu, handle, origin) for cpu, handle, origin in captures if cpu is d.cpu]
    assert len(own) == 1 and len(captures) == 1, ("expected exactly one own legacy fetch hook", len(own), len(captures))
    cpu, handle, origin = own[0]
    assert len(d.pac_fetches) == 0, "restore unexpectedly executed guest code"
    cpu.hook_del(handle)
    receipt = dict(legacy_hook=origin, removed_legacy_CODE_hooks=1,
        other_hooks_removed=0, replacement="lossless cached KC fetch journal",
        own_CPU_preserved=True, guest_instructions_skipped=0,
        complete_fetch_order_preserved=True, data_values_cached=False)
    if reader_origin is not None:
        receipt["reader_factory"] = dict(reader_origin,
            supplied=True, scope="temporary restore-time LoaderBacking factory",
            original_module_factory_restored=True)
    d._xnu_fetch_journal_restore = receipt
    return d, refresh, receipt


class _Entry:
    __slots__ = ("row", "valid", "index", "cells")

    def __init__(self, row):
        self.row, self.valid, self.index, self.cells = _row(row), True, None, ()


class Journal(FetchStream):
    def __init__(self, d, code, out, *, live, uc):
        super().__init__(out)
        self.d, self.code, self.live, self.uc = d, code, live, uc
        assert len(d.pac_fetches) == 0, "install before executing this scope"
        self.receipt = getattr(d, "_xnu_fetch_journal_restore", dict(
            synthetic=True, complete_fetch_order_preserved=True, guest_instructions_skipped=0))
        self.stats = dict(native_write_checks=0, bus_write_checks=0, write_page_filter_misses=0,
            watched_write_events=0, invalidated_entries=0, revalidations=0,
            native_fetches=0, explicit_appends=0, validation_failures=0)
        self.receipt["invalidation"] = self.stats
        self.entries, self._cells, self._pages = {}, {}, {}
        # Fixed-word admission: the current slice cannot change the MMU regime.
        # Explicit host-side CPU actions remain the caller's responsibility.
        mmu_msr = {0xD5182000, 0xD5182020, 0xD5182040, 0xD5181000,
                   0xD518A200, 0xD51C1100, 0xD51E1100}
        msr_rows = []
        for row in code.rows:
            pc, word = row["pc"], int.from_bytes(bytes.fromhex(row["word"]), "little")
            assert (word & ~31) not in mmu_msr, ("bound MMU/regime MSR invalidates fixed-root admission", hex(pc), hex(word))
            if word & 0xFFF00000 == 0xD5100000:
                msr_rows.append([pc, word])
            assert bytes.fromhex(row["word"]) == d.main_words[pc]
            previous = self.entries.get(pc)
            if previous:
                assert _key(previous.row) == _key(row), ("conflicting prebound PC", hex(pc))
                continue
            entry = self.entries[pc] = _Entry(row)
            self._watch(pc, entry)
        assert self.entries, "KCWords must be prebound before journal installation"
        self.receipt.update(prebound_KC_rows=len(code.rows), prebound_unique_PCs=len(self.entries),
            bound_register_MSR_words=msr_rows, bound_MMU_regime_MSR_words=0,
            invalidation_granularity="4-byte code cell; both 4-byte halves of every 8-byte PTE descriptor",
            invalidation_sources=["native UC_HOOK_MEM_WRITE", "own d.write_physical wrapper"],
            cache_authority="own KCWords walk/read/file verification; invalid entries re-walk/read before fetch")
        self._original_write = d.write_physical

        def write_physical(address, data):
            try:
                return self._original_write(address, data)
            finally:
                self._written(address, len(data), "bus")

        self._write_wrapper = write_physical
        d.write_physical = write_physical

        def native_write(cpu, kind, physical, width, value, unused):
            assert kind == uc.UC_MEM_WRITE
            self._written(physical, width, "native")

        def fetch(cpu, pc, width, unused):
            assert width == 4, (hex(pc), width)
            entry = self._entry(pc)
            if entry.index is None:
                entry.index = self._register(entry.row)
            self._append_index(entry.index)
            self.stats["native_fetches"] += 1

        self._write_hook = d.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, native_write)
        self._fetch_hook = d.cpu.hook_add(uc.UC_HOOK_CODE, fetch)
        self._closed = False
        d.pac_fetches = self

    def _watch(self, pc, entry):
        cells = {entry.row["physical"] & ~3}
        for descriptor in entry.row["path"]:
            address = descriptor["slot"]
            assert address & 7 == 0
            cells.update((address, address+4))
        entry.cells = tuple(cells)
        for cell in cells:
            self._cells.setdefault(cell, set()).add(pc)
            self._pages.setdefault(cell & ~0xFFF, set()).add(cell)

    def _unwatch(self, pc, entry):
        for cell in entry.cells:
            users = self._cells[cell]
            users.discard(pc)
            if not users:
                del self._cells[cell]
                page = cell & ~0xFFF
                self._pages[page].remove(cell)
                if not self._pages[page]:
                    del self._pages[page]

    def _written(self, address, width, source):
        self.stats[source+"_write_checks"] += 1
        if width <= 0:
            return
        end = address+width
        first_page, last_page = address & ~0xFFF, (end-1) & ~0xFFF
        if first_page == last_page and first_page not in self._pages:
            self.stats["write_page_filter_misses"] += 1
            return
        affected = set()
        for page in range(first_page, last_page+1, 0x1000):
            if page not in self._pages:
                continue
            lo, hi = max(address, page) & ~3, min(end, page+0x1000)
            # Large writes inspect the smaller set of watched cells.
            watched = self._pages[page]
            cells = (cell for cell in watched if lo <= cell < hi) if (hi-lo)//4 > len(watched) else range(lo, hi, 4)
            for cell in cells:
                affected.update(self._cells.get(cell, ()))
        if affected:
            self.stats["watched_write_events"] += 1
            for pc in affected:
                entry = self.entries[pc]
                if entry.valid:
                    entry.valid = False
                    self.stats["invalidated_entries"] += 1

    def _entry(self, pc):
        entry = self.entries.get(pc)
        if entry is None:
            self.stats["validation_failures"] += 1
            raise RuntimeError(("KC fetch outside the prebound own registry", hex(pc)))
        if entry.valid:
            return entry
        self.stats["revalidations"] += 1
        try:
            physical, path = self.live.translate(self.d, pc)
            raw = self.d.main_reader.read(physical, 4)
            assert raw == self.d.main_words[pc], ("changed own bound KC word", hex(pc), raw.hex(), self.d.main_words[pc].hex())
        except BaseException:
            self.stats["validation_failures"] += 1
            raise
        self._unwatch(pc, entry)
        entry.row = dict(pc=pc, physical=physical, word=raw.hex(), path=path)
        entry.index, entry.valid = None, True
        self._watch(pc, entry)
        return entry

    def append(self, row):
        entry = self._entry(row["pc"])
        assert _key(_row(row)) == _key(entry.row), "explicit fetch differs from own current walk/read registry"
        if entry.index is None:
            entry.index = self._register(entry.row)
        self._append_index(entry.index)
        self.stats["explicit_appends"] += 1

    def export(self):
        manifest = super().export()
        self.receipt.update(fetch_count=len(self), registry_rows=len(self._registry),
            index_bytes_uncompressed=2*len(self), index_bank_runs=len(self._runs),
            invalid_entries_at_export=sum(not e.valid for e in self.entries.values()))
        manifest["receipt"] = copy.deepcopy(self.receipt)
        for name, data in (("fetch-manifest.json", manifest), ("fetch-journal-receipt.json", self.receipt)):
            with (self.out/name).open("w", encoding="utf-8") as output:
                json.dump(data, output, indent=2)
                output.write("\n")
        return manifest

    def close(self):
        if self._closed:
            return
        self.d.cpu.hook_del(self._fetch_hook)
        self.d.cpu.hook_del(self._write_hook)
        if self.d.write_physical is self._write_wrapper:
            self.d.write_physical = self._original_write
        self._closed = True


def install(d, code, out):
    import sptm_xnu_slide_check as slide
    return Journal(d, code, out, live=slide.stacks.live, uc=slide.f.uc)


def self_test(out):
    """Small software-only stream/cache check; no saved guest or prefix runs."""
    from types import SimpleNamespace
    out = Path(out)
    pc, physical, slot = 0xFFFFFE0012340000, 0x3000100000, 0x3000000080
    word = bytes.fromhex("1f2003d5")
    row = dict(pc=pc, physical=physical, word=word.hex(),
               path=[dict(level=3, slot=slot, descriptor=physical|3)])
    class CPU:
        def __init__(self): self.hooks = {}; self.serial = 0
        def hook_add(self, kind, callback):
            self.serial += 1; self.hooks[self.serial] = (kind, callback); return self.serial
        def hook_del(self, handle): del self.hooks[handle]
    class Reader:
        def read(self, address, width):
            assert address == physical and width == 4
            return word
    cpu, walks = CPU(), []
    def translate(d, address):
        assert address == pc
        walks.append(address)
        return physical, copy.deepcopy(row["path"])
    d = SimpleNamespace(cpu=cpu, main_reader=Reader(), main_words={pc:word}, pac_fetches=[],
                        write_physical=lambda address, data: None)
    uc = SimpleNamespace(UC_HOOK_CODE=1, UC_HOOK_MEM_WRITE=2, UC_MEM_WRITE=17)
    j = Journal(d,SimpleNamespace(rows=[row]),out,live=SimpleNamespace(translate=translate),uc=uc)
    fetch = cpu.hooks[j._fetch_hook][1]
    native = cpu.hooks[j._write_hook][1]
    fetch(cpu,pc,4,None);fetch(cpu,pc,4,None)
    d.write_physical(physical+0x1000,b"abcd")
    assert j.entries[pc].valid and not walks
    native(cpu,uc.UC_MEM_WRITE,slot+7,1,0,None)
    assert not j.entries[pc].valid
    fetch(cpu,pc,4,None)
    d.write_physical(physical+3,b"x")
    assert not j.entries[pc].valid
    j.append(row)
    assert len(walks)==2 and len(j)==4 and j[-1]==_row(row)
    assert list(j)==[_row(row)]*4 and j[1:3]==[_row(row)]*2
    manifest=j.export()
    tokens=array("H");tokens.frombytes(gzip.decompress(Path(manifest["index_path"]).read_bytes()))
    if sys.byteorder!="little": tokens.byteswap()
    reconstructed=[];run=0
    for offset,token in enumerate(tokens):
        if run+1<len(manifest["index_banks"]) and offset==manifest["index_banks"][run+1][0]:run+=1
        reconstructed.append(manifest["registry"][(manifest["index_banks"][run][1]<<16)|token])
    assert reconstructed==list(j)
    j.close();assert not cpu.hooks
    result=dict(status="PASS_SYNTHETIC_FETCH_JOURNAL",fetches=len(j),walks=len(walks),
        checks=["lossless gzip u16 dictionary reconstruction", "len/append/negative index/slice",
                "ordinary-data page filter", "native partial-PTE invalidation", "Bus partial-code invalidation",
                "next-fetch own walk/read revalidation", "hook/writer cleanup"],
        guest_words=0,old_prefix_runs=0)
    (out/"synthetic-checks.json").write_text(json.dumps(result,indent=2)+"\n")
    return result


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",type=Path,required=True)
    print(json.dumps(self_test(parser.parse_args().self_test)))
