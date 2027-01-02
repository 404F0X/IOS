"""Allocate the NVMe queue's real eight-page request on both retained CPUs."""
import argparse
import ctypes as C
from pathlib import Path

import sptm_io_live_check as io
from sptm_entry_tables_check import walk
from vnode_reference_check import Bus, U, compressed, load, save

stacks = io.stacks
START, END = 0x87334, 0x8D6CC
PARENT = io.inventory.ROOT / "io-owner/next-owner/nvme/resume"


def reference(case, saved, output):
    function = io.inventory.build(output, io.inventory.UNITS).vm_sptm_nvme_queue_pages_allocate
    state = C.POINTER(stacks.serial.State)
    function.argtypes = [C.POINTER(Bus), U, state, C.POINTER(io.AllocResult), state]
    function.restype = C.c_int

    def call(bus, base, entry, initial, boundary, result, final):
        return function(bus, base, initial, result, final)

    return stacks.reference(case, saved, START, END, call, result_type=io.AllocResult)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--reference-name", default="C-v1")
    args = parser.parse_args()
    output = args.output or args.parent / "queue-pages"
    co = output / args.reference_name
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print("saved NVMe eight-page allocation PASS", flush=True)
        return
    case = load(args.parent / "input.json.gz")
    case["context_scope"] = "NVMe actual eight-page queue request, same allocator stack"
    ip = output / "input.json.gz"
    if not ip.exists():
        compressed(ip, case)
    assert load(ip) == case
    base = io.f.base(case)
    for own, path in ((False, output / "target.json.gz"), (True, co / "C.json.gz")):
        if own and args.targets_only:
            return
        if path.exists():
            continue
        saved = load(args.parent / ("C-v1/C.json.gz" if own else "target.json.gz"))
        frame = saved["final_state"] if own else saved["frame"]
        assert frame["x"][:3] == [10, 8, 2] and frame["x"][30] == base + END
        assert (saved["result"]["stop"] if own else saved["stop"]) == base + START
        data = reference(case, saved, co) if own else io.original(case, saved, START, END)
        data = io.carry(saved, data, bool(saved.get("explicit_defaults_input_at_8A004", True)))
        if "isolated_template" in saved:
            data.update(actual_main=False, isolated_template=saved["isolated_template"],
                        isolated_lookup_only=True)
        compressed(path, data)
        print("C" if own else "original", len(data["accesses"]), flush=True)
    target, own = load(output / "target.json.gz"), load(co / "C.json.gz")
    assert not own["errors"], own["errors"][:2]
    report = stacks.init.cpu.compare_state(target, own)
    result = own["result"]
    assert result["returned"] and result["stop"] == base + END
    assert not result["status"] and result["physical"] == target["frame"]["x"][0]
    metadata = [(address, int.from_bytes(bytes.fromhex(data), "little"))
                for mode, pc, address, _, data in own["accesses"]
                if mode == "w" and pc == base + 0x87544]
    assert len(metadata) == 8 and all(kind == 10 for _, kind in metadata)
    assert [address for address, _ in metadata] == list(
        range(metadata[0][0], metadata[0][0] + 8 * 16, 16))
    writes = [(address, int.from_bytes(bytes.fromhex(data), "little"))
              for mode, pc, address, _, data in own["accesses"]
              if mode == "w" and pc == base + 0x874DC]
    assert len(writes) == 1
    counter, after = writes[0]
    before, = [int.from_bytes(bytes.fromhex(data), "little")
               for mode, pc, address, _, data in own["accesses"]
               if mode == "r" and pc == base + 0x87394 and address == counter]
    assert after == before + 8
    assert sum(event["kind"] == 20 for event in own["architecture_events"]) == 8
    virtual = result["virtual_address"] - 7 * 0x4000
    for actor in (target, own):
        reader = stacks.init.cpu.backing(case, actor)
        try:
            root = actor["software_cpu_bank_after"]["ttbr1_el1"]
            for i in range(8):
                physical, _ = walk(reader, root, virtual + i * 0x4000)
                assert physical == result["physical"] + i * 0x4000
                assert reader.read(physical, 0x4000) == bytes(0x4000)
        finally:
            reader.close()
    report.update(status="PASS", pages=8, kind=10, pool=2,
                  physical=hex(result["physical"]), virtual=hex(virtual),
                  pool_used_before=before, pool_used_after=after,
                  inherited_template="isolated_template" in target, SIMD_comparison=False)
    save(co / "checks.json", report)
    print("matched", report["instructions"], report["accesses"], report["physical"], flush=True)


if __name__ == "__main__":
    main()
