"""Read the ordered ordinary slots published by each saved SPTM actor.

load_topology('target' | 'C') returns slot indices from actual 896F4 stores,
not registered physical CPU IDs. Ten firmware CPU nodes and ten preallocated
slots supply the same scale for an independent TXM diagnostic sample. This
module establishes no correspondence between SPTM and TXM CPU semantics.

Running this file checks saved data only; no target instructions or earlier
checks are rerun. Missing publication bytes raise instead of inventing slots.
"""
from bisect import bisect_right
from functools import lru_cache
import gzip
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
Q = HERE.parents[3]
ROOT = Q / "sptm-entry-slot-cpu/j717ap-cpus"
STACKS = ROOT / "reservation/permissions/serial-cpu/cpu-init/stacks/all-stacks"
LIVE = Q / "sptm-boot-region-transition-live/monitor-topology"


def _load(path):
    with (gzip.open(path, "rt") if path.suffix == ".gz" else path.open()) as stream:
        return json.load(stream)


def _read_overlay(blocks, address, width):
    """Read only produced physical overlay bytes; no backing or zero fill."""
    starts = [start for start, _ in blocks]
    raw, end = bytearray(), address + width
    while address < end:
        index = bisect_right(starts, address) - 1
        if index < 0:
            raise KeyError(("unpublished physical byte", hex(address)))
        start, block = blocks[index]
        size = min(end - address, start + len(block) - address)
        if size <= 0:
            raise KeyError(("unpublished physical byte", hex(address)))
        raw.extend(block[address - start:address - start + size])
        address += size
    return bytes(raw)


def _blocks(saved):
    return sorted((row["address"], bytes.fromhex(row["data"])) for row in saved["overlays"])


def _base():
    case = _load(ROOT / "input.json.gz")
    return (case["image_load_base"] - 0x4000 + case["fields"]["virt_base"]
            - case["fields"]["phys_base"]) & ((1 << 64) - 1)


def _source(directory, actor, c_version="C-v1"):
    if actor not in ("target", "C"):
        raise ValueError("actor must be 'target' or 'C'")
    return directory / ("target.json.gz" if actor == "target" else c_version + "/C.json.gz")


@lru_cache(maxsize=2)
def _published_slots(actor):
    path = _source(STACKS, actor)
    saved = _load(path)
    base = _base()
    table, first_record, stride = base + 0x59280, base + 0x9C030, 0xE40
    checks = _load(STACKS / "C-v1/checks.json")
    assert checks["status"] == "PASS"
    stop = saved.get("stop", saved.get("result", {}).get("stop"))
    assert stop == base + 0x74F90
    blocks = _blocks(saved)
    publications = []
    for access, translated in zip(saved["accesses"], saved["translated_accesses"], strict=True):
        mode, pc, address, width, raw = access
        if mode != "w" or pc != base + 0x896F4:
            continue
        assert width == 8 and address >= table and (address - table) % 8 == 0
        slot = (address - table) // 8
        value = int.from_bytes(bytes.fromhex(raw), "little")
        assert value == first_record + slot * stride + 0x438
        assert translated["VA"] == address and translated["bytes"] == width
        physical = translated["PA"]
        assert _read_overlay(blocks, physical, width) == bytes.fromhex(raw)
        publications.append(dict(slot=slot, instruction=hex(pc), table_VA=hex(address),
                                 table_PA=hex(physical), published_value=hex(value),
                                 record=hex(value - 0x438)))
    if not publications:
        raise ValueError("saved actor has no 896F4 slot-table publication: " + str(path))
    slots = tuple(row["slot"] for row in publications)
    assert len(set(slots)) == len(slots)
    assert list(slots) == [row["index"] for row in checks["cpu_rows"]]
    assert [row["record"] for row in publications] == [row["record"] for row in checks["cpu_rows"]]
    info = _load(ROOT / "topology.json")
    assert len(slots) == len(info["cpus"])
    return slots, dict(actor=actor, source=str(path), saved_checks=str(STACKS / "C-v1/checks.json"),
                       slot_numbers=list(slots), publications=publications)


def load_topology(actor: str) -> tuple[int, ...]:
    """Return this actor's actually published slot numbers in store order.

    Slots are preallocated ordinary records. Use their count for a separate
    same-scale TXM sample; these values do not assign processors to TXM.
    """
    return _published_slots(actor)[0]


def _cpu_subtree(actor, expected):
    """Locate the actual /cpus header read and its published physical bytes."""
    path = _source(ROOT, actor, "C-v2")
    saved = _load(path)
    base = _base()
    matches = [(access, translated) for access, translated in
               zip(saved["accesses"], saved["translated_accesses"], strict=True)
               if access[0] == "r" and access[1] == base + 0x72EA4]
    (access, translated), = matches
    assert access[3] == 4 and translated["VA"] == access[2]
    address, physical = access[2] - 4, translated["PA"] - 4
    raw = _read_overlay(_blocks(saved), physical, len(expected))
    assert raw == expected
    assert int.from_bytes(raw[4:8], "little") == int.from_bytes(bytes.fromhex(access[4]), "little")
    return dict(source=str(path), header_VA=hex(address), header_PA=hex(physical),
                bytes=len(raw), firmware_subtree_equal=True,
                original_count_read=dict(instruction=hex(access[1]), children=int.from_bytes(raw[4:8], "little")))


def main():
    from sptm_io_defaults_input import _tree
    firmware = HERE.parent.parent.parent / "recovered-artifacts/firmware"
    template = firmware / "DeviceTree.j717ap.im4p.payload"
    manifest = _load(firmware / "restore-21G101.json")
    assert manifest["build"] == "21G101"
    raw = template.read_bytes()
    end, nodes, spans, changes = _tree(lambda offset, width: raw[offset:offset + width],
                                      len(raw), template=True)
    assert end == len(raw)
    metadata = _load(ROOT / "topology.json")
    lo, hi = spans["/device-tree/cpus"]
    assert (lo, hi) == (metadata["start"], metadata["end"])
    assert sum(lo <= row["offset"] < hi for row in changes) == metadata["length_bits_cleared"] == 0
    cpus = []
    for path, properties in nodes.items():
        if path.startswith("/device-tree/cpus/") and path.count("/") == 3:
            cpus.append(dict(name=path, cpu_id=int.from_bytes(properties["cpu-id"], "little"),
                             reg=int.from_bytes(properties["reg"], "little")))
    assert cpus == [{key: row[key] for key in ("name", "cpu_id", "reg")} for row in metadata["cpus"]]
    reports = {}
    for actor in ("target", "C"):
        slots = load_topology(actor)
        assert len(slots) == len(cpus)
        reports[actor] = dict(_published_slots(actor)[1],
                             CPU_subtree=_cpu_subtree(actor, raw[lo:hi]))
    assert load_topology("target") == load_topology("C")
    assert reports["target"]["publications"] == reports["C"]["publications"]
    # Check only this new API's input validation.
    try:
        load_topology("unknown")
    except ValueError:
        pass
    else:
        raise AssertionError("invalid actor accepted")
    report = dict(status="PASS_MONITOR_TOPOLOGY", actors=reports,
                  firmware=dict(source=str(template), restore_build=manifest["build"],
                                subtree_file_range=[lo, hi], cpus=cpus),
                  topology_metadata=str(ROOT / "topology.json"),
                  existing_publication_branch=metadata["branch"],
                  ordered_firmware_cpu_ids=[row["cpu_id"] for row in cpus],
                  ordinary_published_slots=list(load_topology("target")),
                  registered_boot_cpu=_load(ROOT / "C-v2/checks.json")["result"]["cpu_id"],
                  sample_scale=len(cpus), original_execution_rerun=False,
                  interpretation="The firmware /cpus subtree matches each actor's actually published bytes. "
                                 "The two actors each published ten ordinary preallocated slot records. "
                                 "Use ten only as the scale of an independent TXM diagnostic sample; "
                                 "no SPTM CPU-to-TXM semantic identity or runtime processor assignment is inferred.")
    LIVE.mkdir(parents=True, exist_ok=True)
    (LIVE / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], "slots", report["ordinary_published_slots"],
          "firmware_cpu_ids", report["ordered_firmware_cpu_ids"],
          "firmware_reg", [row["reg"] for row in cpus])


if __name__ == "__main__":
    main()
