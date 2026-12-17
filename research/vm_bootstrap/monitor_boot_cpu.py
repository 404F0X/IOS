"""Associate saved current-CPU reads with a published slot and /cpus node.

Only ordinary CPU-record metadata and ADT name/reg/cpu-id/state are inspected.
All observations come from retained images/instruction records. No previous
producer or instruction check is executed, and absent evidence stays unknown.
"""
from contextlib import closing
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "txm_log"))
import monitor_start_check as source


class Missing(Exception):
    pass


class PhysicalView:
    def __init__(self, reader, options):
        self.reader = reader
        self.reads = 0
        count, = struct.unpack("<I", self.physical(options.count_pa, 4))
        self.rows = [struct.unpack("<QQI", self.physical(options.rows_pa + 24 * i, 20))
                     for i in range(count)]

    def physical(self, address, width):
        try:
            raw = self.reader.read(address, width)
        except Exception:
            raise Missing(("physical bytes", hex(address), width)) from None
        if len(raw) != width:
            raise Missing(("short physical read", hex(address), width, len(raw)))
        self.reads += 1
        return raw

    def locate(self, address, width):
        matches = [pa + address - va for pa, va, pages in self.rows if va and va <= address
                   and address + width <= va + pages * 0x4000]
        if len(matches) != 1:
            raise Missing(("unique published region", hex(address), width, len(matches)))
        return matches[0]

    def read(self, address, width):
        return self.physical(self.locate(address, width), width)


def cpu_nodes(view, tree, known):
    """Traverse wire headers; read only names and immediate CPU identities.

    Unrelated property values are skipped. The previously established complete
    byte extent, rather than the larger DT reservation, bounds every read.
    """
    result = []

    def get(offset, width):
        if offset < 0 or width < 0 or offset + width > known:
            raise Missing(("known ADT extent", offset, width, known))
        return view.read(tree + offset, width)

    def node(offset, parent):
        start = offset
        properties, children = struct.unpack("<II", get(offset, 8))
        offset += 8
        name, selected = None, {}
        for _ in range(properties):
            header = get(offset, 36)
            key = header[:32].split(b"\0", 1)[0].decode("ascii")
            width, = struct.unpack_from("<I", header, 32)
            if width & 0x80000000:
                raise Missing(("runtime ADT length", offset, width))
            end = (offset + 36 + width + 3) & ~3
            if end > known:
                raise Missing(("known ADT property extent", offset, width, known))
            if key == "name":
                name = get(offset + 36, width).split(b"\0", 1)[0].decode("ascii")
            elif parent == "/device-tree/cpus" and key in ("cpu-id", "reg", "state"):
                selected[key] = get(offset + 36, width)
            offset = end
        if name is None:
            raise Missing(("ADT node name", start))
        path = parent + "/" + name
        if parent == "/device-tree/cpus":
            if not selected.get("reg") or not selected.get("cpu-id"):
                raise Missing(("CPU reg/cpu-id", path))
            result.append(dict(path=path, offset=start,
                               reg=int.from_bytes(selected["reg"], "little"),
                               cpu_id=int.from_bytes(selected["cpu-id"], "little"),
                               state=selected.get("state", b"").split(b"\0", 1)[0].decode("ascii")))
        for _ in range(children):
            offset = node(offset, path)
        return offset

    end = node(0, "")
    if end != known:
        raise Missing(("previously established complete ADT extent", end, known))
    if not result:
        raise Missing("saved /cpus declarations")
    return result


def registration(path, actor, base, record):
    """Extract only two ordinary retired CPU identity stores, not CPU banks."""
    suffix = "target.json.gz" if actor == "target" else "C-v1/C.json.gz"
    saved = source.load(path / suffix)
    evidence = []
    for offset, width, pc_offset in ((0xDC0, 8, 0x72FA4), (0xDC8, 2, 0x72FA0)):
        matches = [(access, physical) for access, physical in
                   zip(saved["accesses"], saved["translated_accesses"], strict=True)
                   if access[:4] == ["w", base + pc_offset, record + offset, width]]
        if len(matches) != 1:
            raise Missing(("ordinary CPU registration store", hex(pc_offset), len(matches)))
        access, physical = matches[0]
        value = int.from_bytes(bytes.fromhex(access[4]), "little")
        evidence.append(dict(pc_offset=hex(pc_offset), record_offset=hex(offset),
                             physical=physical["PA"], width=width, value=value))
    return evidence


def load_boot_cpu(phase, actor):
    """Return ASSOCIATED or UNKNOWN from a constructor/exit actor's own data."""
    if phase not in ("constructor", "exit") or actor not in ("target", "C"):
        raise ValueError("phase must be constructor/exit and actor target/C")
    try:
        root = source.ROOT if phase == "constructor" else source.EXIT / "exit"
        case = source.load(root / "input.json.gz")
        suffix = "target.json.gz" if actor == "target" else "C-v1/C.json.gz"
        saved = source.load(root / suffix)
        base = case["barrier_image_base"]
        events = [event for event in saved.get("architecture_events", [])
                  if event.get("source_register") == "TPIDR_GL2"]
        values = {event["value"] for event in events if event.get("known")}
        if not events or len(values) != 1 or any(not event.get("known") for event in events):
            raise Missing("one known current CPU record across the saved ordinary thread-pointer reads")
        record, = values
        # The previous physical-only slots comparison is an accepted input.
        slots = source.load(source.handoff.LIVE / "monitor-physical-slots/checks.json")
        rows = slots["phases"][phase]
        if rows["status"] != "PASS_COMPLETE":
            raise Missing("complete saved slot publication")
        selected = [row for row in rows["decoded"] if int(row["record"], 16) == record]
        if len(selected) != 1:
            raise Missing(("unique published slot for current record", len(selected)))
        slot = selected[0]["index"]
        # This is the constructor's recorded ordinary predecessor branch.
        # Its CPU lookup's retired stores are compared with each later image.
        predecessor = case["constructor_ABI"] if phase == "constructor" else case["boot_entry_file_ABI_input"]
        parent = Path(predecessor["parent"])
        lookup = parent.parents[2] / "cpu/lookup"
        produced = registration(lookup, actor, base, record)
        reader, options, _ = source.install(phase, actor)
        with closing(reader):
            view = PhysicalView(reader, options)
            table, count = struct.unpack("<QI", view.read(options.args + 0x150, 12))
            entry, = struct.unpack("<Q", view.read(table + slot * 8, 8))
            if table != int(rows["table"], 16) or count != rows["declared_slots"] or entry != record + 0x438:
                raise Missing("same actor's current record in its published slot word")
            for store in produced:
                offset = int(store["record_offset"], 16)
                if view.locate(record + offset, store["width"]) != store["physical"]:
                    raise Missing("registration store's same physical record")
                actual = int.from_bytes(view.read(record + offset, store["width"]), "little")
                if actual != store["value"]:
                    raise Missing("retained ordinary registration value")
            affinity, ordinal = [row["value"] for row in produced]
            tree, = struct.unpack("<Q", view.read(options.args + 8, 8))
            known = source.load(source.handoff.LIVE / "monitor-input/checks.json")["phases"][phase]["known_tree_bytes"]
            nodes = cpu_nodes(view, tree, known)
            matches = [node for node in nodes if node["reg"] == affinity]
            if len(matches) != 1:
                raise Missing(("unique saved /cpus reg match", affinity, len(matches)))
            node = matches[0]
            for store in produced:
                store["physical"] = hex(store["physical"])
            return dict(status="ASSOCIATED", slot=slot, preallocated_slots=count,
                        unknown_runtime_state_slots=[index for index in range(count) if index != slot],
                        record=hex(record), registered_affinity=affinity,
                        registration_ordinal=ordinal, cpu_id=node["cpu_id"],
                        cpu_node=node["path"], declared_state=node["state"],
                        current_record_reads=[dict(pc_offset=hex(event["pc"] - base),
                                                  source="TPIDR_GL2", value=hex(event["value"]))
                                              for event in events],
                        registration_stores=produced, cpu_nodes=len(nodes),
                        known_tree_bytes=known, physical_reads=view.reads,
                        source_snapshot=str((root / suffix).relative_to(source.handoff.Q)),
                        registration_snapshot=str((lookup / suffix).relative_to(source.handoff.Q)))
    except (Missing, KeyError, FileNotFoundError, ValueError) as error:
        return dict(status="UNKNOWN", missing=str(error))
