"""Continue the saved75EFC frames through real DT queries and ordinary Args.

Uses the established saved-state execution/provider for existing helpers. Each
actor restores only its own CPU bank, RAM and known frame; no service returns
or system-register inputs are manufactured. Earlier X19 provenance is retained.
"""
import copy
import ctypes as C
from pathlib import Path
import struct
import subprocess
import tempfile

import monitor_preamble_check as preamble
import sptm_entry_slot_cpu_check as cpu
from vnode_reference_check import U, Call, Bus, Action

HERE, Q = preamble.HERE, preamble.Q
OUT = Q / "sptm-boot-region-transition-live/monitor-image-args"
START, END = 0x75EFC, 0x76024
State = cpu.prior.regions.sort.State


class Result(C.Structure):
    _fields_ = [("pending", Call)] + [(key, U) for key in
        "stop missing width reads writes actions query_count".split()] + [
        ("properties", U * 3), ("status", C.c_uint)]


def prepared(case, actor):
    path = preamble.PUBLISHER / ("target.json.gz" if actor == "target" else "C-v1/C.json.gz")
    saved = copy.deepcopy(cpu.load(path))
    execution_path = preamble.OUT / (actor + "-execution.json")
    execution = cpu.load(execution_path)
    previous = preamble.load_preamble(actor)
    frame = saved["frame"] if actor == "target" else saved["final_state"]
    for index, value in execution["final_known_GPRs"].items():
        frame["x"][int(index)] = int(value, 16)
    frame["sp"], frame["nzcv"] = int(execution["SP"], 16), execution["NZCV"]
    if actor == "C":
        frame["known_mask"] = sum(1 << index for index in execution["known_GPRs_compared"])
    else:
        frame["pc"] = cpu.f.base(case) + START
    saved["stop"] = cpu.f.base(case) + START
    if "result" in saved:
        saved["result"]["stop"] = saved["stop"]
    projection = preamble.producer.Projection(case, saved, path)
    try:
        for patch in previous["args_writes"]:
            address, raw = int(patch["address"], 16), bytes.fromhex(patch["data"])
            projection.read(address, len(raw), "own previously verified preamble store")
            physical = projection.reads[-1]["PA"]
            projection.reader.write(physical, raw)
        saved["overlays"] = projection.reader.state()["overlays"]
    finally:
        projection.close()
    return saved, dict(saved_publisher=str(path), frame=str(execution_path),
                       reused_preamble_words=previous["original_words"], preamble_words_reexecuted=0)


def reference(case, saved, fn):
    domain = cpu.prior.restore(case, saved, START)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, output):
        try:
            assert kind in (17, 18)
            modifier = output[0]
            value = cpu.dt.pauth_step(domain, kind, pc, operand, modifier)
            events.append(cpu.dt.event(domain, pc, kind, operand, modifier, value))
            output[0] = value
            return 1
        except Exception as error:
            errors.append((hex(pc), str(error)))
            return 0

    bus = cpu.prior.data_bus(domain, rows, paths, errors, action)
    initial = cpu.prior.regions.state_from(saved["final_state"], State)
    result, final = Result(), State()
    try:
        status = fn(C.byref(bus), cpu.f.base(case), C.byref(initial), C.byref(result), C.byref(final))
        assert not errors, errors
        assert status == result.status == 0, (status, hex(result.stop), hex(result.missing))
        return dict(result=result, final=final, accesses=rows, translated_accesses=paths,
                    architecture_events=events, overlays=domain.main_reader.state()["overlays"])
    finally:
        domain.main_reader.close()


def metadata(case, snapshot, pointers):
    """Independent post-execution data reads; kept outside ordered CPU trace."""
    projection = preamble.producer.Projection(case, snapshot, "own continuation result")
    base = cpu.f.base(case)
    try:
        queries = []
        for name, pointer in zip(("TXM-ro", "BootKC-ro", "BootKC-le"), pointers, strict=True):
            raw = projection.read(pointer, 16, name + " actual property pair")
            physical, length = struct.unpack("<QQ", raw)
            (row,) = [item for item in case["plan"]["rows"] if item["name"] == name]
            assert (physical, length) == (row["base"], row["length"])
            queries.append(dict(name=name, property_pointer=hex(pointer), physical=hex(physical),
                                length=length, loader_source=row["descriptor"]["source"],
                                loader_equal=True))
        debug_header = projection.read(base + 0x65000, 48, "own existing image catalog")
        txm_header = struct.unpack_from("<Q", debug_header, 32)[0]
        magic = projection.read(txm_header, 32, "TXM published actual header")
        width = struct.unpack_from("<I", magic, 20)[0]
        header = magic + projection.read(txm_header + 32, width, "TXM actual load commands")
        firmware = Path(case["plan"]["images"]["TXM"]["path"])
        import monitor_image_catalog_check as catalog
        independent, original_header = catalog.firmware_image(firmware)
        assert header == original_header
        projection.read(txm_header, 1, "TXM header physical origin")
        assert projection.reads[-1]["PA"] == int(queries[0]["physical"], 16)
        identity = dict(uuid=independent["uuid"], source_version=independent["source_version_text"],
                        header=hex(txm_header), header_bytes_equal=True,
                        physical_header_matches_TXM_ro=True, source=str(firmware))
        args = base + 0xA5018
        fields = {hex(offset): hex(int.from_bytes(projection.read(args + offset, size,
                      "completed ordinary descriptor field"), "little"))
                  for offset, size in ((0x20, 8), (0x28, 8), (0x30, 8), (0x38, 4),
                                       (0x40, 8), (0x48, 8), (0x50, 8), (0x58, 8))}
        return queries, identity, fields
    finally:
        projection.close()


def load_image_args(actor):
    """Read the verified Args patches and component frame for this actor.

    X8 and X20 are produced by this continuation. X19 retains its earlier
    component provenance, explicitly reported by X19_matches_constructor.
    """
    if actor not in ("target", "C"):
        raise ValueError("actor must be 'target' or 'C'")
    report = cpu.load(OUT / "checks.json")
    assert report["status"] == "PASS_MONITOR_IMAGE_ARGS"
    return report["actors"][actor]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    preamble.write(OUT / "experiment.json", dict(
        hypothesis="The existing72858/DT implementation can consume each75EFC frame and "
                   "produce ordinary Args through76024 using its own saved loader tree.",
        explicit_assumptions=["Retain the earlier explicit constructor-fragment ABI, actual_main=false.",
                              "Reuse the established saved-state helper execution/provider without new service returns.",
                              "Preserve inherited X19; no earlier constructor system-register input is supplied."],
        expected="Original/C ordered data, own RAM, known CPU and actual DT property pairs agree with loader rows."))
    case = copy.deepcopy(cpu.load(preamble.PUBLISHER / "input.json.gz"))
    case["helper_ranges"] += [[START, END], [0x72858, 0x72924], [0x726A0, 0x727C4],
                               [0x6DC94, 0x6DC9C], [0x6BE10, 0x6BEF8]]
    base, reports = cpu.f.base(case), {}
    with tempfile.TemporaryDirectory(prefix="monitor-image-args-") as temporary:
        library_path = Path(temporary) / "args.so"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                   str(HERE / "monitor_image_args.c"), str(HERE / "sptm_debug_header.c"),
                   "-o", str(library_path)]
        build = subprocess.run(command, text=True, capture_output=True)
        (OUT / "build.log").write_text(" ".join(command) + "\n" + build.stdout + build.stderr)
        assert build.returncode == 0, build.stderr
        library = C.CDLL(str(library_path))
        fn = library.vm_monitor_image_args
        fn.argtypes = [C.POINTER(Bus), U, C.POINTER(State), C.POINTER(Result), C.POINTER(State)]
        saved_target, target_source = prepared(case, "target")
        target = cpu.original(case, saved_target, START, (END, 0x8D558, 0x94A44, 0x94A84))
        assert target["status"] == 0 and target["stop"] == base + END
        # Save the original result before independently running C, excluding
        # saved key banks and unrelated inherited RAM from diagnostic logs.
        preamble.write(OUT / "target-execution.json", {
            key: target[key] for key in ("stop", "instructions", "accesses", "translated_accesses",
                                        "architecture_events", "fetches")})
        saved_own, own_source = prepared(case, "C")
        own = reference(case, saved_own, fn)
        for key in ("accesses", "translated_accesses", "architecture_events"):
            assert target[key] == own[key], (key, next((i for i, (a, b) in
                    enumerate(zip(target[key], own[key])) if a != b), None))
        assert cpu.prior.memory_runs(target["overlays"]) == cpu.prior.memory_runs(own["overlays"])
        final, result, frame = own["final"], own["result"], target["frame"]
        assert result.stop == base + END and result.query_count == 3
        known = [i for i in range(31) if final.known_mask >> i & 1]
        assert all(final.x[i] == frame["x"][i] for i in known)
        assert final.sp == frame["sp"]
        if final.nzcv_known:
            assert final.nzcv == frame["nzcv"]
        assert result.reads + result.writes == len(own["accesses"])
        assert result.actions == len(own["architecture_events"])
        preamble.write(OUT / "C-execution.json", {key: own[key] for key in
                       ("accesses", "translated_accesses", "architecture_events")})
        # Query return pointers come independently from target LDR operands.
        target_pointers = [address for mode, pc, address, width, raw in target["accesses"]
                           if mode == "r" and pc - base in (0x75F00, 0x75F50, 0x75FC0)]
        assert target_pointers == list(result.properties)
        for actor, snapshot, source, pointers in (
                ("target", target, target_source, target_pointers),
                ("C", dict(saved_own, overlays=own["overlays"]), own_source, list(result.properties))):
            queries, identity, fields = metadata(case, snapshot, pointers)
            accesses = target["accesses"] if actor == "target" else own["accesses"]
            patches = [dict(address=hex(address), offset=hex(address - base - 0xA5018), data=raw,
                            instruction=hex(pc)) for mode, pc, address, width, raw in accesses
                       if mode == "w" and base + 0xA5018 <= address < base + 0xA5178]
            entry = saved_target["frame"] if actor == "target" else saved_own["final_state"]
            x19 = frame["x"][19] if actor == "target" else final.x[19]
            assert x19 == entry["x"][19]
            reports[actor] = dict(source=source, stop=hex(base + END), queries=queries,
                                 TXM=identity, args_fields=fields, args_writes=patches,
                                 ordinary_description_complete=True,
                                 registers={str(i): hex(frame["x"][i] if actor == "target" else final.x[i])
                                            for i in (8, 19, 20)},
                                 inherited_X19=hex(x19), constructor_X19=hex(base + 0x59000),
                                 X19_matches_constructor=x19 == base + 0x59000,
                                 ready_for_continuous_shared=False, actual_main=False)
        comparable = lambda r: {key: value for key, value in r.items() if key != "source"}
        assert comparable(reports["target"]) == comparable(reports["C"])
    report = dict(status="PASS_MONITOR_IMAGE_ARGS", actors=reports,
                  new_original_words=target["instructions"], ordered_accesses=len(own["accesses"]),
                  applicable_RAM_bytes=sum(len(row["data"]) // 2 for row in target["overlays"]),
                  known_GPRs_compared=known, existing_helper_actions=result.actions,
                  old_guest_words_reexecuted=0, service_results_supplied=0,
                  boundary="76024 reached. Earlier75E48 X19 constructor provenance remains separate.")
    preamble.write(OUT / "checks.json", report)
    print(report["status"], report["new_original_words"], report["ordered_accesses"],
          reports["C"]["args_fields"], reports["C"]["X19_matches_constructor"])


if __name__ == "__main__":
    main()
