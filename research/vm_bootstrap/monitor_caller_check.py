"""Explicit75E3C caller ABI using an actually published current CPU record.

Executes the real75E48 initialization through76024, then the existing ordinary
shared suffix through760F0. Retained TPIDR_EL2 is an ABI input source, without
equating it with either unexecuted75E18/75E20 system-register result. Prior
constructor guard/prologue and final timer/return remain separate boundaries.
"""
import copy
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import monitor_image_args_check as image_args
import monitor_preamble_check as preamble
from sptm_shared_export_relocated_check import Result as SharedResult
from vnode_reference_check import U, Bus, Action

cpu, State, Result = image_args.cpu, image_args.State, image_args.Result
HERE, Q = preamble.HERE, preamble.Q
OUT = Q / "sptm-boot-region-transition-live/monitor-caller"
ENTRY, ARGS_END, SHARED_END = 0x75E3C, 0x76024, 0x760F0


def serial_state(state):
    return dict(x=list(state.x), **{key: getattr(state, key) for key in
                ("known_mask", "sp", "nzcv", "sp_known", "nzcv_known")})


def prepare(case, actor):
    base = cpu.f.base(case)
    relative = "target.json.gz" if actor == "target" else "C-v1/C.json.gz"
    path = preamble.PUBLISHER / relative
    saved = copy.deepcopy(cpu.load(path))
    frame = saved["frame"] if actor == "target" else saved["final_state"]
    record = saved["architecture"]["registers"]["tpidr_el2"]
    first_page_path = preamble.PUBLISHER.parent.parent / "first-page" / relative
    first_page = cpu.load(first_page_path)
    (publication,) = [row for row in first_page["architecture_events"]
                      if row["kind"] == 13 and row["pc"] == base + 0x896C4]
    assert publication["operand"] == record
    init_path = preamble.PUBLISHER.parent.parent.parent / relative
    initializer = cpu.load(init_path)
    (arena_store,) = [row for row in initializer["accesses"]
                     if row[0] == "w" and row[1] == base + 0x89E18]
    assert arena_store[2:4] == [record + 0xE38, 8]
    projection = preamble.producer.Projection(case, saved, path)
    try:
        arena = projection.read(record + 0xE38, 8, "actual retained CPU arena")
        assert arena.hex() == arena_store[4]
    finally:
        projection.close()
    before = {str(i): hex(frame["x"][i]) for i in (8, 9, 19, 20)}
    # Explicit new component input, bound to an existing actual publication.
    # No preceding MRS is executed or assigned this value.
    frame["x"][8] = record
    if actor == "target":
        frame["pc"] = base + ENTRY
    else:
        frame["known_mask"] |= 1 << 8
        saved["result"]["stop"] = base + ENTRY
    saved["stop"] = base + ENTRY
    return saved, dict(source=str(path), entry=hex(base + ENTRY),
                       X8_input=hex(record), current_record_publication=str(first_page_path),
                       current_record_instruction=hex(publication["pc"]),
                       arena_source=str(init_path), arena_store_instruction=hex(arena_store[1]),
                       actual_arena=hex(int.from_bytes(arena, "little")),
                       previous_debug_publish_registers=before,
                       input_changes={"PC": hex(base + ENTRY), "X8": hex(record)},
                       SP=hex(frame["sp"]), actual_main=False)


def observed_actions(domain, events, errors, register_read=None):
    @Action
    def action(_, kind, pc, operand, output):
        try:
            if kind == 12 and register_read is not None:
                event = register_read(domain, pc, operand)
                events.append(event)
                output[0] = event["value"]
                return 1
            assert kind in (17, 18)
            modifier = output[0]
            value = cpu.dt.pauth_step(domain, kind, pc, operand, modifier)
            events.append(cpu.dt.event(domain, pc, kind, operand, modifier, value))
            output[0] = value
            return 1
        except Exception as error:
            errors.append((hex(pc), str(error)))
            return 0

    return action


def reference(case, saved, fn, start, *, shared=False):
    domain = cpu.prior.restore(case, saved, start)
    rows, paths, events, errors = [], [], [], []
    bus = cpu.prior.data_bus(domain, rows, paths, errors, observed_actions(domain, events, errors))
    entry = cpu.prior.regions.state_from(saved["final_state"], State)
    result, final = (SharedResult() if shared else Result()), State()
    try:
        if shared:
            status = fn(C.byref(bus), cpu.f.base(case), cpu.f.base(case) + start,
                        C.byref(entry), 8, C.byref(result), C.byref(final))
        else:
            status = fn(C.byref(bus), cpu.f.base(case), C.byref(entry), C.byref(result), C.byref(final))
        assert not errors, errors
        assert status == result.status == 0, (status, hex(result.stop), hex(result.missing))
        snapshot = cpu.dt.checkpoint(domain, saved, rows, paths, events)
        snapshot.update(final_state=serial_state(final), stop=result.stop)
        return snapshot, final, result
    finally:
        domain.main_reader.close()


def compare(target, own, state, result):
    for key in ("accesses", "translated_accesses", "architecture_events"):
        assert target[key] == own[key], (key, next((i for i, (a, b) in
               enumerate(zip(target[key], own[key])) if a != b), None))
    assert cpu.prior.memory_runs(target["overlays"]) == cpu.prior.memory_runs(own["overlays"])
    known = [i for i in range(31) if state.known_mask >> i & 1]
    assert all(state.x[i] == target["frame"]["x"][i] for i in known)
    assert state.sp == target["frame"]["sp"]
    if state.nzcv_known:
        assert state.nzcv == target["frame"]["nzcv"]
    assert result.stop == target["stop"]
    assert result.reads + result.writes == len(own["accesses"])
    assert result.actions == len(own["architecture_events"])
    return dict(original_words=target["instructions"], ordered_accesses=len(own["accesses"]),
                applicable_RAM_bytes=sum(len(row["data"]) // 2 for row in own["overlays"]),
                known_GPRs=known, actions=result.actions, stop=hex(result.stop))


def save_execution(name, target, own):
    preamble.write(OUT / (name + "-target.json"), {key: target[key] for key in
                   ("instructions", "stop", "accesses", "translated_accesses", "architecture_events", "fetches")})
    preamble.write(OUT / (name + "-C.json"), {key: own[key] for key in
                   ("stop", "accesses", "translated_accesses", "architecture_events", "final_state")})


def load_caller(actor):
    """Read verified76024 registers and actual Args writes for this actor."""
    if actor not in ("target", "C"):
        raise ValueError("actor must be 'target' or 'C'")
    report = cpu.load(OUT / "checks.json")
    assert report["status"] == "PASS_MONITOR_CALLER"
    return report["actors"][actor]


def shared_input(actor):
    """Return144 actual bytes produced by the same caller's76024 suffix."""
    record = load_caller(actor)
    raw = bytes.fromhex(record["shared_144B"])
    assert len(raw) == 144
    return raw


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    preamble.write(OUT / "experiment.json", dict(
        hypothesis="An explicit75E3C current-record ABI executes the actual75E48 X19 producer "
                   "and supplies all three76024 address registers without patching those outputs.",
        assumptions=["X8 at75E3C is the current record from this actor's actual retained TPIDR_EL2 publication.",
                     "SP and remaining GPRs retain this actor's boot component frame; constructor prologue is outside scope.",
                     "No equality is asserted with unexecuted75E18/75E20 system-register reads; actual_main=false.",
                     "Reuse the existing DT/helper execution provider and current saved roots; supply no service returns."],
        expected="Normal original/C data and frames agree through76024 and its existing shared suffix to760F0."))
    case = copy.deepcopy(cpu.load(preamble.PUBLISHER / "input.json.gz"))
    case["helper_ranges"] += [[ENTRY, SHARED_END], [0x72858, 0x72924], [0x726A0, 0x727C4],
                               [0x6DC94, 0x6DC9C], [0x6BE10, 0x6BEF8]]
    base = cpu.f.base(case)
    with tempfile.TemporaryDirectory(prefix="monitor-caller-") as temporary:
        library_path = Path(temporary) / "caller.so"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC"] + [
            str(HERE / name) for name in ("monitor_caller.c", "monitor_preamble.c", "monitor_image_args.c",
                                         "sptm_debug_header.c", "sptm_shared_export_relocated.c")] + ["-o", str(library_path)]
        build = subprocess.run(command, text=True, capture_output=True)
        (OUT / "build.log").write_text(" ".join(command) + "\n" + build.stdout + build.stderr)
        assert build.returncode == 0, build.stderr
        library = C.CDLL(str(library_path))
        fn = library.vm_monitor_caller
        fn.argtypes = [C.POINTER(Bus), U, C.POINTER(State), C.POINTER(Result), C.POINTER(State)]
        shared_fn = library.vm_sptm_shared_export_state_at_reference
        shared_fn.argtypes = [C.POINTER(Bus), U, U, C.POINTER(State), C.c_uint,
                              C.POINTER(SharedResult), C.POINTER(State)]
        initial_target, target_source = prepare(case, "target")
        initial_own, own_source = prepare(case, "C")
        target = cpu.original(case, initial_target, ENTRY, (ARGS_END, 0x8D558, 0x94A44, 0x94A84))
        assert target["status"] == 0 and target["stop"] == base + ARGS_END
        own, final, result = reference(case, initial_own, fn, ENTRY)
        args_checks = compare(target, own, final, result)
        assert result.query_count == 3
        for index, expected in ((8, base + 0xA5070), (19, base + 0x59000), (20, base + 0x5B000)):
            assert final.x[index] == expected
        save_execution("args", target, own)
        shared_target = cpu.original(case, target, ARGS_END, (SHARED_END,))
        shared_own, shared_state, shared_result = reference(case, own, shared_fn, ARGS_END, shared=True)
        shared_checks = compare(shared_target, shared_own, shared_state, shared_result)
        assert shared_target["stop"] == base + SHARED_END
        save_execution("shared", shared_target, shared_own)
        reports = {}
        for actor, args_snapshot, shared_snapshot, source in (
                ("target", target, shared_target, target_source), ("C", own, shared_own, own_source)):
            projection = preamble.producer.Projection(case, shared_snapshot, "own completed ordinary shared suffix")
            try:
                shared = projection.read(base + 0xA5018 + 0xD0, 144, "actual generated shared144B")
                version, count_pointer, row_pointer = struct.unpack_from("<I4xQQ", shared)
                assert (version, count_pointer, row_pointer) == (3, base + 0xA5A58, base + 0xA5A60)
                actual_rows = struct.unpack("<I", projection.read(count_pointer, 4, "actual current region count"))[0]
                (OUT / (actor + "-shared.bin")).write_bytes(shared)
                frame = args_snapshot.get("frame") or args_snapshot["final_state"]
                patches = [dict(address=hex(address), offset=hex(address - base - 0xA5018),
                                data=raw, instruction=hex(pc)) for snapshot in (args_snapshot, shared_snapshot)
                           for mode, pc, address, width, raw in snapshot["accesses"]
                           if mode == "w" and base + 0xA5018 <= address < base + 0xA5178]
                reports[actor] = dict(source=source, caller_entry=hex(base + ENTRY),
                                     frame_76024={str(i): hex(frame["x"][i]) for i in (8, 19, 20)},
                                     SP_76024=hex(frame["sp"]), args_writes=patches,
                                     shared_144B=shared.hex(), actual_region_rows=actual_rows,
                                     ready_for_shared_suffix=True, actual_main=False,
                                     constructor_system_registers_executed=False,
                                     endpoint=hex(base + SHARED_END))
            finally:
                projection.close()
        assert reports["target"]["frame_76024"] == reports["C"]["frame_76024"]
        assert reports["target"]["shared_144B"] == reports["C"]["shared_144B"]
        assert reports["target"]["args_writes"] == reports["C"]["args_writes"]
    report = dict(status="PASS_MONITOR_CALLER", actors=reports,
                  args_checks=args_checks, shared_checks=shared_checks,
                  source_difference="Old debug-publish75E78 inherits main X19. This explicit75E3C entry "
                                    "loads the produced CPU arena, executes75E40/75E48, and generates X9/X19 itself.",
                  unresolved="Constructor75E14 guard/system-register reads and preceding prologue remain outside the ABI. "
                             "760F0 timer read and final constructor return are not executed.",
                  previous_results_overwritten=False, service_returns_supplied=0,
                  assumptions=cpu.load(OUT / "experiment.json")["assumptions"])
    preamble.write(OUT / "checks.json", report)
    print(report["status"], args_checks, shared_checks, reports["C"]["frame_76024"],
          "shared_bytes", len(shared_input("C")), "rows", reports["C"]["actual_region_rows"])


if __name__ == "__main__":
    main()
