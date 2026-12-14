"""Publish the current SPTM debug link using its actual three-word writer.

This explicit constructor-fragment ABI forks each saved actor's own physical
RAM. The continuous main remains paused at 74F90.
"""

import argparse
import copy
import ctypes as C
from pathlib import Path
import struct
import subprocess

import sptm_entry_slot_cpu_stacks_check as stacks
from vnode_reference_check import Action, Bus, U, compressed, load, save

ENTRY, END = 0x75E6C, 0x75E78
PARENT = stacks.SOURCE / "stacks/all-stacks"


def arguments(case):
    """The real preceding ADR names static Args; no old-domain ABI address."""
    reader = stacks.f.LoaderBacking(case["plan"])
    try:
        word = struct.unpack("<I", reader.read(stacks.f.pa(case, 0x75E40), 4))[0]
    finally:
        reader.close()
    assert word & 0x9F00001F == 0x10000009
    immediate = ((word >> 5 & 0x7FFFF) << 2) | (word >> 29 & 3)
    if immediate & 0x100000:
        immediate -= 0x200000
    return stacks.f.base(case) + 0x75E40 + immediate


def component(case, saved, *, original):
    saved = copy.deepcopy(saved)
    base, dest = stacks.f.base(case), arguments(case)
    assert saved.get("stop", saved.get("result", {}).get("stop")) == base + 0x74F90
    saved["stop"] = base + ENTRY
    if original:
        saved["frame"]["pc"] = base + ENTRY
        saved["frame"]["x"][9] = dest
    else:
        saved["result"]["stop"] = base + ENTRY
        saved["final_state"]["x"][9] = dest
        saved["final_state"]["known_mask"] |= 1 << 9
    saved["component_abi"] = dict(actual_main=False, paused_main=hex(base + 0x74F90),
        input_register="X9", value=hex(dest), source_instruction=hex(base + 0x75E40),
        role="static Args address from the preceding ADR; other constructor blocks pending")
    return saved


def reference(case, saved, out):
    here = Path(__file__).resolve().parent
    so = out / "reference.so"
    command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
               str(here / "sptm_debug_publication.c"), "-o", str(so)]
    build = subprocess.run(command, capture_output=True, text=True)
    (out / "build.log").write_text(build.stdout + build.stderr)
    assert build.returncode == 0, build.stderr
    fn = C.CDLL(str(so.resolve())).vm_sptm_debug_publication
    state_type = stacks.serial.State
    from sptm_boot_allocate_relocated_check import Result
    result_type = Result
    fn.argtypes = [C.POINTER(Bus), U, U, C.POINTER(state_type),
                   C.POINTER(result_type), C.POINTER(state_type)]
    d = stacks.restore(case, saved, ENTRY)
    rows, paths, events, errors = [], [], [], []

    @Action
    def action(_, kind, pc, operand, value):
        errors.append([kind, pc, operand])
        return 0

    try:
        bus = stacks.live.data_bus(d, rows, paths, errors, action)
        entry = stacks.live.regions.state_from(saved["final_state"], state_type)
        r, final = result_type(), state_type()
        status = fn(C.byref(bus), stacks.f.base(case), stacks.f.base(case) + ENTRY,
                    C.byref(entry), C.byref(r), C.byref(final))
        own = stacks.snapshot(d, saved, rows, paths, events, final.nzcv)
        dump = stacks.f.main.image.vr.pl.serial
        own.update(result=dump(r), final_state=dump(final), errors=errors,
                   strict=[[status, r.stop, r.missing, r.width]] if status else [],
                   original_state_imported=False, actual_main=False)
        return own
    except BaseException:
        d.main_reader.close()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    a = parser.parse_args()
    out = a.parent / "debug-publish"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    if (co / "checks.json").exists():
        print(load(co / "checks.json"))
        return
    case = load(a.parent.parent / "input.json.gz")
    case["helper_ranges"] += [[ENTRY, END]]
    case.update(context_scope="current physical RAM debug-header publication fragment",
                actual_main=False, main_pause=0x74F90)
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert load(out / "input.json.gz") == case
    save(out / "experiment.json", dict(
        hypothesis="the real Args+60 writer publishes the current main's already-produced debug table",
        expected="three original words, one physical 8B store, preserved root/keys/stack/known CPU",
        reject="old linked-domain pointers, prior constructor completion or guarded-return claim",
        actual_main=False, entry=hex(stacks.f.base(case) + ENTRY),
        caller_args=hex(arguments(case)), source=str(a.parent)))
    tp = out / "target.json.gz"
    if not tp.exists():
        original = component(case, load(a.parent / "target.json.gz"), original=True)
        compressed(out / "component-original-input.json.gz", original)
        compressed(tp, dict(stacks.original(case, original, ENTRY, END), actual_main=False))
    cp = co / "C.json.gz"
    if not cp.exists():
        saved = component(case, load(a.parent / "C-v1/C.json.gz"), original=False)
        compressed(co / "component-C-input.json.gz", saved)
        compressed(cp, reference(case, saved, co))
    target, own = load(tp), load(cp)
    assert not own["errors"], own["errors"]
    summary = stacks.init.cpu.compare_state(target, own)
    base = stacks.f.base(case)
    assert target["instructions"] == 3
    assert target["accesses"] == [["w", base + 0x75E74, arguments(case) + 0x60,
                                  8, (base + 0x65000).to_bytes(8, "little").hex()]]
    assert own["result"]["stop"] == base + END and own["result"]["writes"] == 1
    summary.update(status="PASS_CURRENT_DEBUG_PUBLICATION_ABI", actual_main=False,
                   paused_main=hex(base + 0x74F90), args=hex(arguments(case)),
                   debug_header=hex(base + 0x65000))
    save(co / "checks.json", summary)
    print(summary, flush=True)


if __name__ == "__main__":
    main()
