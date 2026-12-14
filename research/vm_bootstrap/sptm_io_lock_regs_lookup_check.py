"""Compare static J717AP configuration lookups on each first-DT recipient.

This is an isolated no-argument parser call. The early DT return supplies
the stack and callee saves. It does not supply a later main caller.
"""
import argparse
import ctypes as C
from pathlib import Path

import sptm_ctrr_finalize_setup_check as setup
import sptm_io_lock_regs_tree_check as source
from vnode_reference_check import Bus, U, compressed, load, save

stacks, f = setup.stacks, setup.f
START, DIAGNOSTIC = setup.START, 0x94A44


class Services(C.Structure):
    _fields_ = [(name, setup.Service) for name in
                ("lookup", "property", "copy", "register_record", "ctrr_record")]


def recipient(case, prior, actor):
    pc = f.base(case) + START
    if actor == "original":
        state = load(prior / "DT-target.json.gz")
        mmu = source.physical.FIRST / "mmu" / (case["name"] + "-target.json.gz")
        architecture = load(mmu)["architecture"]
        keys = state["standard_pauth_keys"]
        frame = state["helper_return"]
        assert frame["pc"] == f.base(case) + 0x73698
        cpu = dict(frame=dict(frame, pc=pc))
    else:
        own = load(prior / "C-v1/reference.json.gz")
        architecture = own["architecture"]
        keys = own["continuation"]["standard_pauth_keys"]
        state = own["continuation"]["continuation"]["continuation"]
        assert state["result"]["stop"] == f.base(case) + 0x73698
        registers = state["entry_registers"]
        registers[30] = state["retab_signed_lr"]
        cpu = dict(final_state=dict(x=registers, sp=state["entry_sp"], sp_known=1,
            known_mask=state["defined_preserved_mask"] | (1 << 30), nzcv=0, nzcv_known=0))
    bank = {name: architecture["registers"][name] for name in ("ttbr0_el1", "ttbr1_el1")}
    return dict(**cpu, stop=pc, architecture=architecture, overlays=state["overlays"],
                standard_pauth_keys=keys, software_cpu_bank_after=bank,
                context_fetch_epoch=architecture["fetch_epoch"], completion=None,
                function_ABI=True, actual_main=False, native_boot_admission=False)


def reference(case, saved, out):
    lib = setup.io.inventory.build(out, ("ctrr_finalize_setup", "io_ranges", "debug_header"))
    services = Services()
    services.lookup = C.cast(lib.vm_sptm_io_lookup_state_reference, setup.Service)
    services.property = C.cast(lib.vm_sptm_io_property_state_reference, setup.Service)
    run_setup = lib.vm_sptm_ctrr_finalize_setup_all_services_reference
    run_setup.argtypes = [C.POINTER(Bus), U, C.POINTER(setup.State), C.POINTER(Services),
                          C.POINTER(setup.Result), C.POINTER(setup.State)]
    run_setup.restype = C.c_int

    def run(bus, base, entry, initial, ret, result, final):
        return run_setup(bus, base, initial, C.byref(services), result, final)

    return stacks.reference(case, saved, START, 0, run, result_type=setup.Result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior", type=Path, default=source.OUT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--targets-only", action="store_true")
    args = parser.parse_args()
    prior = args.prior.resolve()
    out = args.output or prior / "lookup"
    out.mkdir(parents=True, exist_ok=True)
    case = load(prior / "input.json.gz")
    case["helper_ranges"].append([START, 0x78CE4])
    case.update(actual_same_main=False, context_scope="first DT return, isolated configuration lookup")
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert load(out / "input.json.gz") == case
    setup.binding(out)
    tp = out / "target.json.gz"
    if not tp.exists():
        saved = recipient(case, prior, "original")
        compressed(out / "input-state.json.gz", saved)
        data = stacks.original(case, saved, START, DIAGNOSTIC)
        data.update(actual_main=False, function_ABI=True, status=4,
                    strict=[[4, data["stop"], data["stop"], 0]])
        compressed(tp, data)
    target = load(tp)
    base = f.base(case)
    sites = [event["pc"] - base for event in target["fetches"]]
    assert [pc for pc in sites if START <= pc < 0x78CE4 and
            pc in (0x788F8, 0x78920, 0x78958, 0x78C14)] == [0x788F8, 0x78920, 0x78958, 0x78C14]
    assert sites[-1] == 0x78C14 and target["frame"]["x"][30] == base + 0x78C18
    raw = Path("../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload").read_bytes()
    key = target["frame"]["x"][21] - base - 0x4000
    assert raw[key:key+15] == b"aperture-count\0"
    print(dict(words=len(sites), accesses=len(target["accesses"]), last=hex(sites[-1])))
    if args.targets_only:
        return
    assert load(prior / "checks.json")["status"] == "PASS_LOCK_REGS_SOURCE_DT"
    co = out / "C-v1"
    co.mkdir(exist_ok=True)
    cp = co / "C.json.gz"
    if not cp.exists():
        saved = recipient(case, prior, "C")
        compressed(co / "input-state.json.gz", saved)
        compressed(cp, reference(case, saved, co))
    own = load(cp)
    assert not own["errors"], own["errors"]
    report = stacks.init.cpu.compare_state(target, own)
    assert own["result"]["pending"]["pc"] == base + 0x78C14
    report.update(status="PASS_STATIC_AMCC_PROPERTY_BOUNDARY", actual_main=False,
                  function_ABI=True, prior=str(prior), old_guest_words_reexecuted=0,
                  found="/chosen/lock-regs/amcc", missing_property="aperture-count")
    save(out / "checks.json", report)
    save(co / "checks.json", report)
    print(report["status"], report["architecture_events"], report["mutable_bytes"])


if __name__ == "__main__":
    main()
