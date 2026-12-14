"""New direct GENTER source scope; explicit software-cold fixtures, no guest."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

try:
    from . import sptm_entry_sprr_source as source
    from .sptm_genter_source import GenterSource, OUTPUT, genter_abi
except ImportError:
    import sptm_entry_sprr_source as source
    from sptm_genter_source import GenterSource, OUTPUT, genter_abi


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def runtime():
    values = {"SYS_SCTLR_EL12": 0, "SYS_TCR_EL12": 0, "SYS_MAIR_EL12": 0,
              "CPACR_EL12": 0, "SYS_SMCR_EL12": 0, "CNTKCTL_EL12": 0,
              "SYS_TTBR0_EL12": 0x3000000000, "SYS_TTBR1_EL12": 0x3000004000,
              "HCR_EL2": 0x80000000, "SYS_HFGITR_EL2": 0,
              "SYS_SPSR_EL12": 5, "SYS_ELR_EL12": 0x10001000,
              "SYS_ESR_EL12": 0, "SYS_FAR_EL12": 0, "SYS_AFSR1_EL12": 0}
    return source.RuntimeArchInputs(registers=values, writable=set(values) | {"SYS_VBAR_EL12"},
        sysops={"dsb ishst", "tlbi vmalle1", "dsb nsh", "isb"},
        symbols={"hv_sprr_vectors": 0x100000008000}, capabilities={"supports_gxf": 0},
        provenance="explicit-new-direct-GENTER-software-cold-MMU-off-fixture")


def prepare(cpu, host, stored, entry):
    """Use actual existing source producers, assigning no completed CPU field."""
    calls = [cpu.call("sysreg", host, register="SPRR_CONFIG_EL1", value=0xFB),
             cpu.call("sysreg", host, register="GXF_CONFIG_EL1", value=1)]
    cpu.enable_gxf_stored(stored)
    calls += [cpu.call("guest_gxf_stored", host, register="GXF_ENTER_EL1", value=entry),
              cpu.call("guest_gxf_stored", host, register="GXF_ABORT_EL1", value=entry + 0x7000)]
    assert all(call["completed"] for call in calls)
    return calls


def execute(out):
    library = source.OUTPUT / "source_adapter.so"
    if not library.is_file():
        raise FileNotFoundError("existing pinned SourceSPRR library required: " + str(library))
    evidence = dict(source_pin=source.PIN, cases={}, guest_executed=False,
                    fixture="explicit software-cold CPU/host pairs; extension allocates neither",
                    abi=genter_abi(0xFFFFFE001806B8AC))
    for index, name in enumerate(("A", "B", "missing-ordering", "missing-PAC-read")):
        with source.SourceSPRR(library, software_cold=True) as cpu:
            host = runtime()
            entry = 0xFFFFFE001806B838 + index * 0x100000
            setup = prepare(cpu, host, out / "stored", entry)
            handle, before, events = cpu.handle, cpu.state(), copy.deepcopy(host.events)
            extension = GenterSource(cpu, out / "extension")
            attached = extension.state()
            stable = cpu.handle == handle and cpu.state() == before and host.events == events
            no_runtime = extension.call(None, spsr=5, elr=evidence["abi"]["elr"], sp_el1=0xA000)
            if name == "missing-ordering":
                host.sysops.remove("dsb ishst")
            elif name == "missing-PAC-read":
                host.registers.pop("SYS_SCTLR_EL12")
            host_before = dict(host.registers)
            inputs = dict(spsr=5 if name != "B" else 4,
                          elr=evidence["abi"]["elr"] + index * 0x100000,
                          sp_el1=0xA000 + index * 0x1000)
            result = extension.call(host, **inputs)
            row = dict(setup=setup, attached=attached, attached_without_mutation=stable,
                       no_runtime=no_runtime, inputs=inputs, result=result,
                       host_before=host_before, host_after=dict(host.registers),
                       owner_state=cpu.state(), stored_entry=entry,
                       handle_retained=cpu.handle == handle)
            if not result["completed"]:
                row["retry"] = extension.call(host, **inputs)
                row["owner_retry"] = cpu.call("prepare", host)
            evidence["cases"][name] = row
    with source.SourceSPRR(library) as cpu:
        host = runtime()
        before, handle = cpu.state(), cpu.handle
        extension = GenterSource(cpu, out / "extension")
        result = extension.call(host, spsr=5, elr=evidence["abi"]["elr"], sp_el1=0xA000)
        evidence["native"] = dict(result=result, state_before=before, state_after=extension.state(),
                                  events=host.events, handle_retained=cpu.handle == handle)
    return evidence


def checks(evidence):
    result = {"raw_imm_and_ELR": evidence["abi"]["immediate"] == 0 and
              evidence["abi"]["hvc_immediate"] == 0x1420 and
              evidence["abi"]["patched_hvc_word"] == 0xD4028402 and
              evidence["abi"]["elr"] == 0xFFFFFE001806B8B0}

    def clean(value):
        if isinstance(value, dict):
            return not ({"actor", "path", "handle"} & value.keys()) and all(map(clean, value.values()))
        return all(map(clean, value)) if isinstance(value, list) else True

    normal_events = [("sysop", "dsb ishst"), ("sysop", "tlbi vmalle1"),
                     ("sysop", "dsb nsh"), ("sysop", "isb"),
                     ("mrs", "SYS_SCTLR_EL12"), ("msr", "SYS_SCTLR_EL12"), ("sysop", "isb")]
    for name, row in evidence["cases"].items():
        r, inputs = row["result"], row["inputs"]
        result[name + "_attached_existing"] = row["attached_without_mutation"] and row["handle_retained"]
        result[name + "_requires_runtime"] = not row["no_runtime"]["completed"] and row["no_runtime"]["pending"]["name"] == "EXISTING_RUNTIME_ARCH_INPUTS_REQUIRED"
        result[name + "_clean_state"] = clean(r["state"])
        result[name + "_original_links"] = (r["state"]["context"] == "SPTM" and
            r["state"]["active_mmu"] == "mmu_el20" and r["state"]["exc"][0]["sp"] == inputs["sp_el1"] and
            r["state"]["exc"][1]["spsr"] == (9 if inputs["spsr"] == 5 else 8) and
            r["state"]["exc"][1]["elr"] == inputs["elr"] and r["state"]["exc"][1]["esr"] == 0xFE010000 and
            not(r["state"]["exc"][1]["aspsr"] & 1) and r["frame"]["sp_el1"] == 0)
        result[name + "_no_shadow_or_TTBR"] = r["state"]["current_shadows_present"] == [False, False] and not any(
            e["name"].startswith("SYS_TTBR") or e["kind"] == "dependency" for e in r["events"])
        if name in ("A", "B"):
            result[name + "_completed_original"] = r["completed"] and r["pending"] is None
            result[name + "_real_events"] = [(e["kind"], e["name"]) for e in r["events"]] == normal_events
            result[name + "_returned_frame"] = r["frame"] == dict(spsr=0x3C5, elr=row["stored_entry"], sp_el1=0)
            result[name + "_owner_observes_same"] = row["owner_state"]["context"] == "SPTM" and row["owner_state"]["exc"] == r["state"]["exc"]
        else:
            frontier = "dsb ishst" if name == "missing-ordering" else "SYS_SCTLR_EL12"
            result[name + "_strict_frontier"] = not r["completed"] and r["pending"]["name"] == frontier and r["events"][-1]["value"] is None
            result[name + "_terminal"] = (row["retry"]["pending"]["name"] == "SOURCE_CONTINUATION_REQUIRED" and
                row["owner_retry"]["pending"]["name"] == "SOURCE_CONTINUATION_REQUIRED" and not row["retry"]["events"] and
                row["retry"]["frame"] == r["frame"])
    native = evidence["native"]
    result["native_unknown"] = (not native["result"]["completed"] and native["result"]["pending"]["name"] == "UNKNOWN_NATIVE_CPU_CONTEXT" and
        native["state_before"] == native["state_after"] and not native["events"] and native["handle_retained"])
    return dict(status="PASS_GENTER_SOURCE" if all(result.values()) else "FAIL_GENTER_SOURCE", checks=result,
                source_pin=source.PIN, guest_executed=False, native_context="unknown")


def check(out=OUTPUT):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    raw = out / "source-original.json"
    if raw.exists():
        evidence = json.loads(raw.read_text(encoding="utf-8"))
    else:
        evidence = execute(out)
        save(raw, evidence)
    result = checks(evidence)
    save(out / "checks.json", result)
    print(json.dumps(dict(status=result["status"], checks=len(result["checks"]), output=str(out))))
    if not all(result["checks"].values()):
        raise AssertionError([name for name, passed in result["checks"].items() if not passed])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    check(parser.parse_args().output)
