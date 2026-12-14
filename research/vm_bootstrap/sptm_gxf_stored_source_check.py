"""Direct, offline checks for the explicit pinned m1n1 GXF stored extension.

No guest execution or old source test scope is entered. The two software CPU
handles and host banks below belong to this test; enabling an extension creates
neither. Native hardware context remains unknown.
"""
from __future__ import annotations

import argparse
import ctypes as C
import json
from pathlib import Path

import sptm_entry_sprr_source as source

OUTPUT = source.Q / "sptm-gxf-stored-source"
REGISTERS = ("GXF_ENTER_EL1", "GXF_ABORT_EL1")
VALUES = {
    "A": dict(zip(REGISTERS, (0xFFFFFE00186EF838, 0x0123456789ABCDEF))),
    "B": dict(zip(REGISTERS, (0xFEDCBA9876543211, 0x1111222233334445))),
}


def _write(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _genter_extractability(out):
    """Archive original bodies and dependencies, without making them callable."""
    path = source.SOURCE_DIR / source.FILES["src/hv/hv_sprr.c"]
    text = path.read_text(encoding="utf-8")
    bodies = []
    rows = []
    for name in ("hv_gxf_genter", "hv_sprr_switch_world", "sprr_switch_mmu"):
        line, body = source._function(text, name)
        bodies.append(f'#line {line} "src/hv/hv_sprr.c"\n' + body)
        rows.append(dict(name=name, first_line=line,
                         last_line=line + body.count("\n") - 1))
    (out / "genter-original-extracts.c.txt").write_text("\n".join(bodies), encoding="utf-8")
    receipt = dict(source_pin=source.PIN, source_file=str(path), extracts=rows,
        GENTER_exposed=False, GENTER_executed=False,
        dependencies={
            "hv_gxf_genter": ["live exc_info ctx", "sprr_virtual_pstate", "sprr_guarded",
                              "hv_sprr_switch_world", "sprr_update_pac"],
            "hv_sprr_switch_world": ["SP1 context projection", "sprr_switch_mmu",
                                     "hv_sprr_switch_tables"],
            "sprr_switch_mmu": ["source MMU/key/host state", "shadow inventory",
                                "hv_sprr_build if source SCTLR.M=1"],
        },
        next_boundary="No ctx/GENTER dispatch bridge exported; MMU-on hv_sprr_build stays unavailable.",
        actual_CPU_roots="not accessed or replaced")
    _write(out / "genter-extractability.json", receipt)
    return receipt


def _execute(out):
    library = source.OUTPUT / "source_adapter.so"
    if not library.is_file():
        raise FileNotFoundError("existing default source library required: " + str(library))
    evidence = dict(source_pin=source.PIN, existing_library=str(library), actors={},
                    source_operation="original VREG_STORED cases", guest_executed=False)
    with source.SourceSPRR(library, software_cold=True) as a, \
         source.SourceSPRR(library, software_cold=True) as b:
        cpus = {"A": a, "B": b}
        hosts = {key: source.RuntimeArchInputs(registers={"SCTLR_EL1": 0xC8002000},
                   provenance="explicit-test-existing-host-bank-" + key) for key in cpus}
        evidence["distinct_handles"] = a.handle != b.handle
        for key, cpu in cpus.items():
            host = hosts[key]
            before = cpu.state()
            old_handle = cpu.handle
            missing = cpu.call("guest_gxf_stored", host, register=REGISTERS[0], is_read=True)
            enabled = cpu.enable_gxf_stored(out / "stored-v1")
            initial = cpu.gxf_stored_state()
            no_runtime = cpu.call("guest_gxf_stored", register=REGISTERS[0], is_read=True)
            calls = []
            for name, value in VALUES[key].items():
                calls.append(cpu.call("guest_gxf_stored", host, register=name, value=value))
                calls.append(cpu.call("guest_gxf_stored", host, register=name, is_read=True))
            slots = {name: C.c_uint64.from_address(
                cpu.handle + enabled["fields"][name]["offset"]).value for name in REGISTERS}
            evidence["actors"][key] = dict(before=before, missing=missing, enabled=enabled,
                initial=initial, no_runtime=no_runtime, calls=calls,
                direct_cpu_fields=slots, after=cpu.state(),
                final=cpu.gxf_stored_state(), handle_unchanged=cpu.handle == old_handle,
                host_events=list(host.events), host_registers=dict(host.registers))
        evidence["after_b_A_snapshot"] = a.gxf_stored_state()
    with source.SourceSPRR(library) as native:
        host = source.RuntimeArchInputs(registers={"SCTLR_EL1": 0xC8002000})
        handle = native.handle
        result = native.call("guest_gxf_stored", host, register=REGISTERS[0], is_read=True)
        try:
            native.enable_gxf_stored(out / "stored-v1")
        except RuntimeError as error:
            enable_error = str(error)
        else:
            enable_error = None
        evidence["native"] = dict(call=result, snapshot=native.gxf_stored_state(),
            enable_error=enable_error, handle_unchanged=native.handle == handle,
            host_events=host.events, host_registers=host.registers)
    return evidence


def _checks(evidence):
    checks = {"distinct_handles": evidence["distinct_handles"]}
    for key, row in evidence["actors"].items():
        enabled = row["enabled"]
        checks[key + "_explicit_opt_in"] = (
            not row["missing"]["completed"] and
            row["missing"]["pending"]["name"] == "SOURCE_GXF_STORED_CASES_NOT_ENABLED")
        checks[key + "_existing_handle"] = row["handle_unchanged"] and not enabled["new_cpu_allocated"]
        checks[key + "_existing_host"] = (not enabled["new_host_bank_allocated"] and
            row["host_events"] == [] and row["host_registers"] == {"SCTLR_EL1": 0xC8002000})
        checks[key + "_requires_runtime"] = (
            not row["no_runtime"]["completed"] and
            row["no_runtime"]["pending"]["name"] == "EXISTING_RUNTIME_ARCH_INPUTS_REQUIRED")
        checks[key + "_separate_fields"] = enabled["fields"][REGISTERS[0]]["offset"] != enabled["fields"][REGISTERS[1]]["offset"]
        checks[key + "_original_cold_fields"] = row["initial"]["values"] == dict.fromkeys(REGISTERS, 0)
        calls = row["calls"]
        checks[key + "_writes_reads"] = all(call["completed"] and not call["events"] for call in calls) and all(
            calls[2*i+1]["result"] == VALUES[key][name] for i, name in enumerate(REGISTERS))
        checks[key + "_actual_fields"] = row["direct_cpu_fields"] == row["final"]["values"] == VALUES[key]
        checks[key + "_default_state_unchanged"] = row["before"] == row["after"]
    checks["handle_isolation"] = evidence["after_b_A_snapshot"]["values"] == VALUES["A"]
    native = evidence["native"]
    checks["native_unknown"] = (not native["call"]["completed"] and
        native["call"]["pending"]["name"] == "UNKNOWN_NATIVE_CPU_CONTEXT" and
        not native["snapshot"]["completed"] and
        native["snapshot"]["pending"]["name"] == "UNKNOWN_NATIVE_CPU_CONTEXT" and
        native["enable_error"] is not None and native["handle_unchanged"] and
        native["host_events"] == [] and native["host_registers"] == {"SCTLR_EL1": 0xC8002000})
    return dict(status="PASS_GXF_STORED_SOURCE" if all(checks.values()) else "FAIL_GXF_STORED_SOURCE",
                checks=checks, GENTER_executed=False, guest_executed=False)


def check(out=OUTPUT):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    raw = out / "source-original.json"
    if raw.exists():
        evidence = json.loads(raw.read_text(encoding="utf-8"))
    else:
        evidence = _execute(out)
        _write(raw, evidence)
    _genter_extractability(out)
    result = _checks(evidence)
    _write(out / "checks.json", result)
    print(json.dumps(dict(status=result["status"], output=str(out), checks=len(result["checks"]))))
    if result["status"] != "PASS_GXF_STORED_SOURCE":
        raise AssertionError(result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    check(parser.parse_args().output)
