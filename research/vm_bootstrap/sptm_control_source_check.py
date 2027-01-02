"""New direct control-sidecar scope; no old masked cases or guest execution."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import sptm_control_source as control

source = control.source
OUTPUT = source.Q / "sptm-control-source"


def _execute(out):
    evidence = dict(source_pin=source.PIN, actors={})
    values = {"A": dict(zip(control.TIMERS, (3, 0x0123456789ABCDEF))),
              "B": dict(zip(control.TIMERS, (0xFEDCBA9876543210, 3)))}
    with source.SourceSPRR(source.OUTPUT / "source_adapter.so", software_cold=True) as a, \
         source.SourceSPRR(source.OUTPUT / "source_adapter.so", software_cold=True) as b:
        evidence["distinct_handles"] = a.handle != b.handle
        adapters = {}
        for key, cpu in (("A", a), ("B", b)):
            host = source.RuntimeArchInputs(registers={"SYS_SCTLR_EL12": 0xC8002000})
            before = cpu.state()
            original_handle = cpu.handle
            adapter = control.ControlSource(cpu, out / "sidecar-v1")
            adapters[key] = adapter
            initial = adapter.state()
            ctl_reads = {name: adapter.call(host, register=name, is_read=True) for name in control.CONTROLS}
            calls = []
            for name in control.TIMERS:
                calls.append(adapter.call(host, register=name, value=values[key][name]))
                calls.append(adapter.call(host, register=name, is_read=True))
            evidence["actors"][key] = dict(before=before, after=cpu.state(),
                handle_unchanged=cpu.handle == original_handle, receipt=adapter.receipt,
                initial=initial, ctl_reads=ctl_reads, calls=calls, final=adapter.state(),
                expected_timers=values[key], host_events=host.events, host_registers=host.registers,
                selected_masked_library=cpu._masked_path)
        evidence["A_after_B"] = adapters["A"].state()
    return evidence


def _checks(evidence):
    expected_ctl = dict.fromkeys(control.CONTROLS, 0)
    expected_ctl.update(ACC_CTRR_C_CTL_EL2=0x8000000000000001,
                        ACC_CTRR_D_CTL_EL2=0x8000000000000001,
                        ACC_CTXR_A_CTL_EL2=0xC000000000AA019A,
                        ACC_CTXR_B_CTL_EL2=0xC0000000009A02AA,
                        ACC_CTXR_C_CTL_EL2=0xC000000000AA026A,
                        ACC_CTXR_D_CTL_EL2=0xC000000000AA02A9)
    checks = dict(distinct_handles=evidence["distinct_handles"])
    for key, row in evidence["actors"].items():
        checks[key + "_handle_retained"] = row["handle_unchanged"] and not row["receipt"]["new_cpu_allocated"]
        checks[key + "_existing_host"] = (not row["receipt"]["new_host_bank_allocated"] and
            row["host_events"] == [] and row["host_registers"] == {"SYS_SCTLR_EL12": 0xC8002000})
        checks[key + "_same_masked_sidecar"] = row["selected_masked_library"] == row["receipt"]["library"]
        checks[key + "_default_state_unchanged"] = row["before"] == row["after"]
        checks[key + "_original_ctl_initial_values"] = all(
            row["initial"][name] == value and row["ctl_reads"][name]["completed"] and
            row["ctl_reads"][name]["result"] == value and not row["ctl_reads"][name]["events"]
            for name, value in expected_ctl.items())
        checks[key + "_separate_timer_slots"] = all(row["initial"][name] == 0 for name in control.TIMERS) and all(
            row["final"][name] == row["expected_timers"][name] and
            row["calls"][2*i+1]["result"] == row["expected_timers"][name]
            for i, name in enumerate(control.TIMERS)) and all(call["completed"] for call in row["calls"])
        checks[key + "_ctl_reads_retained_values"] = all(row["final"][name] == value for name, value in expected_ctl.items())
    checks["handle_isolation"] = evidence["A_after_B"] == evidence["actors"]["A"]["final"]
    return dict(status="PASS_CONTROL_SOURCE" if all(checks.values()) else "FAIL_CONTROL_SOURCE",
                checks=checks, guest_executed=False, old_masked_cases_reexecuted=0)


def check(out=OUTPUT):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    raw = out / "source-original.json"
    if raw.exists():
        evidence = json.loads(raw.read_text(encoding="utf-8"))
    else:
        evidence = _execute(out)
        control._save(raw, evidence)
    result = _checks(evidence)
    control._save(out / "checks.json", result)
    print(json.dumps(dict(status=result["status"], checks=len(result["checks"]), output=str(out))))
    if result["status"] != "PASS_CONTROL_SOURCE":
        raise AssertionError(result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    check(parser.parse_args().output)
