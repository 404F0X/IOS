"""New pinned-source scopes only; no firmware/old experiment re-execution."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from research.vm_bootstrap.sptm_entry_sprr_source import OUTPUT, PIN, RuntimeArchInputs, SourceSPRR, build

MASK = (1 << 64) - 1
VBAR = 0xfffffff027065000
VECTORS = 0x100000008000


def software_runtime(*, mmu_on=False, omit=()):
    """Explicit finite SOFTWARE host values, independent of guest trap state."""
    registers = {
        "SYS_SCTLR_EL12": int(mmu_on), "SYS_TCR_EL12": 0x12340000,
        "SYS_MAIR_EL12": 0xff00, "CPACR_EL12": 0x300000,
        "SYS_SMCR_EL12": 0, "CNTKCTL_EL12": 3,
        "SYS_TTBR0_EL12": 0x3000000000, "SYS_TTBR1_EL12": 0x3000004000,
        "HCR_EL2": 0x80000000, "SYS_SPSR_EL12": 5,
        "SYS_ELR_EL12": 0x10001000, "SYS_ESR_EL12": 0xabcdef,
        "SYS_FAR_EL12": 0x10002000, "SYS_AFSR1_EL12": 0x55,
        "SYS_HFGITR_EL2": 0, "SYS_VBAR_EL12": VBAR,
    }
    for name in omit:
        registers.pop(name, None)
    return RuntimeArchInputs(registers=registers, writable=set(registers) | {"SYS_VBAR_EL12"},
        sysops={"isb", "dsb ishst", "tlbi vmalle1", "dsb nsh"},
        symbols={"hv_sprr_vectors": VECTORS}, capabilities={"supports_gxf": 0},
        provenance="explicit-software-MMU-off-host; opaque-host-vectors; no-native-observation")


def check(out=OUTPUT):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    experiment = dict(hypothesis="Unmodified pinned source initializes an independent cold CPU, computes permission PTEs and executes finite MMU-off prepare/activate/deactivate with strict host callbacks.",
        expected="Guest VBAR persists independently of host trap vectors; missing architecture inputs and MMU-on dependencies stop exactly.",
        reject="Missing MRS accepted, guest VBAR overwritten by host vectors, MMU-on shadow dependency silently succeeds, or native context defaults to software cold.",
        source_pin=PIN, native_boot_admission=False, machine_code_executed=False)
    (out / "experiment.json").write_text(json.dumps(experiment, indent=2), encoding="utf-8")
    so = build(out)
    rows = []

    def save(name, value):
        # Save the actual original-source result before independent assertions.
        folder = out / name
        folder.mkdir(exist_ok=True)
        (folder / "source-original.json").write_text(json.dumps(value, indent=2), encoding="utf-8")
        return value

    def passed(name, **info):
        rows.append(dict(name=name, status="PASS", **info))
        (out / "checks.json").write_text(json.dumps(dict(status="RUNNING", cases=rows), indent=2), encoding="utf-8")

    with SourceSPRR(so) as adapter:
        r = save("native-unknown", adapter.call("sysreg", value=1))
        assert not r["completed"] and r["pending"]["name"] == "UNKNOWN_NATIVE_CPU_CONTEXT" and r["events"] == []
        passed("native-unknown")

    with SourceSPRR(so, software_cold=True) as adapter:
        s = save("cold-init", adapter.state())
        assert not s["initialized"] and s["active_mmu"] == "mmu_el20" and s["context"] == "XNU"
        assert s["mmu_el20"]["apctl"] == 8 and s["mmu_el10"]["apctl"] == 0
        assert s["shadow"]["APSTS_EL1"] == 1
        assert s["shadow"]["HCR_EL2"] == ((1 << 31) | (1 << 34) | (1 << 40) | (1 << 41))
        assert s["mmu_el20"]["sprr_config"] == s["mmu_el20"]["sprr_perm_el1"] == 0
        assert s["shadow"]["ACC_CTXR_A_CTL_EL2"] == 0xc000000000aa019a
        passed("cold-init", source_functions=["sprr_init_cpu"])

        k, u = 0xfedcba9876543210, 0x0123456789abcdef
        variants = [adapter.permissions(k, u, user=user) for user in (False, True)]
        nibbles = [adapter.nibble(k, i) for i in range(16)]
        save("permissions", dict(variants=variants, nibbles=nibbles))
        assert nibbles == list(range(16))
        # Access denial and EL/GL differences exercise real table selection.
        assert variants[0]["unguarded"][0] == MASK
        assert variants[0]["unguarded"][4] == MASK
        assert variants[0]["guarded"][4] != MASK
        assert variants[0]["unguarded"] != variants[0]["guarded"]
        assert variants[0]["unguarded"] != variants[1]["unguarded"]
        passed("permissions", outputs=64, source_functions=["sprr_perm_nibble", "sprr_leaf_bits", "sprr_leaf_init"])

    with SourceSPRR(so, software_cold=True) as adapter:
        r = save("missing-prepare", adapter.call("prepare"))
        assert not r["completed"] and r["pending"]["name"] == "SYS_SCTLR_EL12"
        assert not r["state"]["initialized"] and r["state"]["mmu_el20"]["sprr_config"] == 0
        again = adapter.call("prepare", software_runtime())
        assert again["pending"]["name"] == "SOURCE_CONTINUATION_REQUIRED" and again["events"] == []
        passed("missing-prepare", frontier="sprr_prepare_cpu:97")

    with SourceSPRR(so, software_cold=True) as adapter:
        rt = software_runtime(omit=("HCR_EL2",))
        before = adapter.call("guest_vbar", rt, value=VBAR)
        r = save("missing-activate-HCR", dict(vbar=before, activation=adapter.call("sysreg", rt, value=1)))
        a = r["activation"]
        assert before["completed"] and not a["completed"] and a["pending"]["name"] == "HCR_EL2"
        assert a["state"]["mmu_el20"]["sprr_config"] == 1 and a["state"]["mmu_el20"]["sprr_en"] == 1
        assert not any(e["kind"] == "msr" and e["name"] == "HCR_EL2" for e in a["events"])
        passed("missing-activate-HCR", frontier="hv_sprr_activate:1021", partial_source_state_preserved=True)

    with SourceSPRR(so, software_cold=True) as adapter:
        rt = software_runtime()
        before = adapter.call("guest_vbar", rt, value=VBAR)
        activation = adapter.call("sysreg", rt, value=1)
        vbar_read = adapter.call("guest_vbar", rt, is_read=True)
        adjusted_vbar = VBAR + 0x4000
        vbar_write = adapter.call("guest_vbar", rt, value=adjusted_vbar)
        pperm = adapter.call("sysreg", rt, register="SPRR_PERM_EL1", value=0x2020a52a302afaf5)
        pperm_read = adapter.call("sysreg", rt, register="SPRR_PERM_EL1", is_read=True)
        mair = adapter.call("sysreg", rt, register="MAIR_EL1", value=0x22223333)
        apctl = adapter.call("sysreg", rt, register="APCTL_EL1", value=0x19)
        enabled_host = dict(rt.registers)
        deactivation = adapter.call("sysreg", rt, value=0)
        value = dict(vbar_prefix=before, activation=activation, guest_vbar_read=vbar_read, guest_vbar_write=vbar_write,
            pperm=pperm, pperm_read=pperm_read, mair=mair, apctl=apctl, enabled_host=enabled_host,
            deactivation=deactivation, final_host=rt.registers, all_host_events=rt.events)
        save("MMU-off-complete", value)
        assert all(v["completed"] for v in (before, activation, vbar_read, vbar_write, pperm, pperm_read, mair, apctl, deactivation))
        assert vbar_read["result"] == VBAR and activation["state"]["exc"][0]["vbar"] == VBAR
        assert enabled_host["SYS_VBAR_EL12"] == VECTORS
        assert enabled_host["HCR_EL2"] & (1 << 25) and enabled_host["SYS_HFGITR_EL2"] & (1 << 51)
        assert pperm_read["result"] == 0x2020a52a302afaf5
        assert not any(e["kind"] == "msr" and e["name"] == "SYS_VBAR_EL12" for e in vbar_write["events"])
        assert rt.registers["SYS_VBAR_EL12"] == adjusted_vbar
        assert not (rt.registers["HCR_EL2"] & (1 << 25)) and not (rt.registers["SYS_HFGITR_EL2"] & (1 << 51))
        assert [e["name"] for e in deactivation["events"] if e["kind"] == "sysop"] == ["dsb ishst", "tlbi vmalle1", "dsb nsh", "isb", "isb"]
        assert deactivation["state"]["mmu_el20"]["sprr_en"] == 0
        passed("MMU-off-complete", host_events=len(rt.events), guest_vbar_isolated=True,
               source_functions=["sprr_prepare_cpu", "hv_sprr_emulate_mmu_sysreg", "hv_sprr_activate", "hv_sprr_deactivate",
                   "sprr_pool_release_retired", "sprr_update_pac", "sprr_update_vbar", "hv_write_hcr", "gxf_enabled"])

    with SourceSPRR(so, software_cold=True) as adapter:
        rt = software_runtime(mmu_on=True)
        before = adapter.call("guest_vbar", rt, value=VBAR)
        r = save("MMU-on-strict", adapter.call("sysreg", rt, value=1))
        assert before["completed"] and not r["completed"]
        assert r["pending"]["name"] == "hv_sprr_build:MMU-on-shadow-tables"
        passed("MMU-on-strict", frontier="hv_sprr_activate:1024")

    with SourceSPRR(so, software_cold=True) as adapter:
        rt = software_runtime()
        rt.symbols.clear()
        before = adapter.call("guest_vbar", rt, value=VBAR)
        r = save("missing-vector-address", adapter.call("sysreg", rt, value=1))
        assert before["completed"] and not r["completed"] and r["pending"]["name"] == "hv_sprr_vectors"
        assert rt.registers["SYS_VBAR_EL12"] == VBAR
        passed("missing-vector-address", frontier="sprr_update_vbar:960")

    result = dict(status="PASS", source_pin=PIN, cases=rows, actual_source_functions=True,
        firmware_machine_words_executed=0, native_boot_admission=False)
    (out / "checks.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    return result


def check_shadow_only(out=OUTPUT):
    """Incremental new case; reuse the completed eight scopes without execution."""
    out = Path(out)
    so = build(out)
    with SourceSPRR(so, software_cold=True) as adapter:
        rt = software_runtime()
        result = adapter.call("guest_shadow", rt, register="APSTS_EL1", is_read=True)
        folder = out / "APSTS-source-default"
        folder.mkdir(exist_ok=True)
        (folder / "source-original.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        assert result["completed"] and result["result"] == 1
        assert all(event["name"] != "APSTS_EL1" for event in result["events"])
    row = dict(name="APSTS-source-default", status="PASS", original_shadow_value=1,
               source_functions=["sprr_init_cpu", "sprr_prepare_cpu", "hv_sprr_emulate_sysreg:original-default-case"])
    checks = out / "checks.json"
    data = json.loads(checks.read_text()) if checks.exists() else dict(status="PASS", source_pin=PIN, cases=[])
    data["cases"].append(row)
    checks.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(row, indent=2))
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=OUTPUT)
    parser.add_argument("--only-shadow", action="store_true")
    args = parser.parse_args()
    (check_shadow_only if args.only_shadow else check)(args.out)
