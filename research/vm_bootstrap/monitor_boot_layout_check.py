"""Check only the new layout/knownness query over retained preconstructor bytes."""
import json
from pathlib import Path
import re

import monitor_boot_layout as layout
from monitor_copy_source import Q, HERE, load_copy_source

OUT = Q / "sptm-boot-region-transition-live/monitor-boot-layout/compact.json"
ARTIFACTS = HERE.parents[2] / "recovered-artifacts"
XNU = ARTIFACTS / "sources/xnu-xnu-10063.141.1/pexpert/pexpert/arm64/boot.h"


def main():
    header = XNU.read_text()
    constants = {name: int(re.search(r"^#define\s+" + name + r"\s+(\d+)", header, re.M)[1])
                 for name in ("BOOT_LINE_LENGTH", "kBootArgsRevision", "kBootArgsRevision2", "kBootArgsVersion1", "kBootArgsVersion2")}
    assert constants == dict(BOOT_LINE_LENGTH=1024, kBootArgsRevision=1, kBootArgsRevision2=2,
                             kBootArgsVersion1=1, kBootArgsVersion2=2)
    # Existing compiled actual-header geometry is an input fact, not rerun.
    geometry = json.loads((OUT.parents[1] / "monitor-carrier-ap/layout-numbers.json").read_text())["XNU_LP64_layout"]
    samples = {actor: load_copy_source(actor) for actor in ("target", "C")}
    results = {actor: layout.classify_boot_layout(sample.data) for actor, sample in samples.items()}
    assert results["target"] == results["C"]
    full = results["C"]
    assert (full["revision"], full["version"]) == (2, 0)
    assert full["first_missing_vm_field"] is None and not full["handoff_copy"]["missing_ranges"]
    assert [field["origin"] for field in full["vm_fields"]] == ["public-r2-software-source"] * 3 + ["explicit-software-caller-tail"]
    raw = samples["C"].data
    public = layout.classify_boot_layout(raw[:736])
    assert public["first_missing_vm_field"]["offset"] == 0x478
    assert public["first_missing_vm_field"]["missing_ranges"] == [[0x478, 0x480]]
    withheld = layout.classify_boot_layout(raw, known_ranges=((0, 0x47F), (0x480, len(raw))))
    assert withheld["first_missing_vm_field"]["missing_ranges"] == [[0x47F, 0x480]]
    unknown_cap = layout.vm_prefix_inputs(raw)
    assert not unknown_cap["cap_known"] and unknown_cap["effective_software_mem_size"] is None
    uncapped = layout.vm_prefix_inputs(raw, memory_cap=0)
    assert uncapped["rounded_software_mem_size"] == 0x10000000
    assert uncapped["effective_software_mem_size"] == 0x10000000
    assert uncapped["selected_software_mem_actual"] != layout.vm_prefix_inputs(raw[:736], memory_cap=0)["selected_software_mem_actual"]
    assert not uncapped["native_capacity_known"]
    kernel = json.loads((ARTIFACTS / "firmware/kernel-binding-restored.json").read_text())
    restore = json.loads((ARTIFACTS / "firmware/restore-21G101.json").read_text())
    report = dict(status="PASS_MONITOR_BOOT_LAYOUT", layout=full,
                  producer=dict(build=restore["build"], device_class=restore["device_class"],
                                carrier_origin="retained explicit software r2 source plus caller tail; pre75D50"),
                  consumer=dict(build="21G93", identity=kernel["identity"],
                                public_header=str(XNU), header_constants=constants, existing_compiled_geometry=geometry,
                                identity_boundary="Public10063.141.1 structure; actual AP binary10063.142.1. No21G101 AP kernel is used."),
                  actor_classifications_equal=True,
                  public_source_only=dict(first_missing_vm_field=public["first_missing_vm_field"],
                                          handoff_missing_ranges=public["handoff_copy"]["missing_ranges"]),
                  last_actual_byte_withheld=withheld["first_missing_vm_field"],
                  explicit_cap_known=False, effective_capacity_evaluated=False,
                  rounded_software_mem_size=uncapped["rounded_software_mem_size"],
                  native_capacity_known=False, guest_instructions_executed=0,
                  dependencies=["Python standard library", "monitor_copy_source.py and its retained inputs", "local public boot.h", "existing compiled layout receipt"],
                  next_boundary="Native capacity needs an authoritative caller field; continuing past this VM slice also needs ordinary SPTMArgs inputs.")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], "rev/version", "2/0", "VM reads", "8,10,18,478", "native_capacity_known", False)


if __name__ == "__main__":
    main()
