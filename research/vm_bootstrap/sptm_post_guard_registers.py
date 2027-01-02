"""Selected guarded status, vector and counter slots on the running m1n1 CPU."""
from __future__ import annotations

import ctypes as C
import json
import os
from pathlib import Path
import re
import subprocess

import sptm_entry_sprr_source as source
from vnode_reference_check import save


def build(backend, out):
    """Use the same adapter declarations and the original dispatch fragments."""
    out = Path(out)
    original = (source.SOURCE_DIR / source.FILES["src/hv/hv_sprr.c"]).read_text()
    start = original.index("    enum hv_sprr_context guarded_context = HV_SPRR_SPTM;")
    selector = original[start:original.index("    switch (vreg)", start)]
    vector = next(line for line in original.splitlines()
                  if "VREG_STORED(HV_VREG_VBAR_GL1," in line)
    first = original.index("        case HV_VREG_CURRENTEL:")
    cases = original[first:original.index("        case HV_VREG_VBAR_EL1:", first)]
    for name in ("S3_6_C15_C8_5", "PMCR1_GL1"):
        for routine in ("hv_sprr_emulate_mmu_sysreg", "hv_sprr_emulate_sysreg"):
            assert "HV_VREG_" + name not in source._function(original, routine)[1]
    rewrites = (source.SOURCE_DIR / "proxyclient_m1n1_hv_sprr.py").read_text()
    names = json.loads((source.SOURCE_DIR / "proxyclient_m1n1_apple_regs.json").read_text())
    assert "(3, 6, 15, 8, 5)," in rewrites and "sysreg.PMCR1_GL1," in rewrites
    assert any(row["name"] == "PMCR1_GL1" and row["enc"] == [3, 1, 15, 8, 2] for row in names)
    assert "sysreg.TPIDR_EL2: sysreg.TPIDR_EL1," in rewrites
    path = out / "post_guard_registers.c"
    unit = os.path.relpath(backend.out / "genter_source_adapter.c", out)
    src = f'#include "{unit}"\n' + r"""
int post_guard_case(void *p, unsigned vreg, u64 pstate, bool is_read, u64 wval, u64 *out) {
    struct hv_sprr_cpu *cpu = &((struct adapter_state *)p)->cpus[0];
    struct exc_info frame = {0}, *ctx = &frame;
    ctx->spsr = pstate;
    u64 rval = 0;
""" + selector + """
    switch (vreg) {
""" + cases + vector + r"""
        case HV_VREG_S3_6_C15_C8_5:
        case HV_VREG_PMCR1_GL1:
            adapter_guest_shadow(cpu, vreg, is_read, wval, &rval);
            break;
        default: return 0;
    }
    *out = rval;
    return 1;
}
"""
    registers = ("GXF_STATUS_EL1", "CURRENTEL", "VBAR_GL1", "S3_6_C15_C8_5", "PMCR1_GL1")
    src += "const unsigned post_guard_ids[] = {" + ", ".join("HV_VREG_" + n for n in registers) + "};\n"
    path.write_text(src)
    lib = out / "post_guard_registers.so"
    args = ["cc", "-shared", "-fPIC", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-parameter", "-Wno-unused-function", "-Wl,--no-undefined", str(path),
            "-o", str(lib)]
    proc = subprocess.run(args, text=True, capture_output=True)
    save(out / "register-build.json", dict(source_pin=source.PIN, source="src/hv/hv_sprr.c",
        context_line=original.count("\n", 0, start) + 1,
        status_line=original.count("\n", 0, first) + 1,
        vector_line=original.count("\n", 0, original.index(vector)) + 1,
        command=args, returncode=proc.returncode, stderr=proc.stderr))
    proc.check_returncode()
    return C.CDLL(str(lib.resolve())), registers


class Registers:
    def __init__(self, provider, out):
        self.source = provider.source
        self.lib, registers = build(provider.prior.backend, out)
        ids = (C.c_uint * len(registers)).in_dll(self.lib, "post_guard_ids")
        self.ids = dict(zip(registers, ids, strict=True))
        self.lib.post_guard_case.argtypes = [C.c_void_p, C.c_uint, C.c_uint64,
            C.c_bool, C.c_uint64, C.POINTER(C.c_uint64)]
        self.lib.post_guard_case.restype = C.c_int
        self.by_encoding = {}
        header = (source.SOURCE_DIR / source.FILES["src/cpu_regs.h"]).read_text()
        names = set(provider.control.state()) | set(provider.protection["range_state"]["values"])
        for name, raw in re.findall(r"^#define SYS_IMP_APL_(\w+)\s+sys_reg\(([^)]+)\)", header, re.M):
            if name in names:
                enc = tuple(int(item, 0) for item in raw.split(","))
                assert enc not in self.by_encoding
                self.by_encoding[enc] = name

    def access(self, name, pstate=0, *, write=None):
        assert self.source.handle and not self.source.terminal
        result = C.c_uint64()
        ok = self.lib.post_guard_case(self.source.handle, self.ids[name], pstate,
                                      write is None, write or 0, C.byref(result))
        if not ok:
            raise ValueError(name)
        return result.value

    def snapshot(self):
        return {name: self.access(name) for name in
                ("VBAR_GL1", "S3_6_C15_C8_5", "PMCR1_GL1", "GXF_STATUS_EL1")}

    def protection_name(self, word):
        enc = ((word >> 19) & 3, (word >> 16) & 7, (word >> 12) & 15,
               (word >> 8) & 15, (word >> 5) & 7)
        return self.by_encoding.get(enc)
