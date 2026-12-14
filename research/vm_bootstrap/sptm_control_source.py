"""Optional original generic-shadow cases on an existing pinned Source CPU.

The scope comes from the real system-register encodings in sptm_post_guard.c.
The sidecar also contains the existing original masked cases, so enable_masked
can attach it to the same handle without adding names to an older library.
"""
from __future__ import annotations

import ctypes as C
import json
import re
import subprocess
from pathlib import Path

import sptm_entry_sprr_source as source

TIMERS = ("AGTCNTRDIR_EL1", "AGTCNTRDIR_EL12")
CONTROLS = (
    "CTRR_C_CTL_EL1", "CTRR_D_CTL_EL1",
    "CTXR_A_CTL_EL1", "CTXR_B_CTL_EL1", "CTXR_C_CTL_EL1", "CTXR_D_CTL_EL1",
    "ACC_CTRR_C_CTL_EL2", "ACC_CTRR_D_CTL_EL2",
    "ACC_CTXR_A_CTL_EL2", "ACC_CTXR_B_CTL_EL2", "ACC_CTXR_C_CTL_EL2", "ACC_CTXR_D_CTL_EL2",
)
REGISTERS = TIMERS + CONTROLS


def _save(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def fields():
    """Bind only the post-guard operands that use the original default case."""
    header = (source.SOURCE_DIR / source.FILES["src/cpu_regs.h"]).read_text(encoding="utf-8")
    original = (source.SOURCE_DIR / source.FILES["src/hv/hv_sprr.c"]).read_text(encoding="utf-8")
    encodings = {}
    for m in re.finditer(r"^#define SYS_IMP_APL_(\w+)\s+sys_reg\(([^)]+)\)", header, re.M):
        if m[1] in REGISTERS:
            enc = tuple(int(x.strip(), 0) for x in m[2].split(","))
            if enc in encodings:
                raise ValueError("ambiguous original control encoding")
            encodings[enc] = dict(name=m[1], encoding=list(enc),
                source_header_line=header.count("\n", 0, m.start()) + 1, sites=[])
    if {row["name"] for row in encodings.values()} != set(REGISTERS):
        raise ValueError("missing pinned control encoding")
    post = Path(__file__).with_name("sptm_post_guard.c").read_text(encoding="utf-8")
    pattern = r"case 0x([0-9a-f]+):\s*\{\s*/\* ([0-9A-F]{8}) (mrs|msr) "
    for m in re.finditer(pattern, post):
        word = int(m[2], 16)
        enc = ((word >> 19) & 3, (word >> 16) & 7, (word >> 12) & 15,
               (word >> 8) & 15, (word >> 5) & 7)
        if enc in encodings:
            encodings[enc]["sites"].append(dict(pc=int(m[1], 16), word=word,
                operation=m[3], rt=word & 31, post_guard_line=post.count("\n", 0, m.start()) + 1))
    rows = {row["name"]: row for row in encodings.values()}
    if any(not row["sites"] for row in rows.values()):
        raise ValueError("control scope contains a register absent from the actual post-guard body")
    # Both dispatch functions must fall through for these exact vregs.
    for function in ("hv_sprr_emulate_mmu_sysreg", "hv_sprr_emulate_sysreg"):
        _, body = source._function(original, function)
        if any(re.search(r"\bHV_VREG_" + re.escape(name) + r"\b", body) for name in REGISTERS):
            raise ValueError("register has an original special handler: " + function)
    return [rows[name] for name in REGISTERS]


def _exports():
    mapping = "\n".join(
        f'    if(!strcmp(name,"{name}")) {{*reg=HV_VREG_{name};return 1;}}' for name in REGISTERS)
    snapshot = "\n".join(f"    out[{i}]=cpu->shadow[HV_VREG_{name}];"
                         for i, name in enumerate(REGISTERS))
    return r'''
#line 1 "source_adapter_control_exports.c"
int adapter_control_info(const char *name,unsigned *reg) {
''' + mapping + r'''
    return 0;
}
void adapter_control_snapshot(void *p,u64 *out) {
    struct hv_sprr_cpu *cpu=&((struct adapter_state *)p)->cpus[0];
''' + snapshot + r'''
}
int adapter_control_call(void *p,const char *name,u64 value,bool read,event_cb callback,u64 *result) {
    active=p;runtime_event=callback;
    if(setjmp(stop_at_dependency)) {runtime_event=NULL;return 1;}
    unsigned reg=~0U;
    if(!adapter_control_info(name,&reg)) unavailable("unexposed-source-control-vreg");
    adapter_guest_shadow(hv_sprr_this(),reg,read,value,result);
    runtime_event=NULL;return 0;
}
'''


def build(out: Path):
    """Build a separate offline sidecar, retaining the default source cache."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    rows = fields()
    for module in (Path(source.__file__), Path(__file__)):
        dest = out / module.name
        raw = module.read_bytes()
        if not dest.exists():
            dest.write_bytes(raw)
        if dest.read_bytes() != raw:
            raise RuntimeError("changed generator requires a new control output directory")
    for name in source.EXTRA:
        archived = source.OUTPUT / "source" / name.replace("/", "_")
        dest = out / "source" / name.replace("/", "_")
        raw = archived.read_bytes()
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            dest.write_bytes(raw)
        if dest.read_bytes() != raw:
            raise RuntimeError("pinned auxiliary differs: " + name)
    library = out / "source_adapter.so"
    if not library.exists():
        generated = source.emit_c(out, masked_ranges=True)
        with generated.open("a", encoding="utf-8") as stream:
            stream.write(_exports())
        command = ["cc", "-shared", "-fPIC", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-Wno-unused-parameter", "-Wno-unused-function", "-o", str(library), str(generated)]
        result = subprocess.run(command, text=True, capture_output=True)
        _save(out / "control-build.json", dict(command=command, returncode=result.returncode,
                                               stdout=result.stdout, stderr=result.stderr))
        result.check_returncode()
    original = (source.SOURCE_DIR / source.FILES["src/hv/hv_sprr.c"]).read_text(encoding="utf-8")
    default_line = original.count("\n", 0, original.index(
        "        default:\n            if (vreg >= HV_VREG_MAX)")) + 1
    _save(out / "control-source-extractions.json", dict(source_pin=source.PIN,
        source_file="src/hv/hv_sprr.c", default_line=default_line, fields=rows,
        storage="existing hv_sprr_cpu.shadow[vreg]", host_bank_allocated=False,
        cpu_allocated=False, masked_cases="original emit_c(masked_ranges=True)"))
    return library


class ControlSource:
    """Borrow an initialized or software-cold Source handle; caller owns it."""

    def __init__(self, existing_source, out: Path):
        if (not existing_source.handle or not existing_source.software_cold or
                existing_source.terminal):
            raise RuntimeError("control cases require an existing nonterminal software-cold Source handle")
        self.source = existing_source
        self.handle = existing_source.handle
        self.library = build(Path(out))
        self.lib = C.CDLL(str(self.library))
        self.lib.adapter_control_info.argtypes = [C.c_char_p, C.POINTER(C.c_uint)]
        self.lib.adapter_control_info.restype = C.c_int
        self.lib.adapter_control_snapshot.argtypes = [C.c_void_p, C.POINTER(C.c_uint64)]
        self.lib.adapter_control_call.argtypes = [C.c_void_p, C.c_char_p, C.c_uint64, C.c_bool,
                                                 source.CALLBACK, C.POINTER(C.c_uint64)]
        self.lib.adapter_control_call.restype = C.c_int
        before = existing_source.state()
        # Original ABI/layout validation and actual masked library selection.
        self.receipt = existing_source.enable_masked(self.library)
        if existing_source.handle != self.handle or existing_source.state() != before:
            raise RuntimeError("control extension changed the existing Source instance")
        self.receipt.update(control_registers=list(REGISTERS),
                            new_host_bank_allocated=False, initialized_or_copied=False)

    def _live(self):
        if not self.handle or self.source.handle != self.handle:
            raise RuntimeError("borrowed Source handle was closed or replaced")

    def state(self):
        """Only exposed logical register values, without instance metadata."""
        self._live()
        values = (C.c_uint64 * len(REGISTERS))()
        self.lib.adapter_control_snapshot(self.handle, values)
        return {name: int(values[i]) for i, name in enumerate(REGISTERS)}

    def call(self, runtime, *, register, value=0, is_read=False):
        self._live()
        if register not in REGISTERS:
            raise ValueError("unexposed original control register: " + register)
        if self.source.terminal:
            return dict(completed=False, result=0, events=[], pending=dict(
                kind="continuation", name="SOURCE_CONTINUATION_REQUIRED", original=self.source.terminal))
        if runtime is None:
            return dict(completed=False, result=0, events=[], pending=dict(
                kind="context", name="EXISTING_RUNTIME_ARCH_INPUTS_REQUIRED"))
        if not 0 <= value <= 0xffffffffffffffff:
            raise ValueError("control operand outside u64")
        start = len(runtime.events)

        def bridge(kind, name, operand, output):
            try:
                result = runtime.event(source.EVENTS[kind], name.decode(), int(operand))
                if result is None:
                    return 0
                if not 0 <= result <= 0xffffffffffffffff:
                    raise ValueError("callback result outside u64")
                output[0] = result
                return 1
            except Exception as error:
                runtime.pending = dict(kind="callback-error", name=type(error).__name__, error=str(error))
                return 0

        result = C.c_uint64()
        status = self.lib.adapter_control_call(self.handle, register.encode(), value, bool(is_read),
                                               source.CALLBACK(bridge), C.byref(result))
        if status:
            self.source.terminal = runtime.pending or dict(kind="source", name="SOURCE_CALL_PENDING", status=status)
        return dict(completed=status == 0, result=result.value, events=runtime.events[start:],
                    pending=self.source.terminal)
