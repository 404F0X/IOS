"""Execute pinned m1n1 SPRR source with an explicit software CPU/host ABI.

The emitted C includes unmodified source bodies, structs, enums and constants.
This is the community hypervisor model, not Apple's original SPTM source.
Native CPU state is unknown unless a caller explicitly selects software_cold.
"""
from __future__ import annotations

import ctypes as C
import json
import re
import subprocess
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

PIN = "1c6e5d8914628250709350418546f6bdc426f8cd"
R = Path(__file__).resolve().parents[2]
P = R.parent / "recovered-artifacts"
Q = R.parent.parent
SOURCE_DIR = P / "runs/sptm-ctrr-control-source"
OUTPUT = Q / "sptm-entry-sprr-source"
URL = f"https://raw.githubusercontent.com/AsahiLinux/m1n1/{PIN}/"
FILES = {"src/hv/hv_sprr.c": "src_hv_hv_sprr.c",
         "src/hv/hv_sprr.h": "src_hv_hv_sprr.h",
         "src/cpu_regs.h": "src_cpu_regs.h"}
EXTRA = ("src/arm_cpu_regs.h", "src/memory.h", "src/hv/hv.c", "src/gxf.c", "src/exception.h")


def _block(text: str, marker: str, *, semicolon: bool = False):
    """Extract an original brace-delimited declaration/function verbatim."""
    start = text.index(marker)
    brace = text.index("{", start)
    token = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]', re.S)
    depth = 0
    end = None
    for m in token.finditer(text, brace):
        if m.group() == "{":
            depth += 1
        elif m.group() == "}":
            depth -= 1
            if depth == 0:
                end = m.end()
                break
    if end is None:
        raise ValueError(marker)
    if semicolon:
        assert text[end:].startswith(";")
        end += 1
    return text.count("\n", 0, start) + 1, text[start:end] + "\n"


def _function(text, name):
    m = re.search(r"^(?:static\s+)?(?:[\w*]+\s+)+" + re.escape(name) + r"\s*\(", text, re.M)
    if not m:
        raise ValueError(f"missing original function {name}")
    return _block(text, text[m.start():text.index("{", m.start())])


def _macro(text, name):
    m = re.search(r"^#define\s+" + re.escape(name) + r"(?:\([^\n]*?\))?(?:\s|$)", text, re.M)
    if not m:
        raise ValueError(f"missing original macro {name}")
    end = text.index("\n", m.start())
    while text[m.start():end].rstrip().endswith("\\"):
        end = text.index("\n", end + 1)
    return text.count("\n", 0, m.start()) + 1, text[m.start():end] + "\n"


MMU_FIELDS = ("sprr_en", "gxf_config", "apctl", "sctlr", "tcr", "mair", "cntkctl", "mdscr",
              "cpacr", "smcr", "sprr_config", "sprr_perm_el0", "sprr_perm_el1", "sprr_umprr",
              "sprr_pmprr", "sprr_amrange", "sprr_pperm_sh1", "sprr_pperm_sh2", "sprr_pperm_sh3",
              "sprr_uperm_sh1", "sprr_uperm_sh2", "sprr_uperm_sh3", "guest_ttbr[0]", "guest_ttbr[1]")
SHADOW_FIELDS = ("APSTS_EL1", "HCR_EL2", "CTRR_A_CTL_EL1", "CTRR_B_CTL_EL1",
                 "ACC_CTRR_A_CTL_EL2", "ACC_CTRR_B_CTL_EL2", "ACC_CTRR_C_CTL_EL2", "ACC_CTRR_D_CTL_EL2",
                 "ACC_CTXR_A_CTL_EL2", "ACC_CTXR_B_CTL_EL2", "ACC_CTXR_C_CTL_EL2", "ACC_CTXR_D_CTL_EL2")
EXC_FIELDS = ("spsr", "elr", "esr", "far", "afsr1", "sp", "vbar", "aspsr")
EXTRA_SHADOW = ("APSTS_EL12", "KERNKEYLO_EL1", "KERNKEYHI_EL1", "KERNKEYLO_EL12", "KERNKEYHI_EL12",
                "S3_4_C15_C15_4", "S3_4_C15_C10_0", "S3_4_C15_C10_1", "S3_4_C15_C10_2", "S3_4_C15_C10_3")
KEY_NAMES = ("APIAKEYLO", "APIAKEYHI", "APIBKEYLO", "APIBKEYHI", "APDAKEYLO", "APDAKEYHI",
             "APDBKEYLO", "APDBKEYHI", "APGAKEYLO", "APGAKEYHI")
CTRR_EL1_REGISTERS = ("CTRR_C_LWR_EL1", "CTRR_C_UPR_EL1", "CTRR_D_LWR_EL1", "CTRR_D_UPR_EL1",
                      "CTXR_A_LWR_EL1", "CTXR_A_UPR_EL1", "CTXR_B_LWR_EL1", "CTXR_B_UPR_EL1",
                      "CTXR_C_LWR_EL1", "CTXR_C_UPR_EL1", "CTXR_D_LWR_EL1", "CTXR_D_UPR_EL1")


def masked_cases(source_dir: Path = SOURCE_DIR):
    """Metadata for the exact original contiguous range-register switch slice."""
    text = (Path(source_dir) / FILES["src/hv/hv_sprr.c"]).read_text(encoding="utf-8")
    start = text.index("        VREG_MASKED(HV_VREG_CTRR_C_LWR_EL1,")
    final = text.index("        VREG_MASKED_ALIAS(HV_VREG_ACC_CTXR_D_UPR_EL2,", start)
    end = text.index("\n", final) + 1
    body = text[start:end]
    pattern = r"VREG_MASKED(_ALIAS)?\(HV_VREG_(\w+),\s*(?:HV_VREG_(\w+),\s*)?(~0xfffULL)\);"
    rows = [dict(name=m[2], shadow=m[3] or m[2], source_mask=m[4],
                 source_line=text.count("\n", 0, start+m.start())+1)
            for m in re.finditer(pattern, body)]
    assert len(rows) == 38 and len({r["name"] for r in rows}) == 38
    assert all(n in {r["name"] for r in rows} for n in CTRR_EL1_REGISTERS)
    return body, rows, text.count("\n", 0, start)+1


def _masked_exports(body, rows, line):
    """Glue selects the original cases; their unmodified macros store/read."""
    mapping = "\n".join(
        f'    if(!strcmp(name,"{r["name"]}")) {{*reg=HV_VREG_{r["name"]};*shadow=HV_VREG_{r["shadow"]};return 1;}}'
        for r in rows)
    return '''
#line 1 "source_adapter_masked.c"
static void adapter_guest_masked(struct hv_sprr_cpu *cpu,u32 vreg,bool is_read,u64 wval,u64 *out) {
    u64 rval=0;switch(vreg) {
''' + f'#line {line} "src/hv/hv_sprr.c"\n' + body + '''
    default:unavailable("unexposed-source-masked-vreg");
    } if(is_read) *out=rval;
}
#line 1 "source_adapter_masked_exports.c"
int adapter_masked_info(const char *name,unsigned *reg,unsigned *shadow) {
''' + mapping + '''
    return 0;
}
void adapter_masked_layout(void *p,u64 *out) {
    struct hv_sprr_cpu *cpu=&((struct adapter_state *)p)->cpus[0];
    out[0]=sizeof(struct adapter_state);out[1]=sizeof(struct hv_sprr_cpu);
    out[2]=offsetof(struct hv_sprr_cpu,shadow);
    out[3]=cpu->mmu==&cpu->mmu_el20 || cpu->mmu==&cpu->mmu_el10;
    out[4]=(uintptr_t)cpu;out[5]=(uintptr_t)cpu->shadow;out[6]=HV_VREG_MAX;
}
int adapter_masked_call(void *p,const char *name,u64 value,bool read,event_cb callback,u64 *result) {
    active=p;runtime_event=callback;
    if(setjmp(stop_at_dependency)) {runtime_event=NULL;return 1;}
    unsigned reg=~0U,shadow=~0U;
    if(!adapter_masked_info(name,&reg,&shadow)) unavailable("unexposed-source-masked-vreg");
    adapter_guest_masked(hv_sprr_this(),reg,read,value,result);
    runtime_event=NULL;return 0;
}
'''


def gxf_stored_cases(source_dir: Path = SOURCE_DIR):
    """The two original VREG_STORED cases, separate from generic shadow[]."""
    text = (Path(source_dir) / FILES["src/hv/hv_sprr.c"]).read_text(encoding="utf-8")
    start = text.index("        VREG_STORED(HV_VREG_GXF_ENTER_EL1,")
    last = text.index("        VREG_STORED(HV_VREG_GXF_ABORT_EL1,", start)
    end = text.index("\n", last) + 1
    body = text[start:end]
    rows = [dict(name=m[1], field=m[2], source_line=text.count("\n", 0, start+m.start())+1)
            for m in re.finditer(r"VREG_STORED\(HV_VREG_(\w+),\s*(\w+)\);", body)]
    assert [(r["name"], r["field"]) for r in rows] == [
        ("GXF_ENTER_EL1", "gxf_enter"), ("GXF_ABORT_EL1", "gxf_abort")]
    return body, rows, text.count("\n", 0, start)+1


def _gxf_stored_exports(body, rows, line):
    mapping = "\n".join(
        f'    if(!strcmp(name,"{r["name"]}")) {{*reg=HV_VREG_{r["name"]};'
        f'*offset=offsetof(struct hv_sprr_cpu,{r["field"]});return 1;}}' for r in rows)
    return '''
#line 1 "source_adapter_gxf_stored.c"
static void adapter_guest_gxf_stored(struct hv_sprr_cpu *cpu,u32 vreg,bool is_read,u64 wval,u64 *out) {
    u64 rval=0;switch(vreg) {
''' + f'#line {line} "src/hv/hv_sprr.c"\n' + body + '''
    default:unavailable("unexposed-source-gxf-stored-vreg");
    } if(is_read) *out=rval;
}
#line 1 "source_adapter_gxf_stored_exports.c"
int adapter_gxf_stored_info(const char *name,unsigned *reg,u64 *offset) {
''' + mapping + '''
    return 0;
}
void adapter_gxf_stored_layout(void *p,u64 *out) {
    struct hv_sprr_cpu *cpu=&((struct adapter_state *)p)->cpus[0];
    out[0]=sizeof(struct adapter_state);out[1]=sizeof(struct hv_sprr_cpu);
    out[2]=offsetof(struct hv_sprr_cpu,gxf_enter);out[3]=offsetof(struct hv_sprr_cpu,gxf_abort);
    out[4]=(uintptr_t)cpu;
    out[5]=cpu->mmu==&cpu->mmu_el20 || cpu->mmu==&cpu->mmu_el10;
    out[6]=HV_VREG_MAX;out[7]=sizeof(u64);
}
void adapter_gxf_stored_snapshot(void *p,u64 *out) {
    struct hv_sprr_cpu *cpu=&((struct adapter_state *)p)->cpus[0];
    out[0]=cpu->gxf_enter;out[1]=cpu->gxf_abort;
}
int adapter_gxf_stored_call(void *p,const char *name,u64 value,bool read,event_cb callback,u64 *result) {
    active=p;runtime_event=callback;
    if(setjmp(stop_at_dependency)) {runtime_event=NULL;return 1;}
    unsigned reg=~0U;u64 offset=0;
    if(!adapter_gxf_stored_info(name,&reg,&offset)) unavailable("unexposed-source-gxf-stored-vreg");
    adapter_guest_gxf_stored(hv_sprr_this(),reg,read,value,result);
    runtime_event=NULL;return 0;
}
'''


def emit_c(out: Path = OUTPUT, source_dir: Path = SOURCE_DIR, *, masked_ranges=False, gxf_stored=False):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    sources = {name: (Path(source_dir) / local).read_text(encoding="utf-8") for name, local in FILES.items()}
    for name in EXTRA:
        dest = out / "source" / name.replace("/", "_")
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(urllib.request.urlopen(URL + name, timeout=40).read())
        sources[name] = dest.read_text(encoding="utf-8")
    receipt = []
    pieces = ["/* SPDX-License-Identifier: GPL-2.0-or-later */\n"
              f"/* Original AsahiLinux/m1n1 {PIN}; adapter/extractions below. */\n",
              PRELUDE]

    def take(path, kind, name):
        if kind == "function":
            line, body = _function(sources[path], name)
        elif kind == "macro":
            line, body = _macro(sources[path], name)
        else:
            line, body = _block(sources[path], name, semicolon=True)
        receipt.append(dict(path=path, first_line=line, kind=kind, name=name, source_pin=PIN))
        pieces.append(f'\n#line {line} "{path}"\n' + body)

    h = "src/hv/hv_sprr.h"
    c = "src/hv/hv_sprr.c"
    take("src/exception.h", "declaration", "struct exc_info {")
    for name in ("SPRR_N_INDICES",):
        take(h, "macro", name)
    for name in ("enum hv_vreg {", "struct hv_sprr_shadow {", "enum hv_sprr_context {",
                 "struct hv_sprr_exc_regs {", "struct hv_sprr_mmu {", "struct hv_sprr_cpu {"):
        take(h, "declaration", name)
    for name in ("HV_SPRR_NO_ACCESS", "SPRR_N_CACHED_SHADOWS", "SPRR_VECTOR_VA", "SCTRL_PAC_BITS",
                 "SPRR_R", "SPRR_W", "SPRR_X"):
        take(c, "macro", name)
    for name in ("HCR_RW", "HCR_E2H", "HCR_APK", "HCR_API", "HCR_TTLB", "HFGITR_ERET",
                 "SCTLR_M", "SCTLR_WXN", "SCTLR_EnIA", "SCTLR_EnIB", "SCTLR_EnDA", "SCTLR_EnDB",
                 "SPSR_M", "SPSR_M_EL0", "SPSR_M_EL1T", "SPSR_M_EL1H", "SPSR_M_EL2T", "SPSR_M_EL2H",
                 "TCR_TG0", "TCR_TG1", "TCR_T0SZ", "TCR_T1SZ", "TCR_EPD0", "TCR_EPD1", "TCR_HA", "TCR_HD"):
        take("src/arm_cpu_regs.h", "macro", name)
    for name in ("SPRR_CONFIG_EN", "GXF_CONFIG_EN", "GXF_STATUS_GUARDED", "APCTL_ENABLE_EL0", "APCTL_ENABLE_EL1", "APCTL_APPLE_MODE"):
        take("src/cpu_regs.h", "macro", name)
    for name in ("PTE_PXN", "PTE_UXN", "PTE_AP_EL0", "PTE_AP_RO"):
        take("src/memory.h", "macro", name)
    for name in ("static const u8 sprr_el_rwx[", "static const u8 sprr_gl_rwx["):
        take(c, "declaration", name)
    take(c, "declaration", "struct sprr_retired_table {")
    pieces.append(STORAGE)
    # Order the original functions by their dependencies. Unknown branches stop.
    for name in ("sprr_guarded", "sprr_virtual_pstate", "sprr_physical_pstate", "sprr_prepare_cpu", "sprr_init_cpu",
                 "sprr_perm_nibble", "sprr_leaf_bits", "sprr_leaf_init", "sprr_mmu_on", "sprr_update_vbar",
                 "sprr_set_cur_shadow", "sprr_release_shadows", "sprr_pool_release_retired", "sprr_write_hw_ttbr"):
        take(c, "function", name)
    for name in ("gxf_enabled", "in_gl12"):
        take("src/gxf.c", "function", name)
    take("src/hv/hv.c", "function", "hv_write_hcr")
    for name in ("hv_sprr_activate", "hv_sprr_deactivate", "hv_sprr_rebuild", "sprr_update_pac",
                 "sprr_shadows_active", "sprr_write_ttbr", "sprr_write_tcr", "sprr_write_sctlr"):
        take(c, "function", name)
    take(c, "macro", "MMU_REG")
    take(c, "declaration", "enum mmu_sysreg_result")
    take(c, "function", "hv_sprr_emulate_mmu_sysreg")
    start = sources[c].index("        case HV_VREG_VBAR_EL1:")
    end = sources[c].index("        case HV_VREG_PMCR0_EL1:", start)
    line = sources[c].count("\n", 0, start) + 1
    receipt.append(dict(path=c, first_line=line, kind="original-switch-case", name="HV_VREG_VBAR_EL1", source_pin=PIN))
    pieces.append('''\n#line 1 "source_adapter_vbar.c"
static void adapter_guest_vbar(struct hv_sprr_cpu *cpu,bool is_read,u64 wval,u64 *out) {
    u64 rval=0; switch(HV_VREG_VBAR_EL1) {
''' + f'#line {line} "{c}"\n' + sources[c][start:end] + '''
    } if(is_read) *out=rval;
}
''')
    handler_start = sources[c].index("static bool hv_sprr_emulate_sysreg(")
    start = sources[c].index("        default:\n            if (vreg >= HV_VREG_MAX)", handler_start)
    end = sources[c].index("\n    }", start)
    line = sources[c].count("\n", 0, start) + 1
    receipt.append(dict(path=c, first_line=line, kind="original-switch-default", name="shadow-register-storage", source_pin=PIN))
    pieces.append('''\n#line 1 "source_adapter_shadow.c"
static void adapter_guest_shadow(struct hv_sprr_cpu *cpu,u32 vreg,bool is_read,u64 wval,u64 *out) {
    u64 rval=0; switch(vreg) {
''' + f'#line {line} "{c}"\n' + sources[c][start:end] + '''
    } if(is_read) *out=rval;
}
''')
    take(c, "macro", "VREG_EL10_KEY")
    start = sources[c].index("        VREG_EL10_KEY(APIAKEYLO, 0);")
    end = sources[c].index("        VREG_STORED(HV_VREG_GXF_ENTER_EL1", start)
    line = sources[c].count("\n", 0, start) + 1
    receipt.append(dict(path=c, first_line=line, kind="original-key-cases", name="VREG_EL10_KEY", source_pin=PIN))
    pieces.append('''\n#line 1 "source_adapter_el10_keys.c"
static void adapter_guest_key(struct hv_sprr_cpu *cpu,u32 vreg,bool is_read,u64 wval,u64 *out) {
    u64 rval=0;switch(vreg) {
''' + f'#line {line} "{c}"\n' + sources[c][start:end] + '''
    default:unavailable("unexposed-EL10-key");
    } if(is_read) *out=rval;
}
''')
    if masked_ranges:
        for name in ("VREG_MASKED_ALIAS", "VREG_MASKED"):
            take(c, "macro", name)
        body, rows, line = masked_cases(source_dir)
        receipt.append(dict(path=c, first_line=line, kind="original-masked-cases",
                            name="VREG_MASKED/ALIAS range registers", cases=rows, source_pin=PIN))
        pieces.append(_masked_exports(body, rows, line))
    if gxf_stored:
        take(c, "macro", "VREG_STORED")
        body, rows, line = gxf_stored_cases(source_dir)
        receipt.append(dict(path=c, first_line=line, kind="original-gxf-stored-cases",
                            name="VREG_STORED GXF ENTER/ABORT", cases=rows, source_pin=PIN))
        pieces.append(_gxf_stored_exports(body, rows, line))
    pieces.append(_exports())
    generated = out / "source_adapter.c"
    generated.write_text("\n".join(pieces), encoding="utf-8")
    (out / "source-extractions.json").write_text(json.dumps(dict(source_pin=PIN, license="GPL-2.0-or-later",
        source_dir=str(source_dir), extracts=receipt, callback_semantics="explicit host trap state; native unknown"), indent=2), encoding="utf-8")
    return generated


def build(out: Path = OUTPUT, source_dir: Path = SOURCE_DIR, *, masked_ranges=False, gxf_stored=False):
    out = Path(out)
    source = emit_c(out, source_dir, masked_ranges=masked_ranges, gxf_stored=gxf_stored)
    library = out / "source_adapter.so"
    cmd = ["cc", "-shared", "-fPIC", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
           "-Wno-unused-function", "-o", str(library), str(source)]
    result = subprocess.run(cmd, text=True, capture_output=True)
    (out / "build.json").write_text(json.dumps(dict(command=cmd, returncode=result.returncode,
        stdout=result.stdout, stderr=result.stderr), indent=2), encoding="utf-8")
    result.check_returncode()
    return library


def build_gxf_stored(out: Path):
    """Offline optional build using the already archived pinned auxiliaries."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    generator = out / "sptm_entry_sprr_source.py"
    raw = Path(__file__).read_bytes()
    if not generator.exists():
        generator.write_bytes(raw)
    if generator.read_bytes() != raw:
        raise RuntimeError("changed adapter generator requires a new GXF output directory")
    for name in EXTRA:
        archived = OUTPUT / "source" / name.replace("/", "_")
        dest = out / "source" / name.replace("/", "_")
        data = archived.read_bytes()
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            dest.write_bytes(data)
        if dest.read_bytes() != data:
            raise RuntimeError("pinned auxiliary source differs: " + name)
    library = out / "source_adapter.so"
    if not library.exists():
        library = build(out, gxf_stored=True)
    return library


@dataclass
class RuntimeArchInputs:
    """Separate HOST registers; writes/sysops need explicit callback admission.

    callback(kind,name,operand) may return an integer (read) or True (write /
    sysop). None is strict missing. The built-in bank is opt-in software state.
    """
    registers: dict[str, int] = field(default_factory=dict)
    writable: set[str] = field(default_factory=set)
    sysops: set[str] = field(default_factory=set)
    symbols: dict[str, int] = field(default_factory=dict)
    capabilities: dict[str, int] = field(default_factory=dict)
    callback: Callable | None = None
    provenance: str = "explicit-software-host-register-bank"
    events: list[dict] = field(default_factory=list)
    pending: dict | None = None

    def event(self, kind, name, operand):
        if kind == "dependency":
            value = None
        elif self.callback is not None:
            value = self.callback(kind, name, operand)
        elif kind == "mrs":
            value = self.registers.get(name)
        elif kind == "msr":
            value = True if name in self.writable else None
            if value:
                self.registers[name] = operand
        elif kind == "sysop":
            value = True if name in self.sysops else None
        elif kind == "symbol":
            value = self.symbols.get(name)
        elif kind == "capability":
            value = self.capabilities.get(name)
        else:
            value = None
        row = dict(kind=kind, name=name, operand=operand, value=value, provenance=self.provenance)
        self.events.append(row)
        if value is None or (kind in ("msr", "sysop") and value is not True):
            self.pending = row
            return None
        return int(value)


CALLBACK = C.CFUNCTYPE(C.c_int, C.c_uint, C.c_char_p, C.c_uint64, C.POINTER(C.c_uint64))
EVENTS = {1: "mrs", 2: "msr", 3: "sysop", 4: "symbol", 5: "capability", 6: "dependency"}


class SourceSPRR:
    """One fresh instance of the pinned emulator's CPU/storage.

    An operation stopped inside C cannot be resumed by re-entering the function.
    The instance becomes terminal at that exact source boundary.
    """
    def __init__(self, library: Path, *, software_cold: bool = False, extended: bool = False):
        self.lib = C.CDLL(str(library))
        self.lib.adapter_new.restype = C.c_void_p
        self.lib.adapter_delete.argtypes = [C.c_void_p]
        self.lib.adapter_cold.argtypes = [C.c_void_p]
        self.lib.adapter_get.argtypes = [C.c_void_p, C.c_uint]
        self.lib.adapter_get.restype = C.c_uint64
        self.lib.adapter_call.argtypes = [C.c_void_p, C.c_uint, C.c_char_p, C.c_uint64, C.c_uint64,
                                          C.c_bool, C.c_bool, CALLBACK, C.POINTER(C.c_uint64)]
        self.lib.adapter_permissions.argtypes = [C.c_uint64, C.c_uint64, C.c_bool, C.POINTER(C.c_uint64)]
        self.lib.adapter_nibble.argtypes = [C.c_uint64, C.c_uint32]
        self.lib.adapter_nibble.restype = C.c_uint32
        self.handle = self.lib.adapter_new()
        if not self.handle:
            raise MemoryError("source adapter allocation")
        self.software_cold = bool(software_cold)
        self.extended = bool(extended)
        self._masked_library = None
        self._masked_path = None
        self._gxf_stored_library = None
        self._gxf_stored_path = None
        self.terminal = None
        if software_cold:
            self.lib.adapter_cold(self.handle)

    def close(self):
        if self.handle:
            self.lib.adapter_delete(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def state(self):
        if not self.software_cold:
            return dict(source_pin=PIN, native_context="unknown", software_cold=False)
        get = lambda i: int(self.lib.adapter_get(self.handle, i))
        mmus = {b: {f: get(100 + j * 100 + i) for i, f in enumerate(MMU_FIELDS)}
                for j, b in enumerate(("mmu_el20", "mmu_el10"))}
        state = dict(source_pin=PIN, native_context="unknown", software_cold=True,
            initialized=bool(get(0)), context=("XNU", "SPTM", "CL4")[get(1)], active_mmu=("mmu_el20", "mmu_el10")[get(2)],
            **mmus, shadow={f: get(400 + i) for i, f in enumerate(SHADOW_FIELDS)},
            exc=[{f: get(500 + j * 16 + i) for i, f in enumerate(EXC_FIELDS)} for j in range(3)],
            retired_inventory="fresh-source-BSS-empty; no allocator admitted")
        if self.extended:
            if not hasattr(self.lib, "adapter_extra_get"):
                raise RuntimeError("extended keys require a separate new source build")
            self.lib.adapter_extra_get.argtypes = [C.c_void_p, C.c_uint]
            self.lib.adapter_extra_get.restype = C.c_uint64
            extra = lambda i: int(self.lib.adapter_extra_get(self.handle, i))
            state["shadow_aux"] = {f: extra(100+i) for i, f in enumerate(EXTRA_SHADOW)}
            state["stored_pac_keys"] = {bank: [extra(j*16+i) for i in range(10)]
                                        for j, bank in enumerate(("mmu_el20", "mmu_el10"))}
        return state

    def permissions(self, perm_el1: int, perm_el0: int, *, user=False):
        leaf = (C.c_uint64 * 32)()
        self.lib.adapter_permissions(perm_el1, perm_el0, bool(user), leaf)
        return dict(source_pin=PIN, source_function="sprr_leaf_init", user=bool(user),
            unguarded=list(leaf[:16]), guarded=list(leaf[16:]),
            no_access=0xffffffffffffffff)

    def nibble(self, perm: int, index: int):
        if not 0 <= index < 16:
            raise ValueError("permission index must be 0..15")
        return int(self.lib.adapter_nibble(perm, index))

    def enable_masked(self, library: Path | None = None):
        """Opt in on this existing handle; an extension may share an old ABI.

        No CPU is allocated, reinitialized or copied. The new adapter uses the
        same pinned structs and actual shadow array, including live contexts.
        """
        if not self.handle or not self.software_cold:
            raise RuntimeError("masked cases require an existing software-cold Source handle")
        lib = C.CDLL(str(library)) if library is not None else self.lib
        if not hasattr(lib, "adapter_masked_call"):
            raise RuntimeError("masked cases require a new build(masked_ranges=True)")
        lib.adapter_masked_info.argtypes = [C.c_char_p, C.POINTER(C.c_uint), C.POINTER(C.c_uint)]
        lib.adapter_masked_info.restype = C.c_int
        lib.adapter_masked_layout.argtypes = [C.c_void_p, C.POINTER(C.c_uint64)]
        lib.adapter_masked_call.argtypes = [C.c_void_p, C.c_char_p, C.c_uint64, C.c_bool,
                                           CALLBACK, C.POINTER(C.c_uint64)]
        lib.adapter_masked_call.restype = C.c_int
        lib.adapter_get.argtypes = [C.c_void_p, C.c_uint]
        lib.adapter_get.restype = C.c_uint64
        layout = (C.c_uint64 * 7)();lib.adapter_masked_layout(self.handle, layout)
        if not layout[3] or layout[4] != self.handle:
            raise RuntimeError("existing Source CPU layout differs from pinned masked adapter")
        indices = [0, 1, 2] + [100+j*100+i for j in range(2) for i in range(len(MMU_FIELDS))]
        indices += [400+i for i in range(len(SHADOW_FIELDS))]
        indices += [500+j*16+i for j in range(3) for i in range(len(EXC_FIELDS))]
        if any(self.lib.adapter_get(self.handle,i) != lib.adapter_get(self.handle,i) for i in indices):
            raise RuntimeError("existing Source storage differs from pinned masked adapter ABI")
        self._masked_library = lib
        self._masked_path = str(library) if library is not None else str(self.lib._name)
        return dict(source_pin=PIN, handle=self.handle, library=self._masked_path,
                    layout=list(layout), original_state_retained=True, new_cpu_allocated=False)

    def masked_info(self, register: str):
        if self._masked_library is None:
            raise RuntimeError("enable_masked must explicitly admit the original range cases")
        reg, shadow = C.c_uint(), C.c_uint()
        if not self._masked_library.adapter_masked_info(register.encode(),C.byref(reg),C.byref(shadow)):
            raise ValueError("unexposed original masked register: "+register)
        layout=(C.c_uint64*7)();self._masked_library.adapter_masked_layout(self.handle,layout)
        return dict(register=register,vreg=reg.value,shadow_vreg=shadow.value,handle=self.handle,
                    shadow_address=layout[5]+shadow.value*8,source_pin=PIN,library=self._masked_path)

    def enable_gxf_stored(self, out: Path):
        """Attach original ENTER/ABORT stored cases to this existing CPU.

        This allocates no Source CPU or RuntimeArchInputs bank and does not
        initialize, prepare, copy or switch the existing CPU. Default state()
        remains unchanged; gxf_stored_state() exposes the two separate fields.
        """
        if not self.handle or not self.software_cold or self.terminal:
            raise RuntimeError("GXF stored cases require an existing nonterminal software-cold Source handle")
        library = build_gxf_stored(Path(out))
        lib = C.CDLL(str(library))
        lib.adapter_gxf_stored_info.argtypes = [C.c_char_p, C.POINTER(C.c_uint), C.POINTER(C.c_uint64)]
        lib.adapter_gxf_stored_info.restype = C.c_int
        lib.adapter_gxf_stored_layout.argtypes = [C.c_void_p, C.POINTER(C.c_uint64)]
        lib.adapter_gxf_stored_snapshot.argtypes = [C.c_void_p, C.POINTER(C.c_uint64)]
        lib.adapter_gxf_stored_call.argtypes = [C.c_void_p, C.c_char_p, C.c_uint64, C.c_bool,
                                              CALLBACK, C.POINTER(C.c_uint64)]
        lib.adapter_gxf_stored_call.restype = C.c_int
        lib.adapter_get.argtypes = [C.c_void_p, C.c_uint]
        lib.adapter_get.restype = C.c_uint64
        layout = (C.c_uint64 * 8)()
        lib.adapter_gxf_stored_layout(self.handle, layout)
        if layout[4] != self.handle or not layout[5] or layout[7] != 8 or layout[2] == layout[3]:
            raise RuntimeError("existing Source CPU layout differs from pinned GXF stored adapter")
        indices = [0, 1, 2] + [100+j*100+i for j in range(2) for i in range(len(MMU_FIELDS))]
        indices += [400+i for i in range(len(SHADOW_FIELDS))]
        indices += [500+j*16+i for j in range(3) for i in range(len(EXC_FIELDS))]
        if any(self.lib.adapter_get(self.handle, i) != lib.adapter_get(self.handle, i) for i in indices):
            raise RuntimeError("existing Source storage differs from pinned GXF stored adapter ABI")
        self._gxf_stored_library = lib
        self._gxf_stored_path = str(library)
        return dict(completed=True, source_pin=PIN, handle=self.handle, library=str(library), layout=list(layout),
                    fields={"GXF_ENTER_EL1": dict(field="gxf_enter", offset=layout[2]),
                            "GXF_ABORT_EL1": dict(field="gxf_abort", offset=layout[3])},
                    original_state_retained=True, new_cpu_allocated=False, new_host_bank_allocated=False)

    def _gxf_stored_info(self, register: str):
        fields = {"GXF_ENTER_EL1": "gxf_enter", "GXF_ABORT_EL1": "gxf_abort"}
        if register not in fields:
            raise ValueError("unexposed original GXF stored register: " + register)
        reg, offset = C.c_uint(), C.c_uint64()
        if not self._gxf_stored_library.adapter_gxf_stored_info(
                register.encode(), C.byref(reg), C.byref(offset)):
            raise ValueError("unexposed original GXF stored register: " + register)
        return dict(register=register, field=fields[register], vreg=reg.value,
                    field_offset=offset.value, source_pin=PIN)

    def gxf_stored_state(self):
        if not self.software_cold:
            return dict(completed=False, pending=dict(kind="context", name="UNKNOWN_NATIVE_CPU_CONTEXT"),
                        source_pin=PIN, native_context="unknown")
        if not self.handle:
            raise RuntimeError("closed Source CPU")
        if self._gxf_stored_library is None:
            return dict(completed=False, pending=dict(kind="adapter", name="SOURCE_GXF_STORED_CASES_NOT_ENABLED"),
                        source_pin=PIN, native_context="unknown")
        values = (C.c_uint64 * 2)()
        self._gxf_stored_library.adapter_gxf_stored_snapshot(self.handle, values)
        return dict(completed=True, pending=None, source_pin=PIN,
                    values=dict(GXF_ENTER_EL1=values[0], GXF_ABORT_EL1=values[1]),
                    storage="original hv_sprr_cpu.gxf_enter/gxf_abort; separate from shadow[]",
                    native_context="unknown", GENTER_executed=False)

    def range_state(self, runtime: RuntimeArchInputs | None = None, *, include_aliases=False, include_el12=False):
        """Explicit readback through original handlers; state() stays unchanged."""
        if self._masked_library is None:
            raise RuntimeError("enable_masked must precede range_state")
        _, cases, _ = masked_cases()
        names = list(CTRR_EL1_REGISTERS)
        if include_el12:
            names += [r["name"] for r in cases if r["name"] == r["shadow"] and r["name"].endswith("_EL12")]
        if include_aliases:
            names += [r["name"] for r in cases if r["name"] != r["shadow"]]
        values = {}
        for name in names:
            result = self.call("guest_masked",runtime,register=name,is_read=True)
            if not result["completed"]:
                return dict(completed=False,pending=result["pending"],values=values,handle=self.handle,source_pin=PIN)
            values[name] = result["result"]
        return dict(completed=True,pending=None,values=values,handle=self.handle,source_pin=PIN,
                    source_handler="original VREG_MASKED/VREG_MASKED_ALIAS",native_context="unknown")

    def call(self, operation: str, runtime: RuntimeArchInputs | None = None, *, register="SPRR_CONFIG_EL1",
             value=0, is_read=False, locked=True, spsr=5):
        if not self.software_cold:
            return dict(completed=False, pending=dict(kind="context", name="UNKNOWN_NATIVE_CPU_CONTEXT"), state=self.state(), events=[])
        if self.terminal:
            return dict(completed=False, pending=dict(kind="continuation", name="SOURCE_CONTINUATION_REQUIRED", original=self.terminal),
                        state=self.state(), events=[])
        if operation == "guest_gxf_stored" and runtime is None:
            return dict(completed=False, pending=dict(kind="context", name="EXISTING_RUNTIME_ARCH_INPUTS_REQUIRED"),
                        state=self.state(), events=[])
        runtime = runtime if runtime is not None else RuntimeArchInputs()
        start = len(runtime.events)
        commands = {"prepare": 1, "activate": 2, "deactivate": 3, "sysreg": 4, "guest_vbar": 5, "guest_shadow": 6, "guest_key": 7}
        if operation == "guest_masked":
            if self._masked_library is None:
                return dict(completed=False,pending=dict(kind="adapter",name="SOURCE_MASKED_CASES_NOT_ENABLED"),
                            state=self.state(),events=[])
            info = self.masked_info(register)
        elif operation == "guest_gxf_stored":
            if self._gxf_stored_library is None:
                return dict(completed=False, pending=dict(kind="adapter", name="SOURCE_GXF_STORED_CASES_NOT_ENABLED"),
                            state=self.state(), events=[])
            info = self._gxf_stored_info(register)
        else:
            command = commands[operation]

        def bridge(kind, name, operand, output):
            try:
                result = runtime.event(EVENTS[kind], name.decode(), int(operand))
                if result is None:
                    return 0
                if not 0 <= result <= 0xffffffffffffffff:
                    raise ValueError("callback result outside u64")
                output[0] = result
                return 1
            except Exception as error:
                runtime.pending = dict(kind="callback-error", name=type(error).__name__, error=str(error))
                return 0

        callback = CALLBACK(bridge)
        result = C.c_uint64()
        if operation == "guest_masked":
            status = self._masked_library.adapter_masked_call(self.handle,register.encode(),value,
                                                              bool(is_read),callback,C.byref(result))
        elif operation == "guest_gxf_stored":
            status = self._gxf_stored_library.adapter_gxf_stored_call(
                self.handle, register.encode(), value, bool(is_read), callback, C.byref(result))
        else:
            status = self.lib.adapter_call(self.handle, command, register.encode(), value, spsr,
                                           bool(is_read), bool(locked), callback, C.byref(result))
        if status:
            self.terminal = runtime.pending or dict(kind="source", name="SOURCE_CALL_PENDING", status=status)
        data = dict(completed=status == 0, pending=self.terminal, status=status, result=result.value,
                    state=self.state(), events=runtime.events[start:])
        if operation == "guest_masked":
            data["range_access"] = dict(info,is_read=bool(is_read),operand=value)
        elif operation == "guest_gxf_stored":
            data["gxf_stored_access"] = dict(info, is_read=bool(is_read), operand=value)
        return data


PRELUDE = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
#define BIT(n) (UINT64_C(1) << (n))
#define GENMASK(h,l) ((~UINT64_C(0) << (l)) & (~UINT64_C(0) >> (63-(h))))
typedef int (*event_cb)(unsigned,const char *,u64,u64 *);
static event_cb runtime_event;
static jmp_buf stop_at_dependency;
static u64 io(unsigned kind,const char *name,u64 value) {
    u64 output=0;
    if(!runtime_event || !runtime_event(kind,name,value,&output)) longjmp(stop_at_dependency,1);
    return output;
}
#define mrs(reg) io(1,#reg,0)
#define msr(reg,val) ((void)io(2,#reg,(u64)(val)))
#define sysop(op) ((void)io(3,(op),0))
#define hv_sprr_vectors io(4,"hv_sprr_vectors",0)
static void unavailable(const char *name) { (void)io(6,name,0); longjmp(stop_at_dependency,1); }
#define panic(message,...) unavailable("source-panic:" message)
#define printf(...) ((void)0)
#define START_HV 0
#define HV_PANIC 0
'''

STORAGE = r'''
#line 1 "source_adapter_glue.c"
struct adapter_state {
    struct hv_sprr_cpu cpus[1];
    struct hv_sprr_shadow shadows[SPRR_N_CACHED_SHADOWS];
    struct sprr_retired_table *retired;
};
static struct adapter_state *active;
#define hv_sprr_cpus (active->cpus)
#define sprr_shadows (active->shadows)
#define sprr_retired_tables (active->retired)
#define MAX_CPUS 1
#define SPTM_EMULATION 1
#define hv_sptm_mode SPTM_EMULATION
static int smp_id(void) {return 0;}
static struct hv_sprr_cpu *hv_sprr_this(void) {return &hv_sprr_cpus[0];}
static bool supports_gxf(void) {return io(5,"supports_gxf",0)!=0;}
static void gl2_call(void *f,u64 a,u64 b,u64 c,u64 d) {unavailable("gl2_call:guarded-host-transition");}
static void hv_sprr_build(struct exc_info *c,struct hv_sprr_cpu *p) {unavailable("hv_sprr_build:MMU-on-shadow-tables");}
static void sprr_load_shadow(struct exc_info *c,struct hv_sprr_cpu *p,int i) {unavailable("sprr_load_shadow");}
static void hv_sprr_switch_tables(struct hv_sprr_cpu *p,bool locked) {unavailable("hv_sprr_switch_tables");}
static void sprr_pool_release(u64 *p) {unavailable("sprr_pool_release:retired-table-backing");}
static void hv_exc_proxy(struct exc_info *c,int a,int b,void *p) {unavailable("hv_exc_proxy:source-panic");}
'''


def _exports():
    getters = ["case 0:return c->initialized;", "case 1:return c->context;", "case 2:return c->mmu==&c->mmu_el10;"]
    for j, bank in enumerate(("mmu_el20", "mmu_el10")):
        getters += [f"case {100+j*100+i}:return c->{bank}.{f};" for i, f in enumerate(MMU_FIELDS)]
    getters += [f"case {400+i}:return c->shadow[HV_VREG_{f}];" for i, f in enumerate(SHADOW_FIELDS)]
    getters += [f"case {500+j*16+i}:return c->exc[{j}].{f};" for j in range(3) for i, f in enumerate(EXC_FIELDS)]
    extra_getters = [f"case {j*16+i}:return c->{bank}.pac_keys[{i}];"
                     for j, bank in enumerate(("mmu_el20", "mmu_el10")) for i in range(10)]
    extra_getters += [f"case {100+i}:return c->shadow[HV_VREG_{name}];" for i, name in enumerate(EXTRA_SHADOW)]
    extra_getters += ["case 200:return c->shadow[HV_VREG_S3_4_C15_C12_0];"]
    return r'''
#line 1 "source_adapter_exports.c"
void *adapter_new(void) {return calloc(1,sizeof(struct adapter_state));}
void adapter_delete(void *p) {free(p);}
void adapter_cold(void *p) {active=p; sprr_init_cpu(0);}
u64 adapter_get(void *p,unsigned index) {
    struct hv_sprr_cpu *c=&((struct adapter_state *)p)->cpus[0];
    switch(index) {''' + "\n".join(getters) + r'''
    default:return ~UINT64_C(0);}
}
void adapter_permissions(u64 k,u64 u,bool user,u64 *leaf) {
    struct hv_sprr_shadow sh={0}; sh.perm_el1=k; sh.perm_el0=u; sh.user=user;
    sprr_leaf_init(&sh); memcpy(leaf,sh.leaf,sizeof(sh.leaf));
}
u32 adapter_nibble(u64 p,u32 i) {return sprr_perm_nibble(p,i);}
u64 adapter_extra_get(void *p,unsigned index) {
    struct hv_sprr_cpu *c=&((struct adapter_state *)p)->cpus[0];
    switch(index) {''' + "\n".join(extra_getters) + r'''
    default:return ~UINT64_C(0);}
}
int adapter_call(void *p,unsigned command,const char *name,u64 value,u64 spsr,
                 bool read,bool locked,event_cb callback,u64 *result) {
    active=p; runtime_event=callback;
    if(setjmp(stop_at_dependency)) {runtime_event=NULL; return 1;}
    struct hv_sprr_cpu *cpu=hv_sprr_this();
    struct exc_info ctx={0};ctx.spsr=spsr;ctx.regs[0]=value;
    if(command==1) sprr_prepare_cpu(cpu);
    else if(command==2) hv_sprr_activate(&ctx,cpu);
    else if(command==3) hv_sprr_deactivate(cpu);
    else if(command==4) {
        sprr_prepare_cpu(cpu);
        u32 reg=~0U;
''' + "\n".join(f'        if(!strcmp(name,"{n}")) reg=HV_VREG_{n};' for n in (
    "SPRR_CONFIG_EL1", "SPRR_CONFIG_EL12", "GXF_CONFIG_EL1", "GXF_CONFIG_EL12", "APCTL_EL1", "APCTL_EL12",
    "SPRR_PERM_EL0", "SPRR_PERM_EL1", "SPRR_UPERM_EL02", "SPRR_PPERM_EL12", "SPRR_PMPRR_EL1", "SPRR_UMPRR_EL1",
    "TTBR0_EL1", "TTBR1_EL1", "TCR_EL1", "SCTLR_EL1", "MAIR_EL1")) + r'''
        if(reg==~0U) unavailable("unexposed-source-MMU-vreg");
        enum mmu_sysreg_result q=hv_sprr_emulate_mmu_sysreg(&ctx,cpu,reg,read,0,locked);
        if(q!=MMU_SYSREG_HANDLED) unavailable(q==MMU_SYSREG_RETRY_LOCKED?"hypervisor-lock-required":"unhandled-MMU-register");
        *result=ctx.regs[0];
    } else if(command==5) {
        sprr_prepare_cpu(cpu);
        adapter_guest_vbar(cpu,read,value,result);
    } else if(command==6) {
        sprr_prepare_cpu(cpu);
        /* Only these vregs reach the original generic shadow default. */
        u32 reg=~0U;
        if(!strcmp(name,"APSTS_EL1")) reg=HV_VREG_APSTS_EL1;
        if(!strcmp(name,"APSTS_EL12")) reg=HV_VREG_APSTS_EL12;
        if(!strcmp(name,"S3_4_C15_C12_0")) reg=HV_VREG_S3_4_C15_C12_0;
''' + "\n".join(f'        if(!strcmp(name,"{n}")) reg=HV_VREG_{n};' for n in EXTRA_SHADOW) + r'''
        if(reg==~0U) unavailable("unexposed-source-shadow-vreg");
        adapter_guest_shadow(cpu,reg,read,value,result);
    } else if(command==7) {
        sprr_prepare_cpu(cpu);
        u32 reg=~0U;
''' + "\n".join(f'        if(!strcmp(name,"{n}_EL12")) reg=HV_VREG_{n}_EL12;' for n in KEY_NAMES) + r'''
        if(reg==~0U) unavailable("unexposed-source-EL10-key");
        adapter_guest_key(cpu,reg,read,value,result);
    } else unavailable("unknown-source-operation");
    runtime_event=NULL;return 0;
}
'''
