"""Optional pinned m1n1 GENTER body attached to an existing SourceSPRR CPU.

No CPU or host register bank is created here. All architectural effects use
the caller's RuntimeArchInputs; native context stays unknown. ``elr`` is the
original HVC exception-frame ELR (instruction PC + 4), not the opcode address.
"""
from __future__ import annotations

import ast
import ctypes as C
import json
from pathlib import Path
import subprocess

try:
    from . import sptm_entry_sprr_source as sprr
except ImportError:
    import sptm_entry_sprr_source as sprr

SourceSPRR = sprr.SourceSPRR
RuntimeArchInputs = sprr.RuntimeArchInputs
OUTPUT = sprr.Q / "sptm-genter-source"
GENTER_WORD = 0x00201420


def _save(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _text(name):
    return (sprr.SOURCE_DIR / name).read_text(encoding="utf-8")


def genter_abi(pc: int, word: int = GENTER_WORD):
    """Decode only the pinned GENTER-to-HVC bridge, with local source proof."""
    patcher = _text("proxyclient_m1n1_hv_sprr.py")
    tree = ast.parse(patcher)
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_hvc")
    namespace = {}
    exec(compile(ast.Module(body=[function], type_ignores=[]), "pinned:_hvc", "exec"), namespace)
    constant = next(n for n in tree.body if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "GENTER" for t in n.targets))
    assert ast.literal_eval(constant.value) == GENTER_WORD
    branch = "if w & 0xfffffff0 == GENTER:\n            a[i] = _hvc(w & 0xffff)"
    assert branch in patcher
    if not isinstance(pc, int) or not 0 <= pc <= 0xFFFFFFFFFFFFFFFB:
        raise ValueError("instruction PC outside u64 fall-through range")
    if word & 0xFFFFFFF0 != GENTER_WORD or not 0 <= word <= 0xFFFFFFFF:
        raise ValueError("not a pinned GENTER opcode")
    dispatch = _text("src_hv_hv_sprr.c")
    exception = _text("src_hv_hv_exc.c")
    assert "hv_gxf_genter(ctx, FIELD_GET(HV_HVC_GENTER_IMM, imm));" in dispatch
    assert "protect_elr = true; // HVC alread leaves ELR past the instruction" in exception
    return dict(word=word, patched_hvc_word=namespace["_hvc"](word & 0xFFFF),
                hvc_immediate=word & 0xFFFF, immediate=word & 0xF, elr=pc + 4,
                source_pin=sprr.PIN,
                evidence=["proxyclient_m1n1_hv_sprr.py:312,326..327,348..349",
                          "src_hv_hv_exc.c:630..633", "src_hv_hv_sprr.c:1998..2001,1364..1371"])


def build(out: Path):
    """Generate a side library from the same pinned structs and original bodies."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    # emit_c sees only archived pinned auxiliaries, so it never needs a fetch.
    for name in sprr.EXTRA:
        data = (sprr.OUTPUT / "source" / name.replace("/", "_")).read_bytes()
        dest = out / "source" / name.replace("/", "_")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() and dest.read_bytes() != data:
            raise RuntimeError("pinned auxiliary source differs: " + name)
        if not dest.exists():
            dest.write_bytes(data)
    base = sprr.emit_c(out, gxf_stored=True).read_text(encoding="utf-8")
    stub = ('static void hv_sprr_switch_tables(struct hv_sprr_cpu *p,bool locked) '
            '{unavailable("hv_sprr_switch_tables");}')
    if base.count(stub) != 1:
        raise RuntimeError("expected exact source switch_tables dependency stub")
    base = base.replace(stub, "static void hv_sprr_switch_tables(struct hv_sprr_cpu *,bool);")
    primary = _text("src_hv_hv_sprr.c")
    header = _text("src_hv_hv_sprr.h")
    arch = (out / "source/src_arm_cpu_regs.h").read_text(encoding="utf-8")
    registers = _text("src_cpu_regs.h")
    extracts = []
    pieces = [base, r'''
#line 1 "source_adapter_genter_glue.c"
/* The extracted bodies use only nonzero constant FIELD_PREP masks. This
 * glue supplies the masked-field operator; it supplies no CPU state. */
#define FIELD_PREP(mask,value) (((u64)(value) << __builtin_ctzll(mask)) & (mask))
static void sprr_switch_mmu(struct exc_info *ctx,struct hv_sprr_cpu *cpu,
                            struct hv_sprr_mmu *mmu) {
    unavailable("sprr_switch_mmu:different-source-MMU");
}
''']

    def take(text, kind, name, path):
        if kind == "function":
            line, body = sprr._function(text, name)
        elif kind == "macro":
            line, body = sprr._macro(text, name)
        else:
            line, body = sprr._block(text, name, semicolon=True)
        pieces.append(f'#line {line} "{path}"\n' + body)
        extracts.append(dict(name=name, kind=kind, source=path, first_line=line,
                             last_line=line + body.count("\n") - 1))

    for name in ("SPRR_PAGE_SHIFT", "SPRR_OA_MASK"):
        take(primary, "macro", name, "src/hv/hv_sprr.c")
    for name in ("SPSR_D", "SPSR_A", "SPSR_I", "SPSR_F", "TTBR_CNP"):
        take(arch, "macro", name, "src/arm_cpu_regs.h")
    for name in ("HV_HVC_GENTER_IMM", "HV_GXF_ESR_GENTER"):
        take(header, "macro", name, "src/hv/hv_sprr.h")
    take(registers, "macro", "ASPSR_GUARDED", "src/cpu_regs.h")
    take(header, "declaration", "struct sprr_mirror {", "src/hv/hv_sprr.h")
    for name in ("hv_sprr_switch_tables", "hv_sprr_switch_world", "hv_gxf_genter"):
        take(primary, "function", name, "src/hv/hv_sprr.c")
    pieces.append(EXPORTS)
    text = "\n".join(pieces)
    generated = out / "genter_source_adapter.c"
    library = out / "genter_source_adapter.so"
    changed = not generated.exists() or generated.read_text(encoding="utf-8") != text
    generated.write_text(text, encoding="utf-8")
    _save(out / "genter-extractions.json", dict(source_pin=sprr.PIN, extracts=extracts,
        base="emit_c(gxf_stored=True); exact switch_tables stub replaced with declaration",
        reused=["hv_sprr_this", "sprr_guarded", "sprr_virtual_pstate", "sprr_update_pac",
                "sprr_write_hw_ttbr", "sprr_pool_release_retired"],
        unresolved=["sprr_switch_mmu:different-source-MMU", "existing MMU-on shadow builder"],
        elr_ABI=genter_abi(0), native_context="unknown"))
    if changed or not library.exists():
        command = ["cc", "-shared", "-fPIC", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-Wno-unused-parameter", "-Wno-unused-function", "-o", str(library), str(generated)]
        result = subprocess.run(command, text=True, capture_output=True)
        _save(out / "genter-build.json", dict(command=command, returncode=result.returncode,
                                             stdout=result.stdout, stderr=result.stderr))
        result.check_returncode()
    return library


EXPORTS = r'''
#line 1 "source_adapter_genter_exports.c"
void adapter_genter_layout(void *p,u64 *out) {
    struct hv_sprr_cpu *c=&((struct adapter_state *)p)->cpus[0];
    out[0]=sizeof(struct adapter_state);out[1]=sizeof(struct hv_sprr_cpu);
    out[2]=sizeof(struct exc_info);out[3]=(u64)c;
    out[4]=c->mmu==&c->mmu_el20;out[5]=c->mmu==&c->mmu_el10;
}
void adapter_genter_snapshot(void *p,u64 *out) {
    struct hv_sprr_cpu *c=&((struct adapter_state *)p)->cpus[0];
    out[0]=c->gxf_enter;out[1]=c->gxf_abort;
    out[2]=c->cur[0]!=NULL;out[3]=c->cur[1]!=NULL;
}
int adapter_genter_call(void *p,void *context,u64 spsr,u64 elr,u64 sp,
                        unsigned immediate,event_cb callback,u64 *frame) {
    active=p;runtime_event=callback;
    /* This temporary caller-owned exc_info is not a CPU or a host bank.
     * Its pointee survives the dependency longjmp with all partial changes. */
    struct exc_info *ctx=context;
    memset(ctx,0,sizeof(*ctx));ctx->spsr=spsr;ctx->elr=elr;ctx->sp[1]=sp;
    int status=setjmp(stop_at_dependency);
    if(!status)hv_gxf_genter(ctx,(u8)immediate);
    frame[0]=ctx->spsr;frame[1]=ctx->elr;frame[2]=ctx->sp[1];
    runtime_event=NULL;return status?1:0;
}
'''


class GenterSource:
    """Attach original GENTER to the supplied handle; ownership stays outside."""

    def __init__(self, source: SourceSPRR, out: Path):
        self.source, self.out, self.lib = source, Path(out), None
        self._last_frame = None
        if not source.handle:
            raise RuntimeError("closed SourceSPRR CPU")
        if not source.software_cold:
            return
        self.lib = C.CDLL(str(build(self.out)))
        self.lib.adapter_genter_layout.argtypes = [C.c_void_p, C.POINTER(C.c_uint64)]
        self.lib.adapter_genter_snapshot.argtypes = [C.c_void_p, C.POINTER(C.c_uint64)]
        self.lib.adapter_get.argtypes = [C.c_void_p, C.c_uint]
        self.lib.adapter_get.restype = C.c_uint64
        self.lib.adapter_genter_call.argtypes = [C.c_void_p, C.c_void_p,
            C.c_uint64, C.c_uint64, C.c_uint64, C.c_uint, sprr.CALLBACK, C.POINTER(C.c_uint64)]
        self.lib.adapter_genter_call.restype = C.c_int
        layout = (C.c_uint64 * 6)()
        self.lib.adapter_genter_layout(source.handle, layout)
        if layout[3] != source.handle or layout[4] + layout[5] != 1:
            raise RuntimeError("existing Source CPU differs from pinned GENTER layout")
        indices = [0, 1, 2] + [100 + j * 100 + i for j in range(2) for i in range(len(sprr.MMU_FIELDS))]
        indices += [400 + i for i in range(len(sprr.SHADOW_FIELDS))]
        indices += [500 + j * 16 + i for j in range(3) for i in range(len(sprr.EXC_FIELDS))]
        if any(source.lib.adapter_get(source.handle, i) != self.lib.adapter_get(source.handle, i) for i in indices):
            raise RuntimeError("existing Source storage differs from pinned GENTER ABI")
        self._context_bytes = int(layout[2])

    def state(self):
        """Actor/path/handle-free snapshot of the existing source CPU only."""
        if not self.source.handle:
            raise RuntimeError("closed SourceSPRR CPU")
        state = self.source.state()
        if not self.source.software_cold:
            return state
        values = (C.c_uint64 * 4)()
        self.lib.adapter_genter_snapshot(self.source.handle, values)
        return dict(state, gxf_stored=dict(GXF_ENTER_EL1=values[0], GXF_ABORT_EL1=values[1]),
                    current_shadows_present=[bool(values[2]), bool(values[3])])

    def call(self, runtime: RuntimeArchInputs, *, spsr, elr, sp_el1, immediate=0):
        """Run hv_gxf_genter with an HVC exception-frame ELR, already PC+4."""
        frame = dict(spsr=spsr, elr=elr, sp_el1=sp_el1)
        for name, value in frame.items():
            if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
                raise ValueError(name + " outside u64")
        if not isinstance(immediate, int) or not 0 <= immediate <= 15:
            raise ValueError("GENTER immediate outside 0..15")
        reason = None
        if not self.source.software_cold:
            reason = dict(kind="context", name="UNKNOWN_NATIVE_CPU_CONTEXT")
        elif self.source.terminal:
            reason = dict(kind="continuation", name="SOURCE_CONTINUATION_REQUIRED", original=self.source.terminal)
        elif runtime is None:
            reason = dict(kind="context", name="EXISTING_RUNTIME_ARCH_INPUTS_REQUIRED")
        if reason:
            return dict(completed=False, pending=reason, events=[], state=self.state(),
                        frame=dict(self._last_frame or frame))
        if not self.source.handle:
            raise RuntimeError("closed SourceSPRR CPU")
        start = len(runtime.events)

        def bridge(kind, name, operand, output):
            try:
                value = runtime.event(sprr.EVENTS[kind], name.decode(), int(operand))
                if value is None:
                    return 0
                if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
                    raise ValueError("callback result outside u64")
                output[0] = value
                return 1
            except Exception as error:
                runtime.pending = dict(kind="callback-error", name=type(error).__name__, error=str(error))
                return 0

        callback = sprr.CALLBACK(bridge)
        context = C.create_string_buffer(self._context_bytes)
        result = (C.c_uint64 * 3)()
        status = self.lib.adapter_genter_call(self.source.handle, context, spsr, elr, sp_el1,
                                              immediate, callback, result)
        self._last_frame = dict(zip(("spsr", "elr", "sp_el1"), map(int, result)))
        if status:
            self.source.terminal = runtime.pending or dict(kind="source", name="SOURCE_GENTER_PENDING", status=status)
        return dict(completed=status == 0, pending=self.source.terminal, events=runtime.events[start:],
                    frame=dict(self._last_frame), state=self.state())
