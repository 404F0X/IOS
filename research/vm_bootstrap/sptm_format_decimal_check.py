"""Actual6CEF0 decimal recipient and explicit software string-format ABIs."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
from pathlib import Path
import re
import traceback

import sptm_nvme_initialize_check as previous
from sptm_loader_backing import LoaderBacking
from vnode_reference_check import Bus, U, compressed, load, save

io, stacks = previous.io, previous.stacks
HERE = Path(__file__).resolve().parent
PARENT = previous.OUT
START, END = 0x6CEF0, 0x788A8
RANGES = ((0x6CEF0, 0x6CF14), (0x6CED4, 0x6CEF0),
          (0x6C1A4, 0x6C6D4), (0x6C840, 0x6CED4),
          (0x6BB30, 0x6BB54), (0x6BCD0, 0x6BD04), (0x6DC28, 0x6DC30),
          (0x6C100, 0x6C160), (0x6DC9C, 0x6DCA4))
# Each range below is an admitted original basic block, not a captured trace.
BLOCKS = ((0x6CED4, 0x6CF14), (0x6C1A4, 0x6C29C), (0x6C2B8, 0x6C2D4),
          (0x6C2F4, 0x6C358), (0x6C36C, 0x6C394), (0x6C534, 0x6C540),
          (0x6C654, 0x6C6D0), (0x6C840, 0x6C9BC), (0x6C9E0, 0x6C9F0),
          (0x6CA30, 0x6CA58), (0x6CA70, 0x6CAC4), (0x6CBB0, 0x6CCA8),
          (0x6CCC4, 0x6CCD8),
          (0x6CD4C, 0x6CD94), (0x6CD94, 0x6CDD8), (0x6CE1C, 0x6CE2C),
          (0x6CEA0, 0x6CEB4), (0x6CEB4, 0x6CED4),
          (0x6C540, 0x6C590), (0x6C5F8, 0x6C624), (0x6CE64, 0x6CE74),
          (0x6C100, 0x6C160), (0x6DC9C, 0x6DCA4))


def instruction_rows(case, ranges=BLOCKS):
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    reader = LoaderBacking(case["plan"])
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True
    try:
        return [ins for lo, hi in ranges for ins in cs.disasm(
            reader.read(case["image_load_base"] + lo - 0x4000, hi - lo), lo)]
    finally:
        reader.close()


def emit(case):
    """Offline fixed-PC C emission. The executable C has no decoder/table VM."""
    from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

    def rn(ins, reg):
        name = ins.reg_name(reg)
        if name in ("xzr", "wzr"):
            return 32
        if name in ("sp", "wsp"):
            return 31
        if name in ("fp", "lr"):
            return 29 if name == "fp" else 30
        return int(name[1:])

    def value(ins, op):
        if op.type == ARM64_OP_IMM:
            return "UINT64_C(0x%x)" % (op.imm & ((1 << 64) - 1))
        assert op.type == ARM64_OP_REG, (ins.mnemonic, ins.op_str)
        n = rn(ins, op.reg)
        name = ins.reg_name(op.reg)
        text = "reg(h,%d)" % n
        if name.startswith("w"):
            text = "(uint32_t)" + text
        if op.shift.value:
            text = "(" + text + "<<%d)" % op.shift.value
        return text

    def dst(ins, expression):
        op = ins.operands[0]
        if ins.reg_name(op.reg).startswith("w"):
            expression = "(uint32_t)(" + expression + ")"
        return "set(h,%d,%s);" % (rn(ins, op.reg), expression)

    def address(ins, op):
        assert op.type == ARM64_OP_MEM
        text = "reg(h,%d)" % rn(ins, op.mem.base)
        if op.mem.index:
            text += "+(reg(h,%d)<<%d)" % (rn(ins, op.mem.index), op.shift.value)
        if op.mem.disp:
            text += "%+d" % op.mem.disp
        return text

    def code(ins):
        op, args = ins.mnemonic, ins.operands
        vector = {
            0x6C110: "load_vector(h,2,reg(h,3));set(h,3,reg(h,3)+16);",
            0x6C11C: "load_vector(h,1,reg(h,3));",
            0x6C120: "vector_or(h,1);",
            0x6C130: "set(h,1,reg(h,1)+16);load_q0(h,reg(h,1));",
            0x6C134: "vector_min(h);",
            0x6C138: "set(h,2,(uint32_t)vector_low(h,1));",
            0x6C140: "h->q1[0]=h->q1[1]=0;h->q1_known=1;",
            0x6C144: "vector_cmhi(h);",
            0x6C148: "vector_or(h,2);",
            0x6C14C: "vector_min(h);",
            0x6C150: "set(h,2,(uint32_t)vector_low(h,1));",
        }
        if ins.address in vector:
            return vector[ins.address]
        if op in ("nop", "bti"):
            return ""
        if op in ("adr", "adrp"):
            return dst(ins, "S(%x)" % args[1].imm)
        if op == "mov":
            if args[1].type == ARM64_OP_REG:
                return "%s(h,%d,%d);" % (
                    "move32" if ins.reg_name(args[0].reg).startswith("w") else "move",
                    rn(ins, args[0].reg), rn(ins, args[1].reg))
            return dst(ins, value(ins, args[1]))
        if op in ("add", "sub", "and", "orr", "eor"):
            token = dict(add="+", sub="-", **{"and": "&", "orr": "|", "eor": "^"})[op]
            return dst(ins, value(ins, args[1]) + token + value(ins, args[2]))
        if op in ("adds", "subs"):
            return dst(ins, "%s(h,%s,%s,%d)" % ("add_flags" if op == "adds" else "sub_flags",
                value(ins, args[1]), value(ins, args[2]), 32 if ins.reg_name(args[0].reg).startswith("w") else 64))
        if op == "cmp":
            return "(void)sub_flags(h,%s,%s,%d);" % (value(ins, args[0]), value(ins, args[1]),
                32 if ins.reg_name(args[0].reg).startswith("w") else 64)
        if op == "ccmp":
            condition = ins.op_str.rsplit(",", 1)[1].strip()
            return "if(cond(h,%s))(void)sub_flags(h,%s,%s,64);else flags(h,%d);" % (
                CONDITIONS[condition], value(ins, args[0]), value(ins, args[1]), args[2].imm)
        if op == "tst":
            width = 32 if ins.reg_name(args[0].reg).startswith("w") else 64
            return "logical(h,%s&%s,%d);" % (value(ins, args[0]), value(ins, args[1]), width)
        if op == "neg":
            return dst(ins, "0-" + value(ins, args[1]))
        if op == "lsr":
            return dst(ins, value(ins, args[1]) + ">>" + str(args[2].imm))
        if op == "sxtb":
            return dst(ins, "(U)(int64_t)(int8_t)" + value(ins, args[1]))
        if op == "sbfx":
            assert args[2].imm == 0 and args[3].imm == 1
            return dst(ins, "0-(" + value(ins, args[1]) + "&1)")
        if op in ("cset", "csetm"):
            condition = ins.op_str.rsplit(",", 1)[1].strip()
            return dst(ins, ("0-" if op == "csetm" else "") + "(U)cond(h,%s)" % CONDITIONS[condition])
        if op in ("csel", "cneg"):
            condition = ins.op_str.rsplit(",", 1)[1].strip()
            a, b = value(ins, args[1]), value(ins, args[2]) if op == "csel" else value(ins, args[1])
            if op == "cneg":
                a = "0-(" + a + ")"
            return dst(ins, "cond(h,%s)?%s:%s" % (CONDITIONS[condition], a, b))
        if op == "udiv":
            return dst(ins, "%s?%s/%s:0" % (value(ins, args[2]), value(ins, args[1]), value(ins, args[2])))
        if op == "msub":
            return dst(ins, "%s-%s*%s" % (value(ins, args[3]), value(ins, args[1]), value(ins, args[2])))
        if op.startswith("ldr") or op == "ldur":
            width = 1 if op in ("ldrb", "ldrsb") else 2 if op == "ldrh" else 4 if op == "ldrsw" else (
                4 if ins.reg_name(args[0].reg).startswith("w") else 8)
            a = ("S(%x)" % args[1].imm) if args[1].type == ARM64_OP_IMM else address(ins, args[1])
            if ins.reg_name(args[0].reg) == "q0":
                return "load_q0(h,%s);" % a
            expression = "read_word(h,%s,%d)" % (a, width)
            if op in ("ldrsw", "ldrsb"):
                expression = "(U)(int64_t)(int%d_t)" % (width * 8) + expression
            text = dst(ins, expression)
            if ins.writeback:
                assert len(args) == 3 and args[2].type == ARM64_OP_IMM
                n = rn(ins, args[1].mem.base)
                text += "set(h,%d,reg(h,%d)%+d);" % (n, n, args[2].imm)
            return text
        if op.startswith("str") or op.startswith("stur"):
            a = address(ins, args[1])
            if ins.reg_name(args[0].reg) == "q0":
                return "store_q0(h,%s);" % a
            width = 1 if op in ("strb", "sturb") else 2 if op in ("strh", "sturh") else (
                4 if ins.reg_name(args[0].reg).startswith("w") else 8)
            return "write_word(h,%s,%d,%s);" % (a, width, value(ins, args[0]))
        if op in ("stp", "ldp"):
            a, b, mem = rn(ins, args[0].reg), rn(ins, args[1].reg), args[2]
            base = rn(ins, mem.mem.base)
            text = ""
            if ins.writeback and len(args) == 3:
                text += "set(h,%d,reg(h,%d)%+d);" % (base, base, mem.mem.disp)
                at = "reg(h,%d)" % base
            else:
                at = address(ins, mem)
            text += "%s(h,%s,%d,%d);" % ("spill" if op == "stp" else "pair_load", at, a, b)
            if ins.writeback and len(args) == 4:
                text += "set(h,%d,reg(h,%d)%+d);" % (base, base, args[3].imm)
            return text
        if op == "b":
            return "next=S(%x);" % args[0].imm
        if op.startswith("b."):
            return "if(cond(h,%s))next=S(%x);" % (CONDITIONS[op[2:]], args[0].imm)
        if op in ("cbz", "cbnz"):
            return "if(%s%s0)next=S(%x);" % (value(ins, args[0]), "==" if op == "cbz" else "!=", args[1].imm)
        if op in ("tbz", "tbnz"):
            return "if(%s(%s&BIT(%d)))next=S(%x);" % (
                "!" if op == "tbz" else "", value(ins, args[0]), args[1].imm, args[2].imm)
        if op == "br":
            return "next=%s;" % value(ins, args[0])
        if op == "ret":
            return "next=reg(h,30);"
        if op == "pacibsp":
            return "set(h,30,action(h,17,UINT64_C(0xd503237f),reg(h,30),reg(h,31)));"
        if op == "retab":
            return "next=action(h,18,UINT64_C(0xd65f0fff),reg(h,30),reg(h,31));"
        if op == "bl":
            target = args[0].imm
            if target == 0x6DC28:
                return "set(h,30,next);copy_bytes(h);"
            return "set(h,30,next);next=S(%x);" % target
        if op == "brk":
            return "halt(h,3,h->pc,UINT64_C(0x%s),0);" % ins.bytes[::-1].hex()
        raise ValueError((hex(ins.address), op, ins.op_str))

    template = (HERE / "sptm_format_decimal.c").read_text()
    start, end = "/* BEGIN FIXED ORIGINAL WORDS */", "/* END FIXED ORIGINAL WORDS */"
    before, rest = template.split(start)
    _, after = rest.split(end)
    body = []
    for ins in sorted(instruction_rows(case), key=lambda i: i.address):
        body.append("        case 0x%x: /* %s %s %s */ %s break;" % (
            ins.address, ins.bytes[::-1].hex().upper(), ins.mnemonic, ins.op_str, code(ins)))
    (HERE / "sptm_format_decimal.c").write_text(before + start + "\n" + "\n".join(body) + "\n" + end + after)
    print("emitted", len(body), "fixed original word cases")


CONDITIONS = dict(eq=0, ne=1, hs=2, lo=3, mi=4, hi=8, ls=9)


def bind(case):
    words = {int(pc, 16): int(word, 16) for pc, word in re.findall(
        r"case 0x([0-9a-f]+): /\* ([0-9A-F]{8}) ", (HERE / "sptm_format_decimal.c").read_text())}
    reader = LoaderBacking(case["plan"])
    try:
        for offset, word in words.items():
            assert reader.read(case["image_load_base"] + offset - 0x4000, 4) == word.to_bytes(4, "little")
    finally:
        reader.close()
    return dict(fixed_original_words=len(words), helper_ranges=RANGES,
        original_word_bindings=[[pc, "%08x" % word] for pc, word in sorted(words.items())],
        copy_body="existing actual6DC28/6BB30 forward<64 path; action19 adapted to live18 RETAB")


def reference(case, saved, out):
    fn = io.inventory.build(out, ("format_decimal", "main_bootargs")).vm_sptm_format_decimal_reference
    result = previous.previous.dispatch.prior.parse.Result
    state = C.POINTER(stacks.serial.State)
    fn.argtypes = [C.POINTER(Bus), U, state, C.POINTER(result), state]

    def call(bus, base, entry, initial, boundary, answer, final):
        return fn(bus, base, initial, answer, final)

    return stacks.reference(case, saved, START, END, call, result_type=result)


def carry(saved, result):
    return previous.previous.dispatch.carry(saved, result, previous.owner.GuardedReads(saved))


def audit(case, original_parent, C_parent, target, own):
    base = io.f.base(case)
    assert not own["result"]["status"] and own["result"]["returned"]
    assert own["result"]["stop"] == base + END and own["result"]["value"] == 12
    assert own["final_state"]["sp"] == C_parent["final_state"]["sp"] == original_parent["frame"]["sp"]
    buffer = original_parent["frame"]["x"][0]
    assert buffer == C_parent["final_state"]["x"][0]
    values = []
    for saved in (target, own):
        reader = stacks.init.cpu.backing(case, saved)
        try:
            physical, _ = stacks.f.mmu.tables.walk(reader, saved["software_cpu_bank_after"]["ttbr1_el1"], buffer)
            value = reader.read(physical, 13)
        finally:
            reader.close()
        assert value == b"region-id-55\0"
        values.append(value.hex())
    assert target["frame"]["q"][32:] == original_parent["frame"]["q"][32:]
    reader = LoaderBacking(case["plan"])
    try:
        assert target["frame"]["q"][:32] == reader.read(case["image_load_base"] + 0x53DB - 0x4000, 16).hex()
    finally:
        reader.close()
    assert target["post_guard"] == own["post_guard"] == original_parent["post_guard"]
    return dict(buffer=hex(buffer), bytes=values[0], string="region-id-55", length=12,
        actual_vararg=55, capacity=32, object_size=32, caller_return=hex(base + END),
        private_NVMe_wrapper_frame_retained=True, Q0_original_source_byte_table=True,
        Q1_Q31_unchanged=True, SIMD_exported=False, original_prefix_words_reexecuted=0)


STRING_FORMATS = {"offset": 0x7D90, "mask": 0x7D9E, "value": 0x7DAA}
STRING_OUT = stacks.init.cpu.Q / "sptm-boot-region-transition-live/prepare-ctrr/string-format"


def string_input(case, saved, own, parent, name):
    """Only the format pointer and one own va_list word are software inputs."""
    from sptm_entry_tables_check import walk

    branch = copy.deepcopy(saved)
    state = branch["final_state"] if own else branch["frame"]
    base = io.f.base(case)
    assert (branch["result"]["stop"] if own else branch["stop"]) == base + START
    assert state["x"][1:4] == [32, 0, 32] and state["x"][30] == base + END
    state["x"][4] = base + STRING_FORMATS[name]
    if own:
        state["known_mask"] |= 1 << 4
    reader = stacks.init.cpu.backing(case, branch)
    try:
        root = branch["software_cpu_bank_after"]["ttbr1_el1"]
        va = state["x"][5]
        pa, path = walk(reader, root, va)
        assert pa is not None and pa & 0x3FFF <= 0x3FF8
        before = reader.read(pa, 8)
        prefix = base + 0x7CE9
        prefix_pa, prefix_path = walk(reader, root, prefix)
        assert reader.read(prefix_pa, 13) == b"cache-status\0"
        reader.write(pa, prefix.to_bytes(8, "little"))
        branch["overlays"] = reader.state()["overlays"]
    finally:
        reader.close()
    branch.update(actual_main=False, native_boot_admission=False,
        software_format_input=True, function_ABI=dict(parent=str(parent),
            entry=base + START, return_pc=base + END,
            format=base + STRING_FORMATS[name], prefix=prefix,
            prefix_bytes="cache-status", prefix_physical=prefix_pa,
            prefix_path=prefix_path, declared_registers=[4],
            va_list_input=dict(virtual=va, physical=pa, path=path,
                before=before.hex(), after=prefix.to_bytes(8, "little").hex()),
            scope="explicit software formatter ABI; own SP/buffer/keys/roots/caller LR",
            runtime_DT_or_device_inputs=False, old_guest_prefix_words_executed=0))
    return branch


def string_carry(saved, data):
    data = carry(saved, data)
    data.update(actual_main=False, native_boot_admission=False,
        software_format_input=True, function_ABI=copy.deepcopy(saved["function_ABI"]))
    return data


def string_audit(case, original_input, C_input, target, own, name):
    from sptm_entry_tables_check import walk

    expected = ("cache-status-reg-" + name).encode() + b"\0"
    base = io.f.base(case)
    result = own["result"]
    assert result["status"] == 0 and result["returned"] and result["stop"] == base + END
    assert result["value"] == len(expected) - 1
    for saved, initial in ((target, original_input), (own, C_input)):
        output = saved["final_state"] if "final_state" in saved else saved["frame"]
        entry = initial["final_state"] if "final_state" in initial else initial["frame"]
        assert output["sp"] == entry["sp"]
        reader = stacks.init.cpu.backing(case, saved)
        try:
            pa, _ = walk(reader, saved["software_cpu_bank_after"]["ttbr1_el1"], entry["x"][0])
            assert reader.read(pa, len(expected)) == expected
        finally:
            reader.close()
        assert saved["post_guard"] == initial["post_guard"]
    assert target["frame"]["q"][96:] == original_input["frame"]["q"][96:]
    return dict(string=expected[:-1].decode(), length=len(expected)-1,
        format="%s-reg-" + name, prefix="cache-status", capacity=32,
        software_format_input=True, actual_main=False, native_boot_admission=False,
        runtime_DT_or_device_inputs=False, original_prefix_words_reexecuted=0,
        Q3_Q31_unchanged=True, SIMD_exported=False,
        original_SIMD_consumed="real strlen6C100 Q0/Q1/Q2 and mask tables")


def run_strings(parent=PARENT, out=STRING_OUT, targets_only=False):
    parent, out = Path(parent), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    case = copy.deepcopy(load(parent / "input.json.gz"))
    for span in RANGES:
        if list(span) not in case["helper_ranges"]:
            case["helper_ranges"].append(list(span))
    case["context_scope"] = "explicit software6CEF0 string register-name formatter ABI"
    save(out / "source.json", bind(case))
    save(out / "experiment.json", dict(parent=str(parent), actual_main=False,
        hypothesis="original%s branch formats the three register names from fixed raw cache-status",
        expected="own ordered accesses/fullRAM/knownCPU/PAC match with actual SIMD strlen",
        reject="host formatting, copied target bytes/registers, device input or old decimal replay",
        selected_input="X4 format pointer plus one8-byte own va_list software word",
        old_guest_prefix_words_executed=0))
    actors = {False: load(parent / "target.json.gz"), True: load(parent / "C-v1/C.json.gz")}
    reports = []
    for name in STRING_FORMATS:
        folder, co = out / name, out / name / "C-v1"
        co.mkdir(parents=True, exist_ok=True)
        ip = folder / "input.json.gz"
        if not ip.exists():
            compressed(ip, case)
        assert load(ip) == case
        for own in (False, True):
            directory = co if own else folder / "original"
            directory.mkdir(exist_ok=True)
            path = directory / "input-state.json.gz"
            if not path.exists():
                compressed(path, string_input(case, actors[own], own, parent, name))
        cp, tp = co / "C.json.gz", folder / "target.json.gz"
        if not targets_only and not cp.exists():
            saved = load(co / "input-state.json.gz")
            data = string_carry(saved, reference(case, saved, co))
            if data["errors"] or data["result"]["status"] or not data["result"]["returned"]:
                index = len(list(co.glob("failed-C-*.json.gz"))) + 1
                compressed(co / ("failed-C-%03d.json.gz" % index), data)
                raise AssertionError((name, data["errors"], data["result"]))
            compressed(cp, data)
        if not tp.exists():
            saved = load(folder / "original/input-state.json.gz")
            compressed(tp, string_carry(saved, io.original(case, saved, START, END)))
        if targets_only:
            continue
        target, own = load(tp), load(cp)
        report = stacks.init.cpu.compare_state(target, own)
        report.update(status="PASS", **string_audit(case,
            load(folder / "original/input-state.json.gz"), load(co / "input-state.json.gz"),
            target, own, name))
        save(co / "checks.json", report)
        save(folder / "checks.json", report)
        reports.append(report)
        print(name, report["instructions"], report["accesses"], report["architecture_events"],
            report["string"], report["stop"], flush=True)
    if not targets_only:
        summary = dict(status="PASS_SPTM_STRING_REGISTER_FORMAT_ABI", reports=reports,
            original_words=sum(row["instructions"] for row in reports),
            accesses=sum(row["accesses"] for row in reports),
            actual_main=False, software_format_input=True, old_decimal_cases_reexecuted=0)
        save(out / "checks.json", summary)
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, default=PARENT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--targets-only", action="store_true")
    parser.add_argument("--emit", action="store_true", help="emit fixed original-PC C from only the declared basic blocks")
    parser.add_argument("--strings", action="store_true", help="run only new explicit software%%s register-name inputs")
    args = parser.parse_args()
    case = copy.deepcopy(load(args.parent / "input.json.gz"))
    if args.emit:
        emit(case)
        return
    if args.strings:
        out = args.output or STRING_OUT
        try:
            run_strings(args.parent, out, args.targets_only)
        except Exception:
            out.mkdir(parents=True, exist_ok=True)
            save(out / "failure.json", dict(traceback=traceback.format_exc(), saved_targets_preserved=True))
            raise
        return
    out = args.output or args.parent / "format"
    co = out / "C-v1"
    co.mkdir(parents=True, exist_ok=True)
    case["helper_ranges"] += [list(span) for span in RANGES]
    case["context_scope"] = "own NVMe788A4 formatter frame to788A8"
    if not (out / "input.json.gz").exists():
        compressed(out / "input.json.gz", case)
    assert load(out / "input.json.gz") == case
    save(out / "source.json", bind(case))
    save(out / "experiment.json", dict(
        hypothesis="real NVMe formatter recipient produces region-id-55 on its own buffer and returns788A8",
        expected="all new accesses/flags/PAuth/typed private stack and physical RAM match independent C",
        reject="reset caller, imported original RAM/frame, host snprintf or old185272-word prefix rerun"))
    tp, cp = out / "target.json.gz", co / "C.json.gz"
    original_parent = load(args.parent / "target.json.gz")
    if not tp.exists():
        compressed(tp, carry(original_parent, io.original(case, original_parent, START, END)))
    if args.targets_only:
        return
    C_parent = load(args.parent / "C-v1/C.json.gz")
    if not cp.exists():
        compressed(cp, carry(C_parent, reference(case, C_parent, co)))
    target, own = load(tp), load(cp)
    assert not own["errors"], own["errors"]
    report = stacks.init.cpu.compare_state(target, own)
    report.update(status="PASS", **audit(case, original_parent, C_parent, target, own))
    save(co / "checks.json", report)
    save(out / "checks.json", report)
    print("format decimal PASS", report["instructions"], report["accesses"],
        report["architecture_events"], report["string"], report["stop"], flush=True)


if __name__ == "__main__":
    main()
