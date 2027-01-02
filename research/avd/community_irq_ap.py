"""Bind target AVD AP command publication and execute its address producer.

Finite local block ABI only. Stops at the real copy-helper entry, without
pretending the descriptor, memory backing, mailbox or IRQ trigger is present.
"""
import argparse
import json
from pathlib import Path
import struct

import capstone
import unicorn
from unicorn import arm64_const as ar
from locate import macho, map_va

BASE = 0xFFFFFE0000000000
START, END, HELPER = BASE + 0x89DA2EC, BASE + 0x89DA310, BASE + 0x89602A8


def run(kernel, output):
    raw = Path(kernel).read_bytes()
    outer = macho(raw)
    entry = next(e for e in outer["entries"] if e["id"] == "com.apple.driver.AppleAVD")
    image = macho(raw, entry["file_offset"])
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, 0)
    def window(start, end):
        offset = map_va(image, start, end - start)
        data = raw[offset:offset + end - start]
        return dict(start=start, end=end, raw=data.hex(),
            instructions=[dict(pc=i.address, bytes=i.bytes.hex(), mnemonic=i.mnemonic,
                               operands=i.op_str) for i in cs.disasm(data, start)])
    windows = [window(START, END), window(BASE + 0x89DA310, BASE + 0x89DA364),
        window(BASE + 0x89DA098, BASE + 0x89DA0E8),
        window(BASE + 0x89CAD2C, BASE + 0x89CADA8),
        window(BASE + 0x899ADA0, BASE + 0x899ADF8)]
    # The target class constructor sets base=0x1080000 for its zero base input;
    # SIMD tables then produce the per-field mailbox AP offsets.
    table_address = BASE + 0x7167840
    table_off = map_va(image, table_address, 0x60)
    table = list(struct.unpack_from("<24I", raw, table_off))
    fields = {hex(0x30 + j * 4): 0x1080000 + word for j, word in enumerate(table)}
    outputs = []
    for slot in (0, 3):
        machine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        for pc, data in ((START, bytes.fromhex(windows[0]["raw"])),
                         (HELPER, raw[map_va(image, HELPER, 4):map_va(image, HELPER, 4) + 4])):
            page = pc & ~4095
            machine.mem_map(page, 4096)
            machine.mem_write(pc, data)
        fixture = dict(x19=0x500000, x20=0x600000, x21=slot,
            provenance="NEW_LOCAL_AP_BLOCK_REGISTER_ABI; receiver and frame backing not produced")
        for name in ("x19", "x20", "x21"):
            machine.reg_write(getattr(ar, "UC_ARM64_REG_" + name.upper()), fixture[name])
        trace = []
        def hook(uc, pc, size, user):
            if pc == HELPER:
                uc.emu_stop()
            else:
                trace.append(dict(pc=pc, bytes=bytes(uc.mem_read(pc, size)).hex()))
        machine.hook_add(unicorn.UC_HOOK_CODE, hook)
        machine.emu_start(START, 0, count=10)
        args = [machine.reg_read(getattr(ar, f"UC_ARM64_REG_X{i}")) for i in range(4)]
        assert machine.reg_read(ar.UC_ARM64_REG_PC) == HELPER
        assert args == [fixture["x19"], 0x1092CF4 + slot * 0x60, fixture["x20"], 0x18]
        assert len(trace) == 9
        outputs.append(dict(slot=slot, input_abi=fixture, executed_target_instructions=9,
            trace=trace, stop=dict(kind="real_copy_helper_entry", pc=HELPER, args=args)))
    result = dict(status="PASS", kernel=str(kernel), revision=0x198,
        scope="actual target AP address producer, local caller register ABI",
        executions=outputs, code_windows=windows,
        mailbox_constructor=dict(default_base=0x1080000, table_address=table_address,
            table_raw=raw[table_off:table_off + 0x60].hex(), fields=fields),
        connections=[dict(ap_avd_offset=0x109108C, firmware_alias=0x1000108C,
            ap_reader_pc=BASE + 0x89DA0A8, firmware_irq=2),
            dict(ap_avd_offset=0x1092894, firmware_alias=0x10002894,
            ap_reader_pc=BASE + 0x89DA0D4, firmware_irq=1)],
        alias_status="matching target queue-header offsets; AP arguments are AVD IO offsets, not CPU physical addresses; backing/bridge not published",
        target_mailbox_sender=dict(method=BASE + 0x89CAD2C,
            ready_read_object_fields=[0x44, 0x50], data_write_object_fields=[0x48, 0x54],
            status="target data-write callsites located; virtual IO service not executed"),
        next_dependency="89602a8 copy helper, shared SRAM backing, and target mailbox provider/IRQ routing")
    Path(output).mkdir(parents=True, exist_ok=True)
    (Path(output) / "ap-boundary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(status="PASS", new_target_AP_instructions=18,
                         helper=hex(HELPER), mailbox_data_write_fields=["0x48", "0x54"])))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    run(a.kernel, a.output)
